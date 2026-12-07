"""executor.py — ponte intents → execução real (workers/runners existentes).

O executor tira intents da fronteira (CAS ``open → running``), despacha para o
runner correto (engine dedicada ou teste guiado pelo skill book) e classifica o
resultado nos estados ricos:

- ``done``: executou e concluiu (com ou sem prova — a conclusão registra);
- ``exhausted``: progresso parcial cortado por budget/timeout — NÃO é fracasso,
  é "continue de onde parou" (a admissão permite 1 continue);
- ``blocked``: não conseguiu rodar por pré-condição/ferramenta — com
  ``blocked_reason`` estruturado e retry ≤2 via admissão.

Cada término grava facts ``observed`` (positivos ou negativos — negativo
observado é resultado legítimo: "probei, não achei") e emite o evento
``intent_done`` que acorda o planner COM a conclusão.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from app.models.models import ScanIntent, ScanJob, ScanPlannerEvent
from app.services.exploration.facts import record_fact
from app.services.exploration.session import (
    auth_context_from_session,
    get_session,
    parse_self_register_output,
    save_session,
)
from app.services.exploration.signals import detect_security_controls, extract_signals

logger = logging.getLogger(__name__)

MAX_INTENTS_PER_SWEEP = 3

# Cadeia de profundidade pós-prova: quando a prova é confirmada, o próximo elo
# é emitido mecanicamente (depende do fact da prova) — é o "onde acha sangue,
# cava" que não pode depender só do LLM pequeno. Ex.: sqlmap confirmou injeção
# → sqlmap-schema-enum mapeia as tabelas (prova de exfiltração).
DEPTH_CHAIN: dict[str, str] = {
    "nuclei-sqli": "sqlmap",
    "sqlmap": "sqlmap-schema-enum",
    "nuclei-xss": "dalfox",
    "dalfox": "browser-xss",
    "nuclei-jwt": "jwt_tool",
    "nuclei-ssrf": "interactsh-client",
    "nuclei-xxe": "interactsh-client",
    "nuclei-ssti": "interactsh-client",
}

# Escalada pós-NEGATIVO: o primeiro elo (probe leve → ferramenta de prova)
# não pode depender do LLM pequeno escolher escalar — ele repete o probe até
# o loop_detected. Quando o probe termina sem prova numa superfície
# PARAMETRIZADA, o próximo degrau é emitido mecanicamente UMA vez (a admissão
# dedup por assinatura garante o teto). O degrau final é o agentic-probe:
# probing manual multi-turn (a profundidade ARTEX) quando o scanner esgota.
ESCALATE_ON_NEGATIVE: dict[str, str] = {
    "nuclei-sqli": "sqlmap",
    "nuclei-xss": "dalfox",
    "sqlmap": "agentic-probe",
    "dalfox": "agentic-probe",
}

# Probes de discovery estilo ARTEX: o resultado deles É inventário (endpoints/
# parâmetros), não finding — o executor faz merge no mapa ofensivo e o intent
# nunca é marcado como "probe sem prova" por não gerar proof.
DISCOVERY_PROBE_TOOLS = {"js-harvest-probe", "runtime-harvest-probe", "param-infer-probe"}


def claim_next_intent(db, scan_job_id: int, *, owner: str = "exploration-executor") -> ScanIntent | None:
    """Claim atômico: só um worker consegue transicionar open → running."""
    candidate = (
        db.query(ScanIntent)
        .filter(ScanIntent.scan_job_id == int(scan_job_id), ScanIntent.state == "open")
        .order_by(ScanIntent.id.asc())
        .first()
    )
    if not candidate:
        return None
    updated = (
        db.query(ScanIntent)
        .filter(ScanIntent.id == int(candidate.id), ScanIntent.state == "open")
        .update({"state": "running", "owner": str(owner)[:60]}, synchronize_session=False)
    )
    db.flush()
    if updated != 1:
        return None
    db.refresh(candidate)
    return candidate


def classify_result(result: dict[str, Any]) -> tuple[str, str]:
    """Mapeia o resultado do runner para (estado terminal, razão)."""
    if not isinstance(result, dict):
        return "blocked", "runner_returned_non_dict"
    if result.get("error") or result.get("dispatch_error"):
        return "blocked", str(result.get("error") or result.get("dispatch_error"))[:255]
    if result.get("exhausted") or str(result.get("status") or "") == "exhausted":
        return "exhausted", str(result.get("reason") or "budget_exhausted_partial_progress")[:255]
    if result.get("skipped"):
        reason = str(result.get("reason") or "skipped")
        if reason in {"no_skill_book", "no_playbook", "no_targets"}:
            return "blocked", reason[:255]
        return "done", f"skipped:{reason}"[:255]
    status = str(result.get("status") or "").lower()
    if status in {"failed", "error"}:
        return "blocked", (str(result.get("reason") or status))[:255]
    return "done", "executed"


def _summarize_conclusion(result: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("conclusion", "summary", "reason", "status"):
        value = result.get(key)
        if value:
            parts.append(str(value)[:300])
    proofs = result.get("proofs_found") or result.get("proofs") or []
    findings = result.get("findings_persisted") or result.get("findings") or 0
    if isinstance(findings, int) and findings:
        parts.append(f"findings_persisted={findings}")
    if isinstance(proofs, (list, tuple)) and proofs:
        parts.append(f"proofs={len(proofs)}")
    return " | ".join(parts)[:2000] or "sem conclusão estruturada"


def execute_intent(db, job: ScanJob, intent: ScanIntent, *, execution_context: str = "external") -> dict[str, Any]:
    """Despacha um intent claimed e grava o terminal rico + facts + evento.

    Fluxo ARTEX-LLM: intents executáveis carregam ``metadata.action``
    ({tool, target, args}) decidida pelo planner — a execução é DIRETA no
    Kali (execute_via_kali). Não existe mais despacho por playbook de
    validators: o conhecimento dos livros H1 entra como contexto do planner
    (RAG), não como contrato de execução.
    """
    family_id = str(intent.family_id or "").strip()
    metadata = dict(intent.intent_metadata or {})
    action = metadata.get("action") if isinstance(metadata.get("action"), dict) else None
    result: dict[str, Any]
    try:
        intent_type = str(metadata.get("type") or "")
        if intent_type == "recon_bootstrap":
            result = run_recon_bootstrap(db, job, intent)
        elif intent_type == "recon_auth":
            # Re-crawl com a sessão descartável: a superfície pós-login é onde
            # moram IDOR/BOLA/privesc/business logic.
            session = get_session(job)
            headers = dict((auth_context_from_session(session) or {}).get("headers") or {})
            cookies = dict((auth_context_from_session(session) or {}).get("cookies") or {})
            if cookies and not any(k.lower() == "cookie" for k in headers):
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            if not headers:
                result = {"skipped": True, "reason": "no_session"}
            else:
                result = run_recon_bootstrap(db, job, intent, auth_headers=headers, tag="exploration_recon_auth")
        elif action and action.get("tool") and action.get("target"):
            if str(action.get("tool")) == "agentic-probe":
                from app.services.exploration.agentic_probe import run_agentic_probe

                result = run_agentic_probe(db, job, intent)
            else:
                result = run_kali_action(db, job, intent, action, execution_context=execution_context)
        elif family_id:
            result = {"skipped": True, "reason": "no_action"}
        else:
            result = {"skipped": True, "reason": "no_family_id"}
    except Exception as exc:  # noqa: BLE001 — falha do runner vira blocked, nunca derruba o loop
        logger.exception("exploration executor: intent %s falhou", intent.id)
        result = {"error": f"{type(exc).__name__}: {exc}"[:255]}

    terminal, reason = classify_result(result)
    conclusion = _summarize_conclusion(result)

    intent.state = terminal
    intent.output_conclusion = conclusion
    intent.blocked_reason = reason if terminal == "blocked" else None
    db.flush()

    # Cadeia serial do planner avança com o intent concluído (ARTEX: o todo da
    # rodada vira completed e o próximo elo destrava para o próximo despertar).
    try:
        from app.services.exploration.planner import advance_todos

        advance_todos(db, intent)
    except Exception:  # noqa: BLE001 — avanço de todos nunca derruba o intent
        logger.debug("advance_todos falhou intent=%s", intent.id, exc_info=True)

    # recon_bootstrap/recon_auth: a descoberta em si é o resultado; sessão
    # estabelecida é habilitação — nenhum dos dois é "probe sem prova".
    _intent_type = str(dict(intent.intent_metadata or {}).get("type") or "")
    is_recon = _intent_type in {"recon_bootstrap", "recon_auth"}
    action_tool = str(dict(action or {}).get("tool") or "") if action else ""
    is_discovery_probe = action_tool in DISCOVERY_PROBE_TOOLS
    negative = (
        terminal == "done"
        and not _has_proof(result)
        and not is_recon
        and not is_discovery_probe
        and not result.get("session_established")
    )
    fact = record_fact(
        db,
        int(job.id),
        summary=(
            f"[{family_id or 'geral'}] {conclusion[:350]}"
            if not negative
            else f"[{family_id or 'geral'}] superfície probada sem prova ({reason})"
        ),
        detail=conclusion,
        confidence="observed",
        negative=negative,
        intent_id=int(intent.id),
        family_id=family_id or None,
        emit_event=False,
    )
    fact_ids = list(intent.fact_ids or [])
    fact_ids.append(int(fact.id))
    intent.fact_ids = fact_ids

    # Sinais (o cheiro): só quando NÃO houve prova — prova já vira finding;
    # sinal sem prova é o que manda o planner escalar a ferramenta no fio.
    if not _has_proof(result):
        for signal in list(result.get("signals") or [])[:4]:
            sig_fact = record_fact(
                db,
                int(job.id),
                summary=f"[{signal.get('suggested_family') or family_id or 'geral'}] sinal {signal.get('signal')}: {str(signal.get('excerpt') or '')[:200]}",
                detail=str(signal.get("excerpt") or "")[:500],
                confidence="observed",
                negative=False,
                intent_id=int(intent.id),
                family_id=str(signal.get("suggested_family") or family_id or "") or None,
                emit_event=False,
            )
            intent.fact_ids = list(intent.fact_ids or []) + [int(sig_fact.id)]

    # Controles de segurança observados (WAF/bloqueio/rate limit): medida
    # legítima de "até onde vai o controle" — sempre registrados.
    for control in list(result.get("controls") or [])[:3]:
        ctl_fact = record_fact(
            db,
            int(job.id),
            summary=f"[controle] {control.get('control')}: {str(control.get('excerpt') or '')[:200]}",
            detail=str(control.get("excerpt") or "")[:500],
            confidence="observed",
            negative=False,
            intent_id=int(intent.id),
            family_id=family_id or None,
            emit_event=False,
        )
        intent.fact_ids = list(intent.fact_ids or []) + [int(ctl_fact.id)]

    # Cadeia de profundidade pós-prova: prova confirmada destrava o próximo
    # elo (ex.: sqlmap → schema-enum) como cadeia serial sobre o fact da prova.
    chain = result.get("chain") if isinstance(result.get("chain"), dict) else None
    if chain and terminal == "done" and _has_proof(result):
        from app.services.exploration.admission import admit_intents

        admit_intents(
            db,
            int(job.id),
            [{
                "summary": (
                    f"escalar profundidade: {chain['tool']} em {str(chain['target'])[:120]} "
                    f"(prova confirmada por {chain.get('confirmed_by')})"
                ),
                "family_id": family_id or None,
                "goal_id": getattr(intent, "goal_id", None),
                "surface": dict(intent.surface or {}),
                "action": {"tool": chain["tool"], "target": chain["target"], "args": []},
                "mechanism": chain["tool"],
                "depends_on_fact_ids": [int(fact.id)],
            }],
            owner="exploration-depth",
            planner_round=getattr(intent, "planner_round", None),
        )

    # Escalada pós-negativo: probe leve sem prova em superfície parametrizada
    # destrava o primeiro degrau de prova (sqlmap/dalfox) — mecânico, porque o
    # LLM pequeno tende a repetir o probe leve até o loop_detected em vez de
    # escalar. A admissão (dedup por assinatura+tool) garante que roda 1x.
    escalate = result.get("escalate") if isinstance(result.get("escalate"), dict) else None
    if escalate and terminal == "done" and not _has_proof(result):
        from app.services.exploration.admission import admit_intents

        admit_intents(
            db,
            int(job.id),
            [{
                "summary": (
                    f"escalar prova: {escalate['tool']} em {str(escalate['target'])[:120]} "
                    f"(probe {escalate.get('confirmed_by')} sem prova em superfície parametrizada)"
                ),
                "family_id": family_id or None,
                "goal_id": getattr(intent, "goal_id", None),
                "surface": dict(intent.surface or {}),
                "action": {"tool": escalate["tool"], "target": escalate["target"], "args": []},
                "mechanism": escalate["tool"],
                "depends_on_fact_ids": [int(fact.id)],
            }],
            owner="exploration-depth",
            planner_round=getattr(intent, "planner_round", None),
        )

    # Sessão autenticada estabelecida: fact de habilitação + recon pós-login
    # encadeado (a superfície autenticada é território novo para o grafo).
    if result.get("session_established") and terminal == "done":
        from app.services.exploration.admission import admit_intents

        session = dict(result.get("session_established") or {})
        session_fact = record_fact(
            db,
            int(job.id),
            summary=(
                f"[auth] sessão autenticada estabelecida via {str(session.get('login_endpoint') or 'login')[:120]} "
                f"(conta descartável {str(session.get('email') or '')[:60]})"
            ),
            detail="Identidade descartável criada e login confirmado; ações seguintes rodam autenticadas",
            confidence="observed",
            negative=False,
            intent_id=int(intent.id),
            family_id=family_id or "auth_bypass",
            emit_event=False,
        )
        intent.fact_ids = list(intent.fact_ids or []) + [int(session_fact.id)]
        base_url = str(dict(intent.surface or {}).get("url") or getattr(job, "target_query", "") or "")
        admit_intents(
            db,
            int(job.id),
            [{
                "summary": "recon autenticado: mapear a superfície pós-login com a sessão descartável",
                "surface": {"url": base_url, "method": "GET"},
                "metadata": {"type": "recon_auth"},
                "depends_on_fact_ids": [int(session_fact.id)],
            }],
            owner="exploration-session",
            planner_round=getattr(intent, "planner_round", None),
        )

    db.add(ScanPlannerEvent(
        scan_job_id=int(job.id),
        kind="intent_done",
        intent_id=int(intent.id),
        detail=f"{terminal}: {conclusion[:1500]}",
        fact_ids=[int(fact.id)],
        event_metadata={"terminal": terminal, "reason": reason, "family_id": family_id},
    ))
    db.flush()

    return {
        "intent_id": int(intent.id),
        "terminal": terminal,
        "reason": reason,
        "conclusion": conclusion,
        "fact_id": int(fact.id),
    }


def _has_proof(result: dict[str, Any]) -> bool:
    proofs = result.get("proofs_found") or result.get("proofs") or []
    if isinstance(proofs, (list, tuple)) and proofs:
        return True
    findings = result.get("findings_persisted") or result.get("findings")
    return bool(isinstance(findings, int) and findings > 0)


# ── Execução direta no Kali (fluxo ARTEX-LLM) ────────────────────────────────

def run_kali_action(db, job: ScanJob, intent: ScanIntent, action: dict[str, Any], *, execution_context: str = "external") -> dict[str, Any]:
    """Executa a ação decidida pelo planner diretamente no Kali runner.

    Uma ação = UMA ferramenta contra UM alvo concreto. Prova só é promovida a
    finding quando o parser mecânico da ferramenta extrai sinal do stdout
    (mesmos parsers da family_test_runner). Timeout de budget vira
    ``exhausted`` (progresso cortado, recuperável — não fracasso).
    """
    from app.core.config import settings
    from app.services.family_test_runner import PARSERS, parser_name_for_tool
    from app.services.kali_executor import execute_via_kali

    tool = str(action.get("tool") or "")
    target = str(action.get("target") or "")
    args = [str(a) for a in (action.get("args") or [])]

    # Sessão autenticada (identidade descartável estabelecida pelo grafo):
    # TODA ação posterior roda autenticada — o runner injeta Authorization/
    # Cookie no formato de cada ferramenta (nuclei -H, sqlmap --cookie,
    # dalfox --header, katana -H…). Sem sessão, roda anônimo como antes.
    skill_context: dict[str, Any] = {
        "skill_id": f"exploration.intent.{intent.id}",
        "family_id": str(intent.family_id or ""),
    }
    auth_context = auth_context_from_session(get_session(job))
    if auth_context:
        skill_context["auth_context"] = auth_context

    kres = execute_via_kali(
        tool,
        target,
        scan_id=int(job.id),
        max_wait=int(getattr(settings, "exploration_kali_max_wait_seconds", 240)),
        extra_args=args,
        skill_context=skill_context,
    )

    dispatch_error = str(kres.get("dispatch_error") or "")
    if "client_timeout" in dispatch_error:
        return {
            "exhausted": True,
            "reason": "kali_client_timeout",
            "conclusion": f"{tool} em {target}: budget de espera estourado — progresso parcial preservado",
            "command": str(kres.get("command") or "")[:400],
        }
    if dispatch_error:
        return {"error": dispatch_error[:255]}

    status = str(kres.get("status") or "unknown")
    stdout = str(kres.get("stdout") or "")
    command = str(kres.get("command") or "")[:400]
    duration = kres.get("duration_seconds")

    proofs: list[dict[str, Any]] = []
    if status == "executed":
        parser = PARSERS.get(parser_name_for_tool(tool))
        if parser is not None:
            proofs = parser(stdout)

    findings_persisted = 0
    if proofs:
        findings_persisted = _persist_action_findings(
            db, job, intent, tool, target, command, proofs, execution_context,
        )
        _bind_proof_artifacts(db, job, intent, tool, target, command, proofs, stdout, execution_context)

    # Probes de discovery: o resultado é inventário — fazer merge no mapa
    # ofensivo (endpoints/parâmetros + assets externos declarados pela app)
    # que alimenta goals, famílias, planner e o authorized_scope do scan.
    discovery_counts = {"endpoints_discovered": 0, "params_discovered": 0, "external_assets": 0}
    if status == "executed" and tool in DISCOVERY_PROBE_TOOLS:
        try:
            discovery_counts = _merge_probe_inventory(db, job, tool, target, stdout)
        except Exception:  # noqa: BLE001 — merge de inventário nunca derruba o intent
            logger.exception("exploration executor: merge de discovery falhou intent=%s", intent.id)

    family_id = str(intent.family_id or "")
    signals = extract_signals(stdout, family_id=family_id)
    controls = detect_security_controls(stdout)
    chain = None
    next_tool = DEPTH_CHAIN.get(tool)
    if proofs and next_tool:
        chain = {"tool": next_tool, "target": target, "confirmed_by": tool}

    # Escalada pós-negativo (ESCALATE_ON_NEGATIVE): probe leve sem prova em
    # superfície parametrizada ⇒ próximo degrau mecânico (sqlmap/dalfox).
    escalate = None
    neg_next = ESCALATE_ON_NEGATIVE.get(tool)
    if not proofs and status == "executed" and neg_next:
        surface = dict(intent.surface or {})
        has_param = bool(surface.get("param")) or "?" in str(target)
        if has_param:
            escalate = {"tool": neg_next, "target": target, "confirmed_by": f"{tool} (negativo)"}

    # Identidade descartável: o self-register-probe retorna JSON com a conta
    # criada + token/cookie de login — capturar aqui habilita TODO o resto do
    # grafo a rodar autenticado (e destrava o recon pós-login).
    session_established: dict[str, Any] | None = None
    if tool == "self-register-probe" and status == "executed":
        parsed_session = parse_self_register_output(stdout)
        if parsed_session and parsed_session.get("logged_in"):
            session_established = save_session(db, job, parsed_session, intent_id=int(intent.id))

    signal_lines = [line for line in stdout.splitlines() if line.strip()][:3]
    conclusion = (
        f"{tool} em {target}: {status}"
        + (f" em {int(duration)}s" if isinstance(duration, (int, float)) else "")
        + (" | sessão autenticada estabelecida" if session_established else "")
        + (
            f" | discovery: {discovery_counts['endpoints_discovered']} endpoints/"
            f"{discovery_counts['params_discovered']} parâmetros/"
            f"{discovery_counts['external_assets']} assets externos"
            if tool in DISCOVERY_PROBE_TOOLS and status == "executed" else ""
        )
        + (f" | {' / '.join(line.strip()[:120] for line in signal_lines)}" if signal_lines else "")
    )
    return {
        "status": status,
        "conclusion": conclusion[:1500],
        "command": command,
        "proofs_found": proofs,
        "findings_persisted": findings_persisted,
        "duration_seconds": duration,
        "signals": signals,
        "controls": controls,
        "chain": chain,
        "escalate": escalate,
        "session_established": session_established,
        "endpoints_discovered": discovery_counts["endpoints_discovered"],
        "params_discovered": discovery_counts["params_discovered"],
        "external_assets": discovery_counts["external_assets"],
    }


def _merge_probe_inventory(db, job: ScanJob, tool: str, target: str, stdout: str) -> dict[str, int]:
    """Merge do inventário emitido pelos probes de discovery no mapa ofensivo.

    - js-harvest-probe: linhas JSON ``type=endpoint`` (path relativo, método
      inferido do JS) e ``type=param`` (campos por path);
    - runtime-harvest-probe: JSON único ``api_requests[]`` com URL completa,
      método e body (postData) reais capturados no browser;
    - param-infer-probe: linhas JSON ``{"param","location"}`` — parâmetros
      obrigatórios revelados pelo diff 400/422 do próprio endpoint.

    Dedupe pela mesma disciplina do recon bootstrap (method + normalized_url;
    params por endpoint+name+location).
    """
    import json as _json
    from urllib.parse import urljoin, urlparse

    from app.models.models import OffensiveAsset, OffensiveEndpoint, OffensiveParameter

    counts = {"endpoints_discovered": 0, "params_discovered": 0, "external_assets": 0}
    base_url = str(target or "").strip()
    if not base_url:
        return counts
    parsed_base = urlparse(base_url if base_url.startswith(("http://", "https://")) else f"http://{base_url}")
    base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    base_host = (parsed_base.hostname or "").lower()

    existing_eps = (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == int(job.id))
        .all()
    )
    by_key = {(str(ep.method or "GET").upper(), str(ep.normalized_url or "")): ep for ep in existing_eps}
    existing_params = (
        db.query(OffensiveParameter)
        .filter(OffensiveParameter.scan_job_id == int(job.id))
        .all()
    )
    param_keys = {(int(p.endpoint_id), str(p.name or ""), str(p.location or "")) for p in existing_params}
    existing_assets = (
        db.query(OffensiveAsset)
        .filter(OffensiveAsset.scan_job_id == int(job.id))
        .all()
    )
    external_hosts = {
        str(a.host or "").lower()
        for a in existing_assets
        if str(a.asset_type or "") == "related_external"
    }
    scan_id = int(job.id)
    tool_name = str(tool)

    MAX_EXTERNAL_ASSETS = 40
    MAX_AUDIT_FACTS = 6

    def _add_external_asset(host: str, url: str, context: str) -> None:
        """Host externo que o código da aplicação declara → OffensiveAsset.

        A aplicação declara a própria arquitetura — esses hosts entram no
        authorized_scope do scan (scan_scope.authorized_scope_for_scan) e a
        LLM do planner é quem analisa e classifica cada um. A expansão é
        auditável via fact [asset_externo].
        """
        host = str(host or "").strip().lower()
        if not host or host == base_host or host.endswith(f".{base_host}"):
            return  # mesmo domínio — já coberto pelo recon de escopo
        if host in external_hosts or len(external_hosts) >= MAX_EXTERNAL_ASSETS:
            return
        external_hosts.add(host)
        db.add(OffensiveAsset(
            scan_job_id=scan_id,
            asset_type="related_external",
            host=host[:255],
            url=str(url or "")[:2000],
            root_domain="",
            in_scope=True,
            source_tool=tool_name,
            confidence=65,
            asset_metadata={
                "declared_by": "application_code",
                "context": str(context or "")[:160],
                "scope_note": "host declarado pela propria aplicacao; adicionado ao authorized_scope do scan",
            },
        ))
        db.flush()
        counts["external_assets"] += 1
        if counts["external_assets"] <= MAX_AUDIT_FACTS:
            record_fact(
                db,
                scan_id,
                summary=f"[asset_externo] aplicação declara host externo: {host}",
                detail=f"via {tool_name} | url={str(url or '')[:200]} | contexto={str(context or '')[:200]}",
                confidence="observed",
                family_id="recon",
                emit_event=True,
            )

    def _add_endpoint(url: str, method: str):
        url = str(url or "").strip()
        if not url.startswith(("http://", "https://")):
            url = urljoin(base_origin + "/", url.lstrip("/"))
        method = str(method or "GET").upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            method = "GET"
        normalized = _normalized(url)[:1000]
        key = (method, normalized)
        ep = by_key.get(key)
        if ep is not None:
            return ep
        ep = OffensiveEndpoint(
            scan_job_id=scan_id,
            url=url[:4000],
            normalized_url=normalized,
            method=method,
            source_tool=tool_name,
            discovered_from=base_url[:4000],
            confidence=70,
            tags=["probe_discovery"],
        )
        db.add(ep)
        db.flush()
        by_key[key] = ep
        counts["endpoints_discovered"] += 1
        return ep

    def _add_param(ep, name: str, location: str, sample: str = "") -> None:
        name = str(name or "").strip()[:160]
        if not name:
            return
        location = str(location or "query")[:40]
        key = (int(ep.id), name, location)
        if key in param_keys:
            return
        param_keys.add(key)
        db.add(OffensiveParameter(
            scan_job_id=scan_id,
            endpoint_id=int(ep.id),
            name=name,
            location=location,
            sample_value=str(sample or "")[:400],
            source_tool=tool_name,
        ))
        counts["params_discovered"] += 1

    def _json_lines() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for raw in str(stdout or "").splitlines():
            line = raw.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = _json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
        return out

    if tool == "js-harvest-probe":
        path_to_ep: dict[str, Any] = {}
        for obj in _json_lines():
            if str(obj.get("type") or "") != "endpoint":
                continue
            path = str(obj.get("path") or "").strip()
            if not path:
                continue
            ep = _add_endpoint(path, str(obj.get("method") or "GET"))
            path_to_ep[path] = ep
        for obj in _json_lines():
            if str(obj.get("type") or "") != "param":
                continue
            path = str(obj.get("path") or "").strip()
            ep = path_to_ep.get(path)
            if ep is None:
                continue
            location = "query" if str(ep.method or "GET").upper() == "GET" else "body"
            for field in list(obj.get("fields") or [])[:20]:
                _add_param(ep, str(field), location)
        for obj in _json_lines():
            if str(obj.get("type") or "") != "external_ref":
                continue
            _add_external_asset(
                str(obj.get("host") or ""),
                str(obj.get("url") or ""),
                str(obj.get("context") or ""),
            )
    elif tool == "runtime-harvest-probe":
        objs = _json_lines()
        payload = objs[-1] if objs else {}
        for req in list(payload.get("api_requests") or [])[:100]:
            url = str(req.get("url") or "").strip()
            if not url:
                continue
            ep = _add_endpoint(url, str(req.get("method") or "GET"))
            post_data = req.get("postData")
            body_keys: list[str] = []
            if isinstance(post_data, str) and post_data.strip().startswith("{"):
                try:
                    parsed_body = _json.loads(post_data)
                    if isinstance(parsed_body, dict):
                        body_keys = [str(k) for k in parsed_body.keys()][:20]
                except ValueError:
                    body_keys = []
            for key in body_keys:
                _add_param(ep, key, "body")
        for ref in list(payload.get("external_refs") or [])[:40]:
            _add_external_asset(
                str(ref.get("host") or ""),
                str(ref.get("url") or ""),
                f"xhr {str(ref.get('method') or 'GET')}",
            )
    elif tool == "param-infer-probe":
        normalized_target = _normalized(base_url)[:1000]
        for obj in _json_lines():
            param = str(obj.get("param") or "").strip()
            if not param:
                continue
            location = str(obj.get("location") or "query")
            method = "GET" if location == "query" else "POST"
            ep = by_key.get((method, normalized_target)) or by_key.get(("GET", normalized_target))
            if ep is None:
                ep = _add_endpoint(base_url, method)
            _add_param(ep, param, location, str(obj.get("evidence") or "")[:400])

    return counts


def _bind_proof_artifacts(
    db,
    job: ScanJob,
    intent: ScanIntent,
    tool: str,
    target: str,
    command: str,
    proofs: list[dict[str, Any]],
    stdout: str,
    execution_context: str,
) -> None:
    """Vínculo sistemático evidência ↔ finding: cada proof parseado vira um
    EvidenceArtifact em papel ``proof`` (payload + request/response de exploit)
    ligado ao finding recém-persistido, com bind de papéis e verificação
    mecânica — o invariante "finding confirmado com evidência proof" só fecha
    com isso. Nunca derruba a execução: falha vira log, não blocked.
    """
    try:
        from app.models.models import EvidenceArtifact, Finding
        from app.services.exploration.evidence_roles import bind_evidence_to_finding, verify_finding_evidence

        findings = (
            db.query(Finding)
            .filter(Finding.scan_job_id == int(job.id), Finding.tool == f"exploration:{tool}")
            .order_by(Finding.id.desc())
            .limit(max(len(proofs), 1) * 2)
            .all()
        )
        if not findings:
            return
        lines = [line for line in str(stdout or "").splitlines() if line.strip()]
        for finding in findings:
            details = dict(finding.details or {})
            anchor = str(details.get("evidence") or "")
            proof = next(
                (p for p in proofs if str(p.get("matched_at") or "")[:200] and str(p.get("matched_at"))[:200] in anchor),
                proofs[0] if proofs else None,
            )
            if proof is None:
                continue
            matched = str(proof.get("matched_at") or "")[:400]
            excerpt_idx = next((i for i, line in enumerate(lines) if matched[:80] and matched[:80] in line), -1)
            response_excerpt = lines[excerpt_idx][:2000] if excerpt_idx >= 0 else matched[:2000]
            artifact = EvidenceArtifact(
                scan_job_id=int(job.id),
                finding_id=int(finding.id),
                skill_id=f"exploration.intent.{intent.id}",
                tool_name=tool,
                target=target[:2000],
                execution_context=str(execution_context or "external"),
                artifact_type="exploit_output",
                validation_status="confirmed",
                confidence_score=90,
                exploit_request={"command": command, "target": target[:2000]},
                exploit_response_ref=response_excerpt,
                payload=str(proof.get("template") or "")[:400],
                diff_summary=matched[:2000] or None,
                reproduction_steps=[command] if command else [],
                artifact_metadata={"intent_id": int(intent.id), "proof": {k: str(v)[:300] for k, v in proof.items()}},
            )
            db.add(artifact)
            db.flush()
            bind_summary = bind_evidence_to_finding(db, finding)
            verification = verify_finding_evidence(db, finding)
            details["evidence_binding"] = bind_summary
            details["evidence_verification"] = verification
            finding.details = details
            db.flush()
    except Exception:  # noqa: BLE001 — evidência rica nunca derruba o intent
        logger.exception("exploration executor: bind de evidência falhou intent=%s", intent.id)


def _persist_action_findings(
    db,
    job: ScanJob,
    intent: ScanIntent,
    tool: str,
    target: str,
    command: str,
    proofs: list[dict[str, Any]],
    execution_context: str,
) -> int:
    """Promove proofs parseados a findings com proveniência do grafo."""
    family_id = str(intent.family_id or "outros")
    raw: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for proof in proofs:
        key = (str(proof.get("template")), str(proof.get("matched_at"))[:200])
        if key in seen:
            continue
        seen.add(key)
        severity = str(proof.get("severity") or "medium").lower()
        raw.append({
            "title": f"{family_id} (exploration_confirmed): {target[:100]}",
            "severity": severity,
            "risk_score": 8 if severity in {"high", "critical"} else 5,
            "details": {
                "tool": tool,
                "asset": target,
                "matched_at": target,
                "kind": f"exploration_{family_id}_confirmed",
                "evidence": f"[{tool}] {proof.get('template')}: {str(proof.get('matched_at'))[:240]}",
                "template": str(proof.get("template") or ""),
                "command": command,
                "verification_status": "confirmed",
                "vuln_family": family_id,
                "execution_context": str(execution_context or "external"),
                "discovery_method": (
                    "ação decidida pelo planner LLM do grafo de exploração "
                    f"(intent #{intent.id}), executada diretamente no Kali"
                ),
            },
        })
    if not raw:
        return 0
    try:
        from app.services.findings_extractor import persist_finding_dicts

        return int(persist_finding_dicts(
            db, job, raw,
            default_tool=f"exploration:{tool}",
            default_target=str(getattr(job, "target_query", "") or ""),
            source_item=None,
        ) or 0)
    except Exception:  # noqa: BLE001
        logger.exception("exploration executor: persist findings falhou intent=%s", intent.id)
        return 0


def run_open_intents(
    db,
    job: ScanJob,
    *,
    limit: int | None = None,
    execution_context: str = "external",
    max_workers: int | None = None,
) -> list[dict[str, Any]]:
    """Consome até ``limit`` intents da fronteira do scan.

    Throughput do loop: os claims são feitos em CAS na sessão do tick e
    commitados ANTES do despacho; a execução roda em threads com sessão
    própria (``exploration_parallel_executions``), porque o trabalho é
    I/O-bound — o poll HTTP ao kali-runner, que já serializa de verdade nas
    lanes fast/slow. Sem o commit intermediário, a sessão do tick seguraria
    ``state=running`` não commitado e sobrescreveria o terminal gravado pela
    thread no commit final.
    """
    from app.core.config import settings

    if limit is None:
        limit = int(settings.exploration_drain_limit or MAX_INTENTS_PER_SWEEP)
    if max_workers is None:
        max_workers = max(1, int(settings.exploration_parallel_executions or 1))

    claimed: list[ScanIntent] = []
    for _ in range(int(limit)):
        intent = claim_next_intent(db, int(job.id))
        if not intent:
            break
        claimed.append(intent)
    if not claimed:
        return []

    if max_workers <= 1 or len(claimed) <= 1:
        return [
            execute_intent(db, job, intent, execution_context=execution_context)
            for intent in claimed
        ]
    claimed_ids = [int(intent.id) for intent in claimed]

    # Publica os claims (open→running) antes das threads lerem as linhas.
    db.commit()

    from concurrent.futures import ThreadPoolExecutor

    from app.db.session import SessionLocal

    scan_id = int(job.id)

    def _run_claimed(intent_id: int) -> dict[str, Any]:
        thread_db = SessionLocal()
        try:
            thread_job = thread_db.get(ScanJob, scan_id)
            thread_intent = thread_db.get(ScanIntent, intent_id)
            if thread_job is None or thread_intent is None:
                return {"intent_id": intent_id, "terminal": "blocked", "reason": "row_gone"}
            outcome = execute_intent(thread_db, thread_job, thread_intent, execution_context=execution_context)
            thread_db.commit()
            return outcome
        except Exception:  # noqa: BLE001 — uma thread falha sem derrubar o dreno
            thread_db.rollback()
            logger.exception("exploration executor: thread do intent %s falhou", intent_id)
            return {"intent_id": intent_id, "terminal": "blocked", "reason": "executor_thread_error"}
        finally:
            thread_db.close()

    with ThreadPoolExecutor(max_workers=int(max_workers), thread_name_prefix="exploration-exec") as pool:
        return list(pool.map(_run_claimed, claimed_ids))


def sweep_zombie_intents(db, scan_job_id: int, *, max_age_minutes: int = 30) -> list[int]:
    """Intent running sem atividade > max_age ⇒ exhausted (trabalho recuperável)."""
    from sqlalchemy import and_

    now = datetime.now()
    zombies = (
        db.query(ScanIntent)
        .filter(and_(ScanIntent.scan_job_id == int(scan_job_id), ScanIntent.state == "running"))
        .all()
    )
    swept: list[int] = []
    for intent in zombies:
        updated_at = getattr(intent, "updated_at", None) or getattr(intent, "created_at", None) or now
        age_minutes = (now - updated_at).total_seconds() / 60.0
        if age_minutes < max_age_minutes:
            continue
        intent.state = "exhausted"
        intent.output_conclusion = (intent.output_conclusion or "") + " | zombie sweep: sem atividade"
        db.add(ScanPlannerEvent(
            scan_job_id=int(scan_job_id),
            kind="intent_exhausted",
            intent_id=int(intent.id),
            detail=f"zombie sweep após {int(age_minutes)}min sem atividade",
            fact_ids=list(intent.fact_ids or []),
        ))
        db.flush()
        swept.append(int(intent.id))
    return swept



# ── Recon dirigido pelo grafo (fluxo attacker) ───────────────────────────────

RECON_MAX_ENDPOINTS = 500
RECON_TIME_BUDGET_SECONDS = 240
RECON_TIMEOUT_SECONDS = 10

_STATIC_PAGE_EXT = (".css", ".js", ".png", ".gif", ".ico", ".jpg", ".jpeg", ".svg", ".woff", ".woff2", ".map")


def _parse_page(body: str, page_url: str, base_host: str, links: dict[str, str], form_fields: dict[str, list[str]]) -> None:
    """Extrai links (GET) e forms (method real + campos) de uma página."""
    import re
    from urllib.parse import urljoin, urlparse

    for raw in re.findall(r"(?:href|src|action)\s*=\s*[\"']([^\"'#]+)[\"']", body, flags=re.I):
        url = urljoin(page_url, raw)
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            continue
        if (parsed.hostname or "") != base_host:
            continue
        url = url.split("#", 1)[0]
        if url in links:
            continue
        links[url] = "GET"
        if len(links) >= RECON_MAX_ENDPOINTS:
            break
    # Forms: method real (POST importa para o mapa de superfície) + campos
    # (input name) viram parâmetros atacáveis do endpoint do action.
    for form_tag in re.findall(r"<form\b[^>]*>", body, flags=re.I)[:RECON_MAX_ENDPOINTS]:
        action_m = re.search(r"action\s*=\s*[\"']([^\"']*)[\"']", form_tag, flags=re.I)
        method_m = re.search(r"method\s*=\s*[\"']([a-zA-Z]+)[\"']", form_tag, flags=re.I)
        url = urljoin(page_url, (action_m.group(1) if action_m else "") or page_url).split("#", 1)[0]
        if (urlparse(url).hostname or "") != base_host or len(links) >= RECON_MAX_ENDPOINTS:
            continue
        links[url] = str(method_m.group(1) if method_m else "GET").upper()
        idx = body.find(form_tag)
        segment = body[idx : idx + 5000] if idx >= 0 else ""
        end = segment.lower().find("</form>")
        if end >= 0:
            segment = segment[:end]
        inputs = re.findall(r"<input[^>]*name\s*=\s*[\"']([^\"']+)[\"']", segment, flags=re.I)
        if inputs:
            fields = form_fields.setdefault(url, [])
            for name in inputs[:10]:
                if name not in fields:
                    fields.append(name)

# Headers que viram evidência de fingerprint/config (valor truncado no fact).
_RECON_EVIDENCE_HEADERS = (
    "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
    "x-frame-options", "content-security-policy", "strict-transport-security",
    "x-content-type-options", "set-cookie",
)


def _normalized(url: str) -> str:
    from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

    parsed = urlparse(url)
    query = urlencode(sorted(parse_qsl(parsed.query)))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", query, ""))


def _merge_discovered_urls(stdout: str, base_host: str, links: dict[str, str]) -> int:
    """Merge URLs descobertas por ferramentas Kali (katana/gau) no mapa.

    Só mesmos host, esquema http(s), assets estáticos fora — mesma disciplina
    do crawl BFS. Retorna quantas URLs novas entraram.
    """
    from urllib.parse import urlparse

    added = 0
    for line in str(stdout or "").splitlines():
        url = line.strip()
        if not url.startswith(("http://", "https://")):
            continue
        url = url.split("#", 1)[0]
        parsed = urlparse(url)
        if (parsed.hostname or "") != base_host:
            continue
        if parsed.path.lower().endswith(_STATIC_PAGE_EXT):
            continue
        if url in links or len(links) >= RECON_MAX_ENDPOINTS:
            continue
        links[url] = "GET"
        added += 1
    return added


def _deep_discovery_via_kali(db, job: ScanJob, base_url: str, base_host: str, links: dict[str, str]) -> dict[str, int]:
    """Recon profundo com as ferramentas de descoberta do Kali.

    O crawl BFS regex-based não vê SPA/JS-renderizado nem URLs históricas:
    - katana (headless): crawl renderizando JS — descobre rotas de SPA;
    - gau (wayback/commoncrawl): URLs históricas, muitas com parâmetros
      (é onde moram os endpoints esquecidos que ninguém mais testa).
    Budgets apertados para não travar o tick; falha de uma não impede a outra.
    """
    from app.services.kali_executor import execute_via_kali

    stats = {"katana_urls": 0, "gau_urls": 0}
    for tool, max_wait in (("katana", 150), ("gau", 90)):
        if len(links) >= RECON_MAX_ENDPOINTS:
            break
        try:
            result = execute_via_kali(
                tool,
                base_url,
                scan_id=int(job.id),
                max_wait=max_wait,
                skill_context={"skill_id": "exploration.recon.deep", "family_id": ""},
            )
        except Exception:  # noqa: BLE001 — descoberta profunda nunca derruba o recon
            logger.debug("deep discovery %s falhou", tool, exc_info=True)
            continue
        if str(result.get("status") or "") != "executed":
            continue
        stats[f"{tool}_urls"] = _merge_discovered_urls(str(result.get("stdout") or ""), base_host, links)
    return stats


def run_recon_bootstrap(
    db,
    job: ScanJob,
    intent: ScanIntent,
    *,
    auth_headers: dict[str, str] | None = None,
    tag: str = "exploration_recon",
) -> dict[str, Any]:
    """Recon dirigido pelo grafo: raiz + crawl BFS de TODAS as páginas
    internas, com extração de forms e campos — a superfície real que o
    planner usa para mirar (login POST com username/password, buscas
    parametrizadas, etc.). Restrito ao host do alvo autorizado.

    Com ``auth_headers`` (recon autenticado pós-login), o mesmo crawl roda
    com a sessão descartável e os endpoints novos são marcados
    ``authenticated`` — território de IDOR/BOLA/privesc.
    """
    import requests
    from urllib.parse import urljoin, urlparse, parse_qsl

    from app.models.models import OffensiveEndpoint, OffensiveParameter

    base_url = str(dict(intent.surface or {}).get("url") or getattr(job, "target_query", "") or "").strip()
    if not base_url:
        return {"skipped": True, "reason": "no_targets"}
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"
    base_host = urlparse(base_url).hostname or ""

    try:
        response = requests.get(base_url, timeout=RECON_TIMEOUT_SECONDS, allow_redirects=True, headers=auth_headers or {})
    except Exception as exc:  # noqa: BLE001 — alvo inalcançável é razão de blocked
        return {"error": f"recon probe falhou: {type(exc).__name__}: {str(exc)[:120]}"}

    status_code = int(response.status_code)
    content_type = str(response.headers.get("content-type") or "")
    evidence_headers = {
        key: str(response.headers.get(key) or "")[:200]
        for key in _RECON_EVIDENCE_HEADERS
        if response.headers.get(key)
    }

    links: dict[str, str] = {}
    form_fields: dict[str, list[str]] = {}
    visited = {base_url}
    _parse_page(str(response.text or "")[:200000], base_url, base_host, links, form_fields)
    links.pop(base_url, None)

    # Crawl BFS em TODAS as páginas internas descobertas (assets estáticos
    # fora), limitado apenas pelo teto de endpoints e pelo budget de tempo —
    # um mapa parcial da superfície cega o planner.
    import time as _time

    started_at = _time.monotonic()
    pages_crawled = 0
    queue = [url for url, method in links.items() if method == "GET"]
    cursor = 0
    while cursor < len(queue):
        if len(links) >= RECON_MAX_ENDPOINTS:
            break
        if _time.monotonic() - started_at >= RECON_TIME_BUDGET_SECONDS:
            break
        page = queue[cursor]
        cursor += 1
        if page in visited or urlparse(page).path.lower().endswith(_STATIC_PAGE_EXT):
            continue
        visited.add(page)
        try:
            sub = requests.get(page, timeout=RECON_TIMEOUT_SECONDS, allow_redirects=True, headers=auth_headers or {})
        except Exception:  # noqa: BLE001 — página individual falha sem derrubar o recon
            continue
        if "html" not in str(sub.headers.get("content-type") or "").lower():
            continue
        pages_crawled += 1
        before = set(links)
        _parse_page(str(sub.text or "")[:200000], page, base_host, links, form_fields)
        for new_url, new_method in links.items():
            if new_url not in before and new_method == "GET" and new_url not in visited:
                queue.append(new_url)

    # Recon profundo: crawl BFS regex não vê SPA/JS nem URLs históricas —
    # katana (headless) e gau (wayback) completam o mapa. Só no recon anônimo
    # inicial; o recon autenticado reusa o BFS com a sessão (custo/benefício).
    deep_stats = {"katana_urls": 0, "gau_urls": 0}
    if not auth_headers:
        deep_stats = _deep_discovery_via_kali(db, job, base_url, base_host, links)

    # Dedupe contra endpoints já persistidos (constraint scan+method+url+auth).
    existing = {
        (str(row.method or "GET").upper(), str(row.normalized_url or ""))
        for row in db.query(OffensiveEndpoint).filter(OffensiveEndpoint.scan_job_id == int(job.id)).all()
    }
    endpoints_created = 0
    params_created = 0
    all_urls = [base_url, *links.keys()]
    for url in all_urls:
        method = "GET" if url == base_url else links.get(url, "GET")
        normalized = _normalized(url)[:1000]
        if (method, normalized) in existing:
            continue
        endpoint = OffensiveEndpoint(
            scan_job_id=int(job.id),
            url=url[:4000],
            normalized_url=normalized,
            method=method,
            status_code=status_code if url == base_url else None,
            content_type=content_type[:160] if url == base_url else None,
            source_tool="exploration-recon",
            discovered_from=base_url[:4000],
            confidence=70,
            tags=[tag] + (["authenticated"] if auth_headers else []),
        )
        db.add(endpoint)
        db.flush()
        existing.add((method, normalized))
        endpoints_created += 1
        for name, value in parse_qsl(urlparse(url).query)[:10]:
            db.add(OffensiveParameter(
                scan_job_id=int(job.id),
                endpoint_id=int(endpoint.id),
                name=str(name)[:160],
                location="query",
                sample_value=str(value)[:400],
                source_tool="exploration-recon",
            ))
            params_created += 1
        for field in form_fields.get(url, [])[:10]:
            db.add(OffensiveParameter(
                scan_job_id=int(job.id),
                endpoint_id=int(endpoint.id),
                name=str(field)[:160],
                location="form",
                sample_value="",
                source_tool="exploration-recon",
            ))
            params_created += 1

    import json as _json

    record_fact(
        db,
        int(job.id),
        summary=(
            f"recon{' autenticado' if auth_headers else ''}: raiz {base_url} HTTP {status_code}; "
            f"{len(evidence_headers)} headers de fingerprint; "
            f"{endpoints_created} endpoints/{params_created} parâmetros descobertos "
            f"({pages_crawled} páginas crawladas"
            + (f", katana +{deep_stats['katana_urls']}, gau +{deep_stats['gau_urls']}" if not auth_headers else "")
            + ")"
        ),
        detail=_json.dumps({
            "url": base_url,
            "status_code": status_code,
            "content_type": content_type,
            "headers": evidence_headers,
            "endpoints_discovered": endpoints_created,
            "params_discovered": params_created,
            "pages_crawled": pages_crawled,
            "authenticated": bool(auth_headers),
            "katana_urls": deep_stats["katana_urls"],
            "gau_urls": deep_stats["gau_urls"],
        })[:3900],
        evidence=_json.dumps({"http": {"status": status_code, "headers": evidence_headers}})[:3900],
        confidence="observed",
        negative=False,
        intent_id=int(intent.id),
        emit_event=False,
    )

    return {
        "status": "ok",
        "conclusion": (
            f"raiz HTTP {status_code} ({content_type or 'sem content-type'}); "
            f"endpoints={endpoints_created} params={params_created} pages={pages_crawled}"
            + (f" katana+{deep_stats['katana_urls']} gau+{deep_stats['gau_urls']}" if not auth_headers else " autenticado")
            + f"; server={evidence_headers.get('server', 'n/a')}"
        ),
        "endpoints_discovered": endpoints_created,
        "params_discovered": params_created,
    }
