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

logger = logging.getLogger(__name__)

MAX_INTENTS_PER_SWEEP = 3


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
    """Despacha um intent claimed e grava o terminal rico + facts + evento."""
    from app.services.family_test_runner import run_guided_family_or_dedicated

    family_id = str(intent.family_id or "").strip()
    result: dict[str, Any]
    try:
        intent_type = str(dict(intent.intent_metadata or {}).get("type") or "")
        if intent_type == "recon_bootstrap":
            result = run_recon_bootstrap(db, job, intent)
        elif family_id:
            result = run_guided_family_or_dedicated(db, job, family_id, execution_context=execution_context)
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

    # recon_bootstrap: a descoberta em si é o resultado — não é "probe sem prova".
    is_recon = str(dict(intent.intent_metadata or {}).get("type") or "") == "recon_bootstrap"
    negative = terminal == "done" and not _has_proof(result) and not is_recon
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


def run_open_intents(db, job: ScanJob, *, limit: int = MAX_INTENTS_PER_SWEEP, execution_context: str = "external") -> list[dict[str, Any]]:
    """Consome até ``limit`` intents da fronteira do scan."""
    outcomes: list[dict[str, Any]] = []
    for _ in range(int(limit)):
        intent = claim_next_intent(db, int(job.id))
        if not intent:
            break
        outcomes.append(execute_intent(db, job, intent, execution_context=execution_context))
    return outcomes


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

RECON_MAX_ENDPOINTS = 30
RECON_TIMEOUT_SECONDS = 10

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


def run_recon_bootstrap(db, job: ScanJob, intent: ScanIntent) -> dict[str, Any]:
    """Recon leve dirigido pelo grafo: probe da raiz + descoberta de links.

    Persiste a superfície (OffensiveEndpoint/OffensiveParameter) que alimenta
    a materialização de family goals e grava um fact com a evidência bruta
    (status/headers) — o gatilho com conteúdo que acorda o planner.
    Restrito ao host do alvo autorizado.
    """
    import re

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
        response = requests.get(base_url, timeout=RECON_TIMEOUT_SECONDS, allow_redirects=True)
    except Exception as exc:  # noqa: BLE001 — alvo inalcançável é razão de blocked
        return {"error": f"recon probe falhou: {type(exc).__name__}: {str(exc)[:120]}"}

    status_code = int(response.status_code)
    content_type = str(response.headers.get("content-type") or "")
    evidence_headers = {
        key: str(response.headers.get(key) or "")[:200]
        for key in _RECON_EVIDENCE_HEADERS
        if response.headers.get(key)
    }
    body = str(response.text or "")[:200000]

    # Descoberta de links restringida ao host do alvo (mesmo host autorizado).
    links: dict[str, str] = {}
    for raw in re.findall(r"(?:href|src|action)\s*=\s*[\"']([^\"'#]+)[\"']", body, flags=re.I):
        url = urljoin(base_url, raw)
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            continue
        if (parsed.hostname or "") != base_host:
            continue
        url = url.split("#", 1)[0]
        if url == base_url or url in links:
            continue
        links[url] = "GET"
        if len(links) >= RECON_MAX_ENDPOINTS:
            break
    # Forms dão method real (POST importa para o mapa de superfície) — o method
    # do form sobrescreve o GET default que o regex de links inferiu do action.
    for form_action, form_method in re.findall(
        r"<form[^>]*action\s*=\s*[\"']([^\"']*)[\"'][^>]*method\s*=\s*[\"']([a-zA-Z]+)[\"']",
        body, flags=re.I,
    )[:RECON_MAX_ENDPOINTS]:
        url = urljoin(base_url, form_action or base_url).split("#", 1)[0]
        if (urlparse(url).hostname or "") == base_host and len(links) < RECON_MAX_ENDPOINTS:
            links[url] = str(form_method or "GET").upper()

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
            tags=["exploration_recon"],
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

    import json as _json

    record_fact(
        db,
        int(job.id),
        summary=(
            f"recon: raiz {base_url} HTTP {status_code}; "
            f"{len(evidence_headers)} headers de fingerprint; "
            f"{endpoints_created} endpoints/{params_created} parâmetros descobertos"
        ),
        detail=_json.dumps({
            "url": base_url,
            "status_code": status_code,
            "content_type": content_type,
            "headers": evidence_headers,
            "endpoints_discovered": endpoints_created,
            "params_discovered": params_created,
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
            f"endpoints={endpoints_created} params={params_created}; "
            f"server={evidence_headers.get('server', 'n/a')}"
        ),
        "endpoints_discovered": endpoints_created,
        "params_discovered": params_created,
    }
