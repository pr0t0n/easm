"""Family Test Runner — engine genérica de execução guiada pelos skill books.

Bug estrutural que este módulo corrige: antes, cada família de teste tinha a
estratégia HARDcoded em probes python ou despachos fixos — o conhecimento
consolidado nos livros de skill (H1) não dirigia a execução. Agora:

  - o LIVRO da família (skill_book.raw_extraction.skill_book.playbook) define
    O QUE rodar: validators (ferramenta + stage), superfícies, prova exigida,
    evidence bar, técnicas rankeadas pelos relatórios H1;
  - este runner só resolve MECÂNICA: traduz surface_kinds em queries sobre o
    inventário ofensivo, despacha o validator ao Kali (execute_via_kali), faz
    parse da prova e persiste finding com proveniência (guided_by_skill_book).

Sem livro/playbook a família NÃO executa (skipped) — a fonte de verdade é a
biblioteca de aprendizado, não o código. Famílias com engine dedicada
(DEDICATED_ENGINES, ex.: sqli → sqlmap schema proof) não passam pelo genérico.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Famílias com engine dedicada — o genérico NÃO roda para elas (o dispatcher
# chama a engine própria, que também é guiada pelo livro).
DEDICATED_ENGINES: dict[str, str] = {
    "sqli": "app.services.sqli_exfiltration_proof:run_sqli_exfiltration_proof_for_scan",
}

_MAX_ENDPOINTS_SCAN = 400
_DEFAULT_MAX_WAIT = 1200
_MAX_PROOFS = 50

_URL_PARAM_KEYS = re.compile(r"url|uri|link|callback|webhook|feed|image|avatar|fetch|proxy|load|src|host", re.I)
_REDIRECT_PARAM_KEYS = re.compile(r"next|redirect|redirect_uri|return|returnto|continue|dest|destination|target|goto|forward", re.I)
_FILE_PARAM_KEYS = re.compile(r"file|path|page|include|template|doc|document|folder|filename|download|view", re.I)
_AUTH_PATH = re.compile(r"login|signin|sign-in|auth|token|oauth|session|register|signup|password|reset", re.I)
_ADMIN_PATH = re.compile(r"admin|manage|dashboard|internal|backoffice|panel", re.I)
_UPLOAD_PATH = re.compile(r"upload|import|attach|file", re.I)
_GRAPHQL_PATH = re.compile(r"graphql|graphiql|gql", re.I)
_CHAT_PATH = re.compile(r"chat|assistant|bot|/ai|llm|prompt", re.I)
_OBJECT_ID_PATH = re.compile(r"/\d+(?:[/?#]|$)")


# ── Parsers de prova (mecânica — registry por nome) ──────────────────────────

def parse_nuclei_jsonl(stdout: str) -> list[dict[str, Any]]:
    """Linhas JSONL do nuclei (-jsonl): template-id + matched-at = match."""
    proofs: list[dict[str, Any]] = []
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        template = obj.get("template-id") or obj.get("templateID") or obj.get("id")
        matched = obj.get("matched-at") or obj.get("matched") or obj.get("host")
        if not template or not matched:
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        proofs.append(
            {
                "template": str(template),
                "matched_at": str(matched),
                "severity": str(info.get("severity") or obj.get("severity") or "medium").lower(),
                "name": str(info.get("name") or "")[:160],
            }
        )
        if len(proofs) >= _MAX_PROOFS:
            break
    return proofs


def parse_dalfox_poc(stdout: str) -> list[dict[str, Any]]:
    """Linhas [POC] do dalfox = PoC de execução de XSS."""
    proofs: list[dict[str, Any]] = []
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if "[POC]" not in line:
            continue
        proofs.append({"template": "dalfox-poc", "matched_at": line[:300], "severity": "high", "name": "dalfox execution PoC"})
        if len(proofs) >= _MAX_PROOFS:
            break
    return proofs


def parse_oob_callback(stdout: str) -> list[dict[str, Any]]:
    """Callbacks out-of-band (interactsh): prova de interação do alvo."""
    proofs: list[dict[str, Any]] = []
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if re.search(r"\b(dns|http|smtp)\b", line, re.I) and re.search(r"interaction|callback|received", line, re.I):
            proofs.append({"template": "oob-callback", "matched_at": line[:300], "severity": "high", "name": "out-of-band interaction"})
        if len(proofs) >= _MAX_PROOFS:
            break
    return proofs


def parse_sqlmap_tables(stdout: str) -> list[dict[str, Any]]:
    from app.services.sqli_exfiltration_proof import parse_sqlmap_tables as _parse

    return [
        {"template": "sqlmap-tables", "matched_at": name, "severity": "high", "name": f"table {name}"}
        for name in _parse(stdout)
    ][:_MAX_PROOFS]


_SQLMAP_PARAM_HEADER_RE = re.compile(r"Parameter:\s*(?P<param>\S+)\s*\((?P<method>[A-Z]+)\)")
_SQLMAP_ENTRY_RE = re.compile(
    r"Type:\s*(?P<type>.+?)\n"
    r"\s*Title:\s*(?P<title>.+?)\n"
    r"\s*Payload:\s*(?P<payload>.+?)(?=\n\s*(?:Type:|Parameter:|-{3,})|\Z)",
    re.S,
)


def parse_sqlmap_vulnerable(stdout: str) -> list[dict[str, Any]]:
    """Prova de DETECÇÃO do sqlmap: 'sqlmap identified the following injection
    point(s)' + blocos Parameter/Type/Title/Payload. O sqlmap agrupa por
    parâmetro — um header 'Parameter: q (GET)' seguido de N triplas
    Type/Title/Payload (uma por técnica)."""
    text = str(stdout or "")
    if "is vulnerable" not in text and "injection point(s)" not in text:
        return []
    proofs: list[dict[str, Any]] = []
    headers = list(_SQLMAP_PARAM_HEADER_RE.finditer(text))
    for idx, header in enumerate(headers):
        param = str(header.group("param"))[:80]
        start = header.end()
        end = headers[idx + 1].start() if idx + 1 < len(headers) else len(text)
        segment = text[start:end]
        for entry in _SQLMAP_ENTRY_RE.finditer(segment):
            inj_type = str(entry.group("type")).strip()[:80]
            title = str(entry.group("title")).strip()[:120]
            payload = str(entry.group("payload")).strip()[:300]
            proofs.append({
                "template": f"sqlmap-injection:{inj_type}",
                "matched_at": f"{param}: {title} | payload: {payload}",
                "severity": "high",
                "name": f"SQLi confirmado em '{param}' ({inj_type})",
            })
            if len(proofs) >= _MAX_PROOFS:
                return proofs
    if not proofs:
        for m in re.finditer(r"(\w+) parameter '([^']+)' is vulnerable", text):
            proofs.append({
                "template": "sqlmap-injection",
                "matched_at": f"{m.group(1)} parameter '{m.group(2)}' is vulnerable",
                "severity": "high",
                "name": f"SQLi confirmado em '{m.group(2)}'",
            })
            if len(proofs) >= _MAX_PROOFS:
                break
    return proofs


def _last_json_object(stdout: str) -> dict[str, Any]:
    """Último objeto JSON de uma linha do stdout (probes emitem 1 JSON final)."""
    for raw in reversed(str(stdout or "").splitlines()):
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return {}


def parse_waf_bypass_json(stdout: str) -> list[dict[str, Any]]:
    """JSON final do waf-bypass-probe: cada técnica que passou onde o
    baseline foi barrado é prova de bypass de filtro (WAF/IPS)."""
    obj = _last_json_object(stdout)
    if not obj or not obj.get("bypassed"):
        return []
    proofs: list[dict[str, Any]] = []
    for bypass in list(obj.get("bypasses") or [])[:_MAX_PROOFS]:
        technique = str(bypass.get("technique") or "unknown")[:80]
        status = bypass.get("status")
        proofs.append(
            {
                "template": f"waf-bypass:{technique}",
                "matched_at": f"{technique} status={status}",
                "severity": "high",
                "name": "WAF bypass confirmado",
            }
        )
    return proofs


def parse_variant_replay_json(stdout: str) -> list[dict[str, Any]]:
    """JSON final do variant-replay-probe: variante refletida com status
    não-bloqueado prova que a transformação atravessa o filtro."""
    obj = _last_json_object(stdout)
    results = list(obj.get("results") or [])
    proofs: list[dict[str, Any]] = []
    for item in results:
        if not item.get("reflected"):
            continue
        status = int(item.get("status") or 0)
        if status in {403, 406, 419, 429, 501}:
            continue
        technique = str(item.get("technique") or "unknown")[:80]
        proofs.append(
            {
                "template": f"variant-reflect:{technique}",
                "matched_at": f"{technique} status={status}",
                "severity": "medium",
                "name": "Variante de payload refletida",
            }
        )
        if len(proofs) >= _MAX_PROOFS:
            break
    return proofs


PARSERS = {
    "nuclei_jsonl": parse_nuclei_jsonl,
    "dalfox_poc": parse_dalfox_poc,
    "oob_callback": parse_oob_callback,
    "sqlmap_tables": parse_sqlmap_tables,
    "sqlmap_vulnerable": parse_sqlmap_vulnerable,
    "waf_bypass_json": parse_waf_bypass_json,
    "variant_replay_json": parse_variant_replay_json,
}


def parser_name_for_tool(tool: str) -> str:
    """Tool → parser de prova (mecânica). Sem parser = sem promoção de finding."""
    name = str(tool or "").strip().lower()
    if name.startswith("nuclei"):
        return "nuclei_jsonl"
    if name.startswith("dalfox"):
        return "dalfox_poc"
    if name == "sqlmap":
        return "sqlmap_vulnerable"
    if name == "sqlmap-schema-enum":
        return "sqlmap_tables"
    if name == "interactsh-client":
        return "oob_callback"
    if name == "waf-bypass-probe":
        return "waf_bypass_json"
    if name == "variant-replay-probe":
        return "variant_replay_json"
    return ""


# ── Resolução de superfícies (mecânica sobre o inventário ofensivo) ──────────

def _endpoint_rows(db: Session, job: Any) -> list[Any]:
    from app.models.models import OffensiveEndpoint

    return (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == job.id)
        .order_by(OffensiveEndpoint.id.asc())
        .limit(_MAX_ENDPOINTS_SCAN)
        .all()
    )


def resolve_surfaces(
    db: Session,
    job: Any,
    surface_kinds: list[str],
    *,
    limit_per_kind: int = 5,
) -> list[dict[str, str]]:
    """Traduz os surface_kinds do playbook em alvos concretos do inventário.

    Retorna [{"url", "kind", "method"}] deduplicados por URL. A SELEÇÃO dos
    kinds vem do livro; aqui só existe a mecânica de classificação.
    """
    kinds = {str(k) for k in (surface_kinds or [])}
    surfaces: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    per_kind: dict[str, int] = {}

    def emit(url: str, kind: str, method: str = "GET") -> None:
        url = str(url or "").strip()
        if not url or (kind, url) in seen:
            return
        if per_kind.get(kind, 0) >= limit_per_kind:
            return
        seen.add((kind, url))
        per_kind[kind] = per_kind.get(kind, 0) + 1
        surfaces.append({"url": url, "kind": kind, "method": method})

    base_url = str(getattr(job, "target_query", "") or "").strip()

    for kind in sorted(kinds):
        if kind in {"base_url", "headers"} and base_url:
            emit(base_url, kind)

    try:
        endpoints = _endpoint_rows(db, job)
    except Exception:  # noqa: BLE001
        endpoints = []

    for ep in endpoints:
        url = str(getattr(ep, "url", "") or "")
        method = str(getattr(ep, "method", "GET") or "GET").upper()
        content_type = str(getattr(ep, "content_type", "") or "").lower()
        parsed = urlparse(url)
        path = parsed.path or ""
        query = parse_qs(parsed.query)

        if "parameterized_get" in kinds and method == "GET" and query:
            emit(url, "parameterized_get", method)
        if "post_form" in kinds and method == "POST":
            emit(url, "post_form", method)
        if "post_forms" in kinds and method == "POST":
            emit(url, "post_forms", method)
        if "api_json" in kinds and ("json" in content_type or re.search(r"/api/|/rest/", path, re.I)):
            emit(url, "api_json", method)
        if "url_params" in kinds and any(_URL_PARAM_KEYS.search(k) for k in query):
            emit(url, "url_params", method)
        if "redirect_params" in kinds and any(_REDIRECT_PARAM_KEYS.search(k) for k in query):
            emit(url, "redirect_params", method)
        if "file_params" in kinds and any(_FILE_PARAM_KEYS.search(k) for k in query):
            emit(url, "file_params", method)
        if "auth_endpoints" in kinds and _AUTH_PATH.search(path):
            emit(url, "auth_endpoints", method)
        if "admin_paths" in kinds and _ADMIN_PATH.search(path):
            emit(url, "admin_paths", method)
        if "object_id_endpoints" in kinds and (_OBJECT_ID_PATH.search(path) or "id" in query):
            emit(url, "object_id_endpoints", method)
        if "upload_endpoints" in kinds and _UPLOAD_PATH.search(path):
            emit(url, "upload_endpoints", method)
        if "graphql_endpoints" in kinds and _GRAPHQL_PATH.search(path):
            emit(url, "graphql_endpoints", method)
        if "chat_endpoints" in kinds and _CHAT_PATH.search(path):
            emit(url, "chat_endpoints", method)
        if "xml_body" in kinds and ("xml" in content_type or re.search(r"xml|soap|wsdl", path, re.I)):
            emit(url, "xml_body", method)
        if "websocket_endpoints" in kinds and (url.startswith("ws") or "socket.io" in path):
            emit(url, "websocket_endpoints", method)
    return surfaces


# ── Engine genérica ──────────────────────────────────────────────────────────

def run_family_guided_test(
    db: Session,
    job: Any,
    family_id: str,
    *,
    execution_context: str = "external",
    max_wait: int = _DEFAULT_MAX_WAIT,
    budget_seconds: int | None = None,
) -> dict[str, Any]:
    """Executa os validators Kali do livro da família sobre as superfícies
    resolvidas e promove finding apenas com prova parseada.

    ``budget_seconds`` (exploration layer): teto de tempo do intent. Ao
    estourar, para de despachar novos validators e retorna ``exhausted=True``
    — progresso parcial legítimo, não fracasso (ARTEX: "continue de onde
    parou")."""
    import time

    from app.services.skill_book_service import get_skill_book

    family_id = str(family_id or "")
    result: dict[str, Any] = {
        "family_id": family_id,
        "engine": "skill_book_guided",
        "skipped": False,
        "validators_run": [],
        "findings_created": 0,
    }

    book = get_skill_book(db, family_id)
    if not book:
        result.update({"skipped": True, "reason": "no_skill_book"})
        return result
    playbook = dict(book.get("playbook") or {})
    if not playbook:
        result.update({"skipped": True, "reason": "no_playbook"})
        return result

    guided = {
        "family": family_id,
        "learning_id": book.get("learning_id"),
        "total_reports": int(book.get("total_reports") or 0),
        "book_version": int(book.get("version") or 1),
    }
    result["guided_by_skill_book"] = guided

    validators = sorted(
        (v for v in playbook.get("validators") or [] if v.get("engine") == "kali"),
        key=lambda v: int(v.get("stage") or 1),
    )
    if not validators:
        result.update({"skipped": True, "reason": "no_kali_validators"})
        return result

    max_targets = int(playbook.get("max_targets") or 3)
    surfaces = resolve_surfaces(db, job, list(playbook.get("surface_kinds") or []), limit_per_kind=max_targets)
    result["surfaces_resolved"] = len(surfaces)
    if not surfaces:
        result.update({"skipped": True, "reason": "no_surface"})
        return result

    from app.services.kali_executor import execute_via_kali

    budget_exhausted = False
    started_at = time.monotonic()
    proofs_found: list[dict[str, Any]] = []
    for validator in validators:
        tool = str(validator.get("tool") or "")
        parser_name = parser_name_for_tool(tool)
        parser = PARSERS.get(parser_name)
        if parser is None:
            # Sem parser de prova mecânico para a ferramenta: o validator roda
            # para cobertura/telemetria, mas NUNCA promove finding sozinho.
            parser = lambda _stdout: []  # noqa: E731
        for surface in surfaces[:max_targets]:
            if budget_seconds is not None and time.monotonic() - started_at >= int(budget_seconds):
                budget_exhausted = True
                break
            target = str(surface["url"])
            try:
                kres = execute_via_kali(
                    tool,
                    target,
                    scan_id=getattr(job, "id", None),
                    max_wait=int(max_wait),
                    skill_context={
                        "skill_id": f"skill.family.{family_id}",
                        "guided_by_skill_book": guided,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("family_test_runner %s: dispatch failed tool=%s: %s", family_id, tool, exc)
                kres = {"status": "failed", "stdout": "", "stderr": str(exc)}
            run_record = {
                "tool": tool,
                "stage": int(validator.get("stage") or 1),
                "target": target,
                "surface_kind": surface["kind"],
                "status": str(kres.get("status") or "unknown"),
                "proofs": 0,
            }
            if str(kres.get("status")) == "executed":
                proofs = parser(str(kres.get("stdout") or ""))
                run_record["proofs"] = len(proofs)
                for proof in proofs:
                    proofs_found.append(
                        {
                            **proof,
                            "validator_tool": tool,
                            "surface": surface,
                            "command": str(kres.get("command") or "")[:400],
                        }
                    )
            result["validators_run"].append(run_record)
        if budget_exhausted:
            break

    if budget_exhausted:
        # ARTEX "exhausted": progresso parcial cortado pelo budget do intent —
        # o classify do executor mapeia para o terminal rico `exhausted` e a
        # admissão permite 1 continue, em vez de marcar fracasso/blocked.
        result["exhausted"] = True
        result["reason"] = "intent_budget_exhausted"

    if proofs_found:
        result["findings_created"] = _persist_guided_findings(
            db, job, playbook, guided, proofs_found, execution_context,
        )

    # ── Exploration Layer: facts observed dos proofs (best-effort) ──────────
    try:
        from app.services.exploration.facts import record_fact

        if proofs_found:
            for proof in proofs_found[:5]:
                record_fact(
                    db,
                    int(job.id),
                    summary=f"proof {family_id}: {proof.get('template')} em {str(proof.get('matched_at'))[:150]}",
                    detail=f"validator={proof.get('validator_tool')} command={str(proof.get('command'))[:200]}",
                    confidence="observed",
                    negative=False,
                    family_id=family_id,
                )
        elif result.get("validators_run") and all(
            str(run.get("status")) == "executed" for run in result["validators_run"]
        ):
            record_fact(
                db,
                int(job.id),
                summary=f"{family_id}: {len(result['validators_run'])} validators executados sem prova",
                detail="superfícies=" + str([r.get("target") for r in result["validators_run"]])[:300],
                confidence="observed",
                negative=True,
                family_id=family_id,
            )
    except Exception:  # noqa: BLE001
        pass
    return result


def _persist_guided_findings(
    db: Session,
    job: Any,
    playbook: dict[str, Any],
    guided: dict[str, Any],
    proofs: list[dict[str, Any]],
    execution_context: str,
) -> int:
    family_id = str(playbook.get("family_id") or "")
    label = str(playbook.get("label") or family_id)
    proof_spec = dict(playbook.get("proof") or {})
    evidence_bar = dict(playbook.get("evidence_bar") or {})

    raw: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for proof in proofs:
        key = (str(proof.get("template")), str(proof.get("matched_at"))[:200])
        if key in seen:
            continue
        seen.add(key)
        surface = dict(proof.get("surface") or {})
        url = str(surface.get("url") or proof.get("matched_at") or "")
        evidence = (
            f"[{proof.get('validator_tool')}] {proof.get('template')}: "
            f"{str(proof.get('matched_at'))[:240]}"
        )
        raw.append(
            {
                "title": f"{label} (skillbook_{family_id}_confirmed): {url[:100]}",
                "severity": str(proof.get("severity") or "medium").lower(),
                "risk_score": 8 if str(proof.get("severity")).lower() in {"high", "critical"} else 5,
                "details": {
                    "tool": str(proof.get("validator_tool") or ""),
                    "asset": url,
                    "matched_at": url,
                    "kind": f"skillbook_{family_id}_confirmed",
                    "evidence": evidence,
                    "template": str(proof.get("template") or ""),
                    "command": str(proof.get("command") or ""),
                    "verification_status": "confirmed",
                    "vuln_family": family_id,
                    "execution_context": str(execution_context or "external"),
                    "discovery_method": (
                        f"validator '{proof.get('validator_tool')}' do playbook do skill book "
                        f"(v{guided.get('book_version')}, {guided.get('total_reports')} relatórios H1)"
                    ),
                    "guided_by_skill_book": guided,
                    "chain_tags": list(playbook.get("chain_tags") or []),
                    "proof_signal": str(proof_spec.get("signal") or ""),
                    "evidence_bar_strong": list(evidence_bar.get("strong") or []),
                },
            }
        )
    try:
        from app.services.findings_extractor import persist_finding_dicts

        return int(
            persist_finding_dicts(
                db,
                job,
                raw,
                default_tool="skill_book_guided",
                default_target=str(getattr(job, "target_query", "") or ""),
                source_item=None,
            )
            or 0
        )
    except Exception:  # noqa: BLE001
        logger.exception("family_test_runner: persist failed family=%s", family_id)
        return 0


def run_guided_family_or_dedicated(
    db: Session,
    job: Any,
    family_id: str,
    *,
    execution_context: str = "external",
    max_wait: int = _DEFAULT_MAX_WAIT,
    budget_seconds: int | None = None,
) -> dict[str, Any]:
    """Ponto de entrada do dispatcher: engine dedicada quando existe; genérica
    guiada pelo livro caso contrário. ``max_wait``/``budget_seconds`` aplicam
    apenas ao caminho genérico (engines dedicadas têm budgets próprios)."""
    family_id = str(family_id or "")
    dotted = DEDICATED_ENGINES.get(family_id)
    if dotted:
        module_name, func_name = dotted.rsplit(":", 1)
        import importlib

        engine = getattr(importlib.import_module(module_name), func_name)
        return engine(db, job, execution_context=execution_context)
    return run_family_guided_test(
        db, job, family_id,
        execution_context=execution_context,
        max_wait=max_wait,
        budget_seconds=budget_seconds,
    )
