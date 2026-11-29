"""dom_xss_probe.py — fecha a cadeia source → sink de DOM XSS no browser.

O js_analyzer extrai `eval_sinks` e `xss_sources` e emite hipótese
"DOM XSS triggerable via location.hash" com seed_xss_probe=True — mas nada
consumia a seed. Este serviço:

  1. consolida as fontes/sinks descobertos nos findings de js_analyzer;
  2. monta os casos de teste por fonte (hash, search por parâmetro descoberto,
     postMessage, referrer);
  3. dispara o kali `dom-xss-probe` (Chromium headless via CDP), que navega
     pela FONTE real e confirma se alert()/confirm()/prompt() dispara;
  4. persiste finding confirmed com a cadeia fonte → sink e o payload usado.
"""
from __future__ import annotations

import json
from typing import Any

_SOURCE_TO_CASE = {
    "location.hash": "hash",
    "document.referrer": "referrer",
    "postMessage": "postMessage",
}
_SEARCH_SOURCES = {"location.search", "URLSearchParams"}


def build_dom_cases(sources: list[str], params: list[str], *, max_cases: int = 20) -> list[str]:
    """Puro: fontes controláveis + parâmetros descobertos → casos para o probe.

    Formatos: "hash", "referrer", "postMessage", "search:<param>"."""
    cases: list[str] = []
    seen: set[str] = set()
    for source in sources or []:
        source = str(source)
        if source in _SOURCE_TO_CASE:
            case = _SOURCE_TO_CASE[source]
            if case not in seen:
                seen.add(case)
                cases.append(case)
        elif source in _SEARCH_SOURCES:
            targets = params or ["q"]
            for param in targets[:5]:
                case = f"search:{param}"
                if case not in seen:
                    seen.add(case)
                    cases.append(case)
        if len(cases) >= max_cases:
            break
    return cases[:max_cases]


def run_dom_xss_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Consolida fontes/sinks do js_analyzer e valida a execução no browser."""
    from app.models.models import Finding, OffensiveParameter, ScanLog

    result: dict[str, Any] = {"skipped": True, "findings_created": 0}

    sources: list[str] = []
    sinks: list[str] = []
    for (det,) in (
        db.query(Finding.details)
        .filter(Finding.scan_job_id == job.id, Finding.tool == "js_analyzer")
        .order_by(Finding.id.asc())
        .limit(200)
        .all()
    ):
        if not isinstance(det, dict):
            continue
        for s in det.get("xss_sources") or []:
            if s not in sources:
                sources.append(str(s))
        for s in det.get("xss_sinks") or []:
            if s not in sinks:
                sinks.append(str(s))
    if not sources or not sinks:
        result["reason"] = "no_dom_xss_hypothesis"
        result["note"] = "js_analyzer não marcou fonte controlável + sink — nada a validar no browser."
        return result

    params: list[str] = []
    try:
        for (name,) in (
            db.query(OffensiveParameter.name)
            .filter(OffensiveParameter.scan_job_id == job.id)
            .distinct()
            .order_by(OffensiveParameter.name.asc())
            .limit(30)
            .all()
        ):
            if name and str(name) not in params:
                params.append(str(name))
    except Exception:  # noqa: BLE001
        pass

    cases = build_dom_cases(sources, params)
    if not cases:
        result["reason"] = "no_cases"
        return result

    target = str(getattr(job, "target_query", "") or "").split(",")[0].strip()
    base_url = target if target.startswith("http") else f"https://{target}"
    base_url = base_url.split("?", 1)[0].split("#", 1)[0]

    try:
        from app.services.kali_executor import execute_via_kali

        kali_result = execute_via_kali(
            "dom-xss-probe", base_url, scan_id=job.id, max_wait=180,
            extra_args=[",".join(cases), ",".join(sinks)],
        )
    except Exception as exc:  # noqa: BLE001
        result["reason"] = f"kali_unavailable: {type(exc).__name__}"
        return result

    try:
        payload = json.loads(kali_result.get("stdout") or kali_result.get("parsed_result") or "{}")
    except Exception:  # noqa: BLE001
        payload = {}
    triggered = list(payload.get("triggered") or [])
    result.update({
        "skipped": False,
        "tested": int(payload.get("tested") or 0),
        "triggered": len(triggered),
        "cases": cases,
        "sinks": sinks,
    })
    try:
        db.add(ScanLog(
            scan_job_id=job.id, source="dom-xss-probe", level="INFO",
            message=f"dom_xss tested={result['tested']} triggered={len(triggered)} cases={len(cases)} sinks={sinks[:4]}",
        ))
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()

    if triggered:
        raw = [{
            "title": f"DOM XSS confirmado no browser ({hit.get('source')} → {'/'.join(sinks[:2])})",
            "severity": "high",
            "risk_score": 8,
            "details": {
                "tool": "dom_xss_probe",
                "asset": hit.get("test_url") or base_url,
                "matched_at": hit.get("test_url") or base_url,
                "kind": "dom_xss_source_sink",
                "evidence": (
                    f"Cadeia source→sink executada em browser real (CDP): a fonte "
                    f"{hit.get('source')} alimentou o sink ({', '.join(sinks[:3])}) e o "
                    f"payload {hit.get('payload')} disparou alert() de verdade"
                    + (f" (parâmetro {hit.get('param')})" if hit.get("param") else "")
                    + f". Não é reflexão estática — é execução comprovada."
                ),
                "owasp_category": "A03:2021 Injection (XSS)",
                "verification_status": "confirmed",
                "vuln_family": "xss",
                "execution_context": str(execution_context or "external"),
                "discovery_method": "DOM XSS source→sink dirigido em browser headless (CDP)",
            },
        } for hit in triggered]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            result["findings_created"] = persist_finding_dicts(
                db, job, raw, default_tool="dom_xss_probe",
                default_target=target, source_item=None,
                raw_stdout=str(kali_result.get("stdout") or "")[:4000],
            )
        except Exception:  # noqa: BLE001
            pass
    return result
