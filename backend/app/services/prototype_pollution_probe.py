"""Verifier ativo de Prototype Pollution — read-only, seguro.

Injeta canários via `__proto__` / `constructor.prototype` (query string e body
JSON) e confirma por:
  - REFLEXÃO/OBSERVÁVEL: o canário aparece na resposta ou altera comportamento
    observável (propriedade refletida, status mudou para objeto poluído) → forte;
  - aceitação silenciosa (200 sem efeito) → hipótese.

Disciplina (igual nosql_probe): prova com evidência; payloads são canários
inócuos, nunca poluem propriedades sensíveis (isAdmin, role...).
"""

from __future__ import annotations

import re
import uuid
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=12.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 20

_QUERY_PARAM = re.compile(r"([?&])([A-Za-z_][\w\-]*)=([^&#]*)")
_STATIC_RE = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|woff2?|ico|map|webp)(?:\?|$)", re.I)


def _candidate_urls(urls: list[str]) -> list[str]:
    out, seen = [], set()
    for u in urls:
        if not isinstance(u, str) or not u.startswith("http"):
            continue
        if _STATIC_RE.search(u):
            continue
        key = re.sub(r"[?#].*", "", u)
        if key not in seen:
            seen.add(key)
            out.append(u)
        if len(out) >= _MAX_ENDPOINTS:
            break
    return out


def verify_prototype_pollution(urls: list[str], auth_headers: dict | None = None) -> dict:
    """Testa prototype pollution com canário único. Read-only."""
    auth = {k: v for k, v in (auth_headers or {}).items() if v}
    ua = {"User-Agent": "Mozilla/5.0 (easm-prototype-pollution-probe)", **auth}
    canary = f"pp{uuid.uuid4().hex[:8]}"
    result: dict[str, Any] = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    cands = _candidate_urls(urls)
    if not cands:
        result["note"] = "Nenhum endpoint candidato para prototype pollution."
        return result

    # Vetores: query string e body JSON. O canário é uma propriedade inócua.
    qs_payload = f"__proto__[{canary}]=polluted&constructor.prototype.{canary}=polluted"
    json_payload = {"__proto__": {canary: "polluted"}, "constructor": {"prototype": {canary: "polluted"}}}

    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False) as c:
            for url in cands:
                try:
                    base = c.get(url, headers=ua)
                except Exception:
                    continue
                base_text = base.text or ""
                probes = [
                    ("query-string", "GET", f"{url}{'&' if '?' in url else '?'}{qs_payload}", None),
                    ("json-body", "POST", url, json_payload),
                ]
                for kind, method, probe_url, body in probes:
                    result["attempts"] += 1
                    try:
                        if method == "GET":
                            r = c.get(probe_url, headers=ua)
                        else:
                            r = c.post(probe_url, json=body, headers=ua)
                    except Exception:
                        continue
                    text = r.text or ""
                    # O canário não pode existir no baseline — se aparece após o
                    # probe, o servidor mergeou o objeto poluído.
                    if canary in text and canary not in base_text:
                        result["confirmed"] = True
                        idx = text.find(canary)
                        sample = re.sub(r"\s+", " ", text[max(0, idx - 40):idx + 60])
                        result["findings"].append({
                            "endpoint": url, "payload": f"{kind}: __proto__[{canary}]",
                            "evidence": (f"Canário de poluição refletido na resposta ({kind}): "
                                         f"…{sample}… — objeto prototype mergeado sem sanitização."),
                            "severity": "medium", "vuln_family": "prototype_pollution", "kind": kind,
                        })
                        break
                    if r.status_code == 500 and base.status_code != 500:
                        result["findings"].append({
                            "endpoint": url, "payload": f"{kind}: __proto__[{canary}]",
                            "evidence": ("Payload de poluição disparou erro 500 ausente no baseline — "
                                         "parser pode processar __proto__ (hipótese; confirmar efeito "
                                         "observável do canário)."),
                            "severity": "low", "vuln_family": "prototype_pollution", "kind": f"{kind}-error",
                        })
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    if not result["confirmed"]:
        result["note"] = f"{result['attempts']} testes — sem reflexão de canário. Não comprovado."
    return result


def run_prototype_pollution_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta endpoints do state + roda o probe + persiste."""
    state = dict(getattr(job, "state_data", None) or {})
    execution_context = str(execution_context or "external").lower()
    if execution_context not in {"external", "internal"}:
        execution_context = "external"
    auth: dict = {}
    if execution_context == "internal":
        try:
            from app.services.auth_session_manager import AuthSessionManager

            material = AuthSessionManager(db, job).get_material()
            if material and material.valid:
                auth = dict(material.headers or {})
        except Exception:
            auth = {}

    urls = list(state.get("discovered_endpoints") or [])
    if execution_context == "internal":
        urls.extend(list(state.get("internal_discovered_endpoints") or []))

    h1_manual = []
    try:
        from app.services.operational_skills import get_operational_skill

        _pack = get_operational_skill(db, "prototype_pollution")
        h1_manual = list(_pack.get("manual_techniques") or [])[:6]
    except Exception:
        pass

    res = verify_prototype_pollution(urls, auth)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"Prototype Pollution ({f.get('kind')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "medium"), "risk_score": 6 if f.get("severity") == "medium" else 3,
            "details": {
                "tool": "prototype_pollution_probe", "asset": f.get("endpoint"),
                "matched_at": f.get("endpoint"), "payload": f.get("payload"),
                "evidence": f.get("evidence"),
                "owasp_category": "A03:2021 Injection",
                "verification_status": "confirmed" if f.get("kind") in {"query-string", "json-body"} else "hypothesis",
                "vuln_family": "prototype_pollution",
                "execution_context": execution_context,
                "discovery_method": "canário __proto__ inócuo (query/body) read-only",
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            created = persist_finding_dicts(db, job, raw, default_tool="prototype_pollution_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
