"""Verifier ativo de WebSocket (auth bypass / CSWSH) — read-only, seguro.

Detecta falhas de handshake WebSocket:
  - Handshake Upgrade aceito com Origin FORJADA (CSWSH) → cross-site websocket
    hijacking possível;
  - Handshake aceito SEM nenhuma credencial quando a área é autenticada →
    hipótese de auth bypass no canal.

Sem biblioteca WS externa: o probe cobre o handshake (HTTP Upgrade) via httpx.
Troca de mensagens pós-handshake fica documentada como técnica manual no pack
(evidence_bar: handshake aceito sozinho = candidate).
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=10.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 10

_WS_HINT = re.compile(r"(ws://|wss://|socket\.io|/ws|/websocket|/socket|/realtime|/events)", re.I)
_EVIL_ORIGIN = "https://websocket-probe.invalid"


def _candidate_urls(state: dict[str, Any], urls: list[str]) -> list[str]:
    out, seen = [], set()
    candidates = list(urls)
    for row in list(state.get("discovered_endpoints") or []):
        candidates.append(str(row))
    for u in candidates:
        if not isinstance(u, str):
            continue
        if u.startswith(("ws://", "wss://")):
            u = "http" + u[2:]  # httpx fala HTTP; o Upgrade é manual
        if not u.startswith("http") or not _WS_HINT.search(u):
            continue
        base = u.split("?")[0]
        if base not in seen:
            seen.add(base)
            out.append(u)
        if len(out) >= _MAX_ENDPOINTS:
            break
    return out


def _handshake(client: httpx.Client, url: str, headers: dict) -> httpx.Response | None:
    """Envia handshake Upgrade manual. 101 = canal aceito."""
    hs_headers = {
        **headers,
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": "ZWFzbS13ZWJzb2NrZXQtcHJvYmU=",
    }
    try:
        return client.get(url, headers=hs_headers)
    except Exception:
        return None


def verify_websocket(urls: list[str], auth_headers: dict | None = None) -> dict:
    """Testa handshake com origin legítima vs forjada. Read-only."""
    auth = {k: v for k, v in (auth_headers or {}).items() if v}
    ua = {"User-Agent": "Mozilla/5.0 (easm-websocket-probe)", **auth}
    result: dict[str, Any] = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    if not urls:
        result["note"] = "Nenhum endpoint WebSocket candidato."
        return result

    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False) as c:
            for url in urls:
                from urllib.parse import urlparse

                legit_origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                # 1) handshake com Origin legítima (baseline)
                base = _handshake(c, url, {**ua, "Origin": legit_origin})
                result["attempts"] += 1
                if base is None:
                    continue
                base_accepted = base.status_code == 101
                # 2) handshake com Origin forjada (CSWSH)
                evil = _handshake(c, url, {**ua, "Origin": _EVIL_ORIGIN})
                result["attempts"] += 1
                if evil is None:
                    continue
                evil_accepted = evil.status_code == 101
                if base_accepted and evil_accepted:
                    result["confirmed"] = True
                    result["findings"].append({
                        "endpoint": url, "payload": f"Origin: {_EVIL_ORIGIN}",
                        "evidence": ("Handshake WebSocket aceito (101) tanto com a Origin legítima "
                                     "quanto com Origin forjada — canal sem validação de origem "
                                     "(CSWSH: cross-site websocket hijacking possível com cookie "
                                     "de sessão da vítima)."),
                        "severity": "high", "vuln_family": "websocket", "kind": "cswsh-origin",
                    })
                elif evil_accepted and not base_accepted:
                    result["findings"].append({
                        "endpoint": url, "payload": f"Origin: {_EVIL_ORIGIN}",
                        "evidence": ("Handshake aceito apenas com Origin forjada — comportamento "
                                     "inconsistente de validação de origem (hipótese)."),
                        "severity": "low", "vuln_family": "websocket", "kind": "origin-inconsistent",
                    })
                elif base_accepted and not auth:
                    result["findings"].append({
                        "endpoint": url, "payload": "handshake anônimo",
                        "evidence": ("Handshake WebSocket aceito sem credencial alguma — se o canal "
                                     "expõe dados/ações autenticadas, é auth bypass (hipótese; "
                                     "confirmar processamento de mensagem)."),
                        "severity": "low", "vuln_family": "websocket", "kind": "anonymous-handshake",
                    })
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    if not result["confirmed"]:
        result["note"] = f"{result['attempts']} handshakes — sem CSWSH confirmado. Não comprovado."
    return result


def run_websocket_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta endpoints WS do state + roda o probe + persiste."""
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
                cookies = dict(material.cookies or {})
                if cookies and not any(str(k).lower() == "cookie" for k in auth):
                    auth["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        except Exception:
            auth = {}

    urls: list[str] = []
    if execution_context == "internal":
        urls.extend(list(state.get("internal_discovered_endpoints") or []))
    candidates = _candidate_urls(state, urls)

    h1_manual = []
    try:
        from app.services.operational_skills import get_operational_skill

        _pack = get_operational_skill(db, "websocket")
        h1_manual = list(_pack.get("manual_techniques") or [])[:6]
    except Exception:
        pass

    res = verify_websocket(candidates, auth)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"WebSocket ({f.get('kind')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "low"), "risk_score": 8 if f.get("severity") == "high" else 3,
            "details": {
                "tool": "websocket_probe", "asset": f.get("endpoint"), "matched_at": f.get("endpoint"),
                "payload": f.get("payload"), "evidence": f.get("evidence"),
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "verification_status": "confirmed" if f.get("kind") == "cswsh-origin" else "hypothesis",
                "vuln_family": "websocket",
                "execution_context": execution_context,
                "discovery_method": "handshake Upgrade com Origin legítima vs forjada",
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            created = persist_finding_dicts(db, job, raw, default_tool="websocket_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
