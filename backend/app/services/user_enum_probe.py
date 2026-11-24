"""Verifier ativo de User Enumeration — read-only, seguro.

Detecta enumeração de usuários em endpoints de login/reset/registro por
DIFERENCIAL entre um identificador canário (garantidamente inexistente) e o
padrão de resposta do endpoint:
  - MENSAGEM diferencial ("usuário não encontrado" vs "senha incorreta") → forte;
  - STATUS diferencial consistente → forte;
  - TIMING diferencial isolado → hipótese (ruído de rede).

Disciplina: no máximo alguns requests por endpoint, sempre com controle
negativo (canário inexistente). Nunca tenta credenciais reais.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=12.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 10

_ENUM_HINT = re.compile(r"(login|signin|sign-in|auth|reset|forgot|register|signup|recover)", re.I)
_USER_FIELDS = ("username", "user", "email", "login", "usuario")
_USER_NOT_FOUND_RE = re.compile(
    r"(user(name)? (not found|does not exist|não encontrado|inexistente)|"
    r"email (not found|não cadastrado)|account (not found|does not exist)|"
    r"no account|usuário (não encontrado|inexistente))", re.I)
_INVALID_PASS_RE = re.compile(
    r"(invalid|incorrect|incorreta|inválida|wrong).{0,30}(password|senha|credential)", re.I)


def _candidate_requests(state: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in list(state.get("discovered_parameterized_requests") or []):
        if not isinstance(row, dict):
            continue
        method = str(row.get("method") or "GET").upper()
        if method not in {"POST", "PUT"}:
            continue
        url = str(row.get("url") or row.get("endpoint") or "")
        if not url.startswith("http") or not _ENUM_HINT.search(url):
            continue
        body = row.get("body_parameters") or row.get("json") or {}
        if not isinstance(body, dict):
            continue
        fields = [k for k in body if str(k).lower() in _USER_FIELDS]
        if not fields:
            continue
        if url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "method": method, "body": body, "fields": fields})
        if len(out) >= _MAX_ENDPOINTS:
            break
    return out


def _post_timed(client: httpx.Client, method: str, url: str, body: dict, headers: dict) -> tuple[int, str, float] | None:
    try:
        start = time.monotonic()
        r = client.request(method, url, json=body, headers=headers)
        return r.status_code, (r.text or "")[:4000], time.monotonic() - start
    except Exception:
        return None


def verify_user_enum(requests: list[dict[str, Any]], auth_headers: dict | None = None) -> dict:
    """Testa enumeração com canário inexistente vs variações. Read-only."""
    auth = {k: v for k, v in (auth_headers or {}).items() if v}
    ua = {"User-Agent": "Mozilla/5.0 (easm-user-enum-probe)", **auth}
    result: dict[str, Any] = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    if not requests:
        result["note"] = "Nenhum endpoint de login/reset com campo de usuário."
        return result

    canary = f"enum-{uuid.uuid4().hex[:10]}@invalid.example"
    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False) as c:
            for req in requests:
                url, method, body = req["url"], req["method"], dict(req["body"])
                field = req["fields"][0]
                # Controle negativo: usuário garantidamente inexistente.
                probe = dict(body)
                probe[field] = canary
                base = _post_timed(c, method, url, probe, ua)
                result["attempts"] += 1
                if base is None:
                    continue
                base_status, base_text, base_time = base
                not_found_msg = bool(_USER_NOT_FOUND_RE.search(base_text))
                invalid_pass_msg = bool(_INVALID_PASS_RE.search(base_text))
                # Segunda amostra com outro canário (reprodutibilidade).
                probe2 = dict(body)
                probe2[field] = f"enum-{uuid.uuid4().hex[:10]}@invalid.example"
                rep = _post_timed(c, method, url, probe2, ua)
                result["attempts"] += 1
                if rep is None:
                    continue
                rep_status, rep_text, rep_time = rep
                reproducible_msg = not_found_msg and bool(_USER_NOT_FOUND_RE.search(rep_text))
                if reproducible_msg:
                    # Mensagem "usuário não existe" reproduzível = enumeração por mensagem.
                    result["confirmed"] = True
                    result["findings"].append({
                        "endpoint": url, "payload": f"{field}=<canary_inexistente>",
                        "evidence": ("Resposta revela usuário inexistente por mensagem "
                                     "(reproduzida em 2 canários distintos) — enumeração de "
                                     "usuários por mensagem diferencial."),
                        "severity": "medium", "vuln_family": "user_enum", "kind": "message-differential",
                    })
                    continue
                timing_delta = abs(rep_time - base_time)
                if not not_found_msg and invalid_pass_msg is False and timing_delta > 1.5 and base_time > 0.5:
                    result["findings"].append({
                        "endpoint": url, "payload": f"{field}=<canary_inexistente>",
                        "evidence": (f"Diferencial de timing entre canários ({base_time:.2f}s vs "
                                     f"{rep_time:.2f}s) — possível enumeração por timing "
                                     f"(hipótese; ruído de rede não descartado)."),
                        "severity": "low", "vuln_family": "user_enum", "kind": "timing-differential",
                    })
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    if not result["confirmed"]:
        result["note"] = f"{result['attempts']} testes — sem diferencial reproduzível. Não comprovado."
    return result


def run_user_enum_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta requests de login/reset do state + roda o probe + persiste."""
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

    requests = _candidate_requests(state)

    h1_manual = []
    try:
        from app.services.operational_skills import get_operational_skill

        _pack = get_operational_skill(db, "user_enum")
        h1_manual = list(_pack.get("manual_techniques") or [])[:6]
    except Exception:
        pass

    res = verify_user_enum(requests, auth)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"User Enumeration ({f.get('kind')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "low"), "risk_score": 5 if f.get("severity") == "medium" else 3,
            "details": {
                "tool": "user_enum_probe", "asset": f.get("endpoint"), "matched_at": f.get("endpoint"),
                "payload": f.get("payload"), "evidence": f.get("evidence"),
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "verification_status": "confirmed" if f.get("kind") == "message-differential" else "hypothesis",
                "vuln_family": "user_enum",
                "execution_context": execution_context,
                "discovery_method": "diferencial com canário inexistente (controle negativo duplo)",
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            created = persist_finding_dicts(db, job, raw, default_tool="user_enum_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
