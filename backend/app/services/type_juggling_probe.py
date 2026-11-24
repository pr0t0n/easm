"""Verifier ativo de Type Juggling / Type Confusion — read-only, seguro.

Testa campos de autenticação/validação com TIPOS alternativos (boolean, array,
magic hash 0e…) e confirma por:
  - BYPASS observável: resposta de sucesso (token/sessão/200 com conteúdo
    autenticado) com tipo trocado → forte;
  - ERRO 500/stack: indica ausência de validação de tipo → hipótese, não prova.

Disciplina (igual nosql_probe): prova com evidência; nunca persiste acesso,
nunca extrai dados. Sem diferencial, retorna refutado honestamente.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=12.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 15

# Respostas que indicam bypass/sucesso de autenticação.
_SUCCESS_RE = re.compile(
    r'("token"|"access_token"|"session"|"success"\s*:\s*true|"authenticated"\s*:\s*true|'
    r"set-cookie:.*session|bem-vindo|welcome)", re.I)
_ERROR_500_RE = re.compile(r"(stack trace|exception|typeerror|warning:.*expects|unhandled)", re.I)

# Campos de auth/validação típicos e suas mutações de tipo (inócuas).
_AUTH_FIELDS = ("password", "pass", "pwd", "token", "otp", "code", "pin", "secret")
_TYPE_VARIANTS: list[tuple[str, Any]] = [
    ("boolean_true", True),
    ("empty_array", []),
    ("array_string", [""]),
    ("magic_hash", "0e123456789"),
]


def _candidate_requests(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Requests POST/PUT com body JSON contendo campos de auth."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in list(state.get("discovered_parameterized_requests") or []):
        if not isinstance(row, dict):
            continue
        method = str(row.get("method") or "GET").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            continue
        url = str(row.get("url") or row.get("endpoint") or "")
        body = row.get("body_parameters") or row.get("json") or {}
        if not url.startswith("http") or not isinstance(body, dict):
            continue
        fields = [k for k in body if str(k).lower() in _AUTH_FIELDS]
        if not fields:
            continue
        if url in seen:
            continue
        seen.add(url)
        out.append({"url": url, "method": method, "body": body, "fields": fields})
        if len(out) >= _MAX_ENDPOINTS:
            break
    return out


def verify_type_juggling(requests: list[dict[str, Any]], auth_headers: dict | None = None) -> dict:
    """Testa type juggling nos requests com campo de auth. Read-only."""
    auth = {k: v for k, v in (auth_headers or {}).items() if v}
    ua = {"User-Agent": "Mozilla/5.0 (easm-type-juggling-probe)", **auth}
    result: dict[str, Any] = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    if not requests:
        result["note"] = "Nenhum request com campo de autenticação para testar type juggling."
        return result

    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False) as c:
            for req in requests:
                url, method, body = req["url"], req["method"], req["body"]
                try:
                    base = c.request(method, url, json=body, headers=ua)
                except Exception:
                    continue
                base_status, base_len = base.status_code, len(base.text or "")
                for field in req["fields"]:
                    for variant_name, variant_value in _TYPE_VARIANTS:
                        mutated = dict(body)
                        mutated[field] = variant_value
                        result["attempts"] += 1
                        try:
                            r = c.request(method, url, json=mutated, headers=ua)
                        except Exception:
                            continue
                        text = r.text or ""
                        success = _SUCCESS_RE.search(text) or "set-cookie" in {k.lower() for k in r.headers}
                        # Bypass: baseline falhou (401/403) e a mutação obteve sucesso.
                        if success and base_status in {400, 401, 403, 422} and r.status_code in {200, 201, 302}:
                            result["confirmed"] = True
                            result["findings"].append({
                                "endpoint": url, "payload": f"{field}={variant_name}",
                                "evidence": (f"Type juggling em '{field}' ({variant_name}): baseline "
                                             f"{base_status} → mutação {r.status_code} com sinal de sucesso "
                                             f"na resposta — comparação frouxa/tipo não validado."),
                                "severity": "high", "vuln_family": "type_juggling", "kind": "auth-bypass",
                            })
                            break
                        if r.status_code == 500 and base_status != 500 and _ERROR_500_RE.search(text):
                            result["findings"].append({
                                "endpoint": url, "payload": f"{field}={variant_name}",
                                "evidence": (f"Tipo alternativo em '{field}' ({variant_name}) disparou "
                                             f"erro 500 com stack — ausência de validação de tipo "
                                             f"(hipótese; bypass exige resposta de sucesso)."),
                                "severity": "medium", "vuln_family": "type_juggling", "kind": "unvalidated-type",
                            })
                    else:
                        continue
                    break
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    if not result["confirmed"]:
        result["note"] = f"{result['attempts']} testes — sem bypass por type juggling. Não comprovado."
    return result


def run_type_juggling_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta requests com campos de auth do state + roda o probe + persiste."""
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

    h1_payloads, h1_manual = [], []
    try:
        from app.services.operational_skills import get_operational_skill

        _pack = get_operational_skill(db, "type_juggling")
        h1_payloads = list(_pack.get("payloads") or [])[:6]
        h1_manual = list(_pack.get("manual_techniques") or [])[:6]
    except Exception:
        pass

    res = verify_type_juggling(requests, auth)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    if h1_payloads:
        res["pack_payloads"] = h1_payloads
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"Type Juggling ({f.get('kind')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "medium"), "risk_score": 8 if f.get("severity") == "high" else 5,
            "details": {
                "tool": "type_juggling_probe", "asset": f.get("endpoint"), "matched_at": f.get("endpoint"),
                "payload": f.get("payload"), "evidence": f.get("evidence"),
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "verification_status": "confirmed" if f.get("kind") == "auth-bypass" else "hypothesis",
                "vuln_family": "type_juggling",
                "execution_context": execution_context,
                "discovery_method": "mutação de tipo read-only em campo de autenticação",
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            created = persist_finding_dicts(db, job, raw, default_tool="type_juggling_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
