"""Verifier ativo de HTTP Request Smuggling (CL.TE / TE.CL) — read-only, seguro.

Usa socket cru porque httpx/httpcore normaliza ou rejeita requests com
Content-Length + Transfer-Encoding conflitantes.

Técnica (time-delay, PortSwigger):
  - baseline: GET normal — mede tempo de resposta do servidor;
  - CL.TE: Content-Length MAIOR que o corpo chunked enviado → se o front-end
    prioriza CL, ele espera bytes que não chegam → timeout;
  - TE.CL: corpo chunked INCOMPLETO (sem chunk terminador) com CL menor →
    se o front-end prioriza TE, ele espera o chunk final → timeout.

Disciplina (igual nosql_probe): prova com evidência; um único timeout é
hipótese — confirmado só com timeout REPRODUZÍVEL (2 tentativas) e baseline
rápido, conforme evidence_bar da família http_request_smuggling. Sem canário
em socket alheio (só lab); nunca envenena filas de terceiros.
"""

from __future__ import annotations

import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse

_TIMEOUT_S = 10.0
_MAX_ORIGINS = 3
# Considera timeout diferencial quando a sonda excede este múltiplo do baseline
# (com piso absoluto para não classificar servidor lento como vulnerável).
_DIFF_MIN_S = 6.0


def _candidate_origins(state: dict[str, Any]) -> list[str]:
    """Origens https únicas a partir das URLs descobertas no scan."""
    urls: list[str] = []
    for key in ("discovered_urls", "discovered_parameterized_requests"):
        for row in list(state.get(key) or []):
            if isinstance(row, dict):
                u = str(row.get("url") or row.get("endpoint") or "")
            else:
                u = str(row or "")
            if u.startswith("https://"):
                urls.append(u)
    target = str(getattr(state, "target_query", "") or "")
    if target.startswith("https://"):
        urls.insert(0, target)
    origins: list[str] = []
    seen: set[str] = set()
    for u in urls:
        p = urlparse(u)
        origin = f"{p.scheme}://{p.netloc}"
        if p.scheme == "https" and origin not in seen:
            seen.add(origin)
            origins.append(origin)
        if len(origins) >= _MAX_ORIGINS:
            break
    return origins


def _raw_request(host: str, port: int, raw: bytes) -> tuple[bool, float]:
    """Envia bytes crus e aguarda resposta. Retorna (respondeu, elapsed_s)."""
    start = time.monotonic()
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=_TIMEOUT_S) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.settimeout(_TIMEOUT_S)
                tls.sendall(raw)
                try:
                    tls.recv(4096)
                    return True, time.monotonic() - start
                except socket.timeout:
                    return False, time.monotonic() - start
    except socket.timeout:
        return False, time.monotonic() - start
    except Exception:
        return True, time.monotonic() - start  # erro rápido ≠ timeout diferencial


def _baseline(host: str, port: int) -> float:
    raw = (f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: easm-smuggling-probe\r\n"
           f"Connection: close\r\n\r\n").encode()
    ok, elapsed = _raw_request(host, port, raw)
    return elapsed if ok else _TIMEOUT_S


def _cl_te_probe(host: str, port: int) -> float:
    """CL > bytes enviados: front-end CL-first espera o restante → timeout."""
    body = b"0\r\n\r\n"
    raw = (f"POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: easm-smuggling-probe\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"Content-Length: {len(body) + 8}\r\nTransfer-Encoding: chunked\r\n"
           f"Connection: close\r\n\r\n").encode() + body
    ok, elapsed = _raw_request(host, port, raw)
    return elapsed if not ok else 0.0  # 0 = respondeu (sem diferencial)


def _te_cl_probe(host: str, port: int) -> float:
    """Chunked incompleto: front-end TE-first espera chunk terminador → timeout."""
    body = b"12\r\nsomeRandomText"  # chunk de 0x12 incompleto, sem terminador
    raw = (f"POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: easm-smuggling-probe\r\n"
           f"Content-Type: application/x-www-form-urlencoded\r\n"
           f"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n"
           f"Connection: close\r\n\r\n").encode() + body
    ok, elapsed = _raw_request(host, port, raw)
    return elapsed if not ok else 0.0


def verify_http_smuggling(origins: list[str], auth_headers: dict | None = None) -> dict:
    """Sonda CL.TE/TE.CL por diferencial de timing. Read-only, sem canário."""
    result: dict[str, Any] = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    if not origins:
        result["note"] = "Nenhuma origem https descoberta para sondar request smuggling."
        return result

    for origin in origins:
        p = urlparse(origin)
        host, port = p.hostname or "", p.port or 443
        if not host:
            continue
        base = _baseline(host, port)
        result["attempts"] += 1
        if base >= _TIMEOUT_S:
            continue  # baseline já falha — sem referência de comparação

        threshold = max(_DIFF_MIN_S, base * 4)
        for technique, probe_fn, desc in (
            ("CL.TE", _cl_te_probe,
             "Content-Length maior que o corpo chunked — front-end CL-first"),
            ("TE.CL", _te_cl_probe,
             "corpo chunked sem terminador — front-end TE-first"),
        ):
            delays: list[float] = []
            for _ in range(2):  # reprodução cruzada: exige 2 timeouts
                result["attempts"] += 1
                delay = probe_fn(host, port)
                if delay >= threshold:
                    delays.append(delay)
            if len(delays) == 2:
                result["confirmed"] = True
                result["findings"].append({
                    "endpoint": origin, "payload": technique,
                    "evidence": (f"Request smuggling {technique}: timeout diferencial reproduzível "
                                 f"(2/2 tentativas ~{delays[0]:.1f}s/{delays[1]:.1f}s vs baseline "
                                 f"{base:.2f}s) — {desc}. Dessincronização front-end/back-end."),
                    "severity": "high", "vuln_family": "http_request_smuggling",
                    "kind": f"smuggling-{technique.lower()}",
                })
            elif delays:
                result["findings"].append({
                    "endpoint": origin, "payload": technique,
                    "evidence": (f"Um timeout isolado no teste {technique} ({delays[0]:.1f}s vs "
                                 f"baseline {base:.2f}s) — hipótese; evidence_bar exige reprodução "
                                 f"cruzada antes de confirmar."),
                    "severity": "medium", "vuln_family": "http_request_smuggling",
                    "kind": "smuggling-hypothesis",
                })

    if not result["confirmed"] and not result["findings"]:
        result["note"] = (f"{result['attempts']} testes — sem dessincronização CL.TE/TE.CL "
                          f"reproduzível. Não comprovado.")
    return result


def run_smuggling_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta origens do state + roda o probe + persiste."""
    state = dict(getattr(job, "state_data", None) or {})
    execution_context = str(execution_context or "external").lower()
    if execution_context not in {"external", "internal"}:
        execution_context = "external"

    origins = _candidate_origins(state)
    if not origins:
        target = str(getattr(job, "target_query", "") or "")
        if target.startswith("https://"):
            p = urlparse(target)
            origins = [f"{p.scheme}://{p.netloc}"]

    h1_payloads, h1_manual = [], []
    try:
        from app.services.operational_skills import get_operational_skill

        _pack = get_operational_skill(db, "http_request_smuggling")
        h1_payloads = list(_pack.get("payloads") or [])[:6]
        h1_manual = list(_pack.get("manual_techniques") or [])[:6]
    except Exception:
        pass

    res = verify_http_smuggling(origins)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    if h1_payloads:
        res["pack_payloads"] = h1_payloads
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"HTTP Request Smuggling ({f.get('payload')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "medium"), "risk_score": 8 if f.get("severity") == "high" else 5,
            "details": {
                "tool": "smuggling_probe", "asset": f.get("endpoint"), "matched_at": f.get("endpoint"),
                "payload": f.get("payload"), "evidence": f.get("evidence"),
                "owasp_category": "A05:2021 Security Misconfiguration",
                "verification_status": "confirmed" if str(f.get("kind", "")).startswith("smuggling-") and f.get("severity") == "high" else "hypothesis",
                "vuln_family": "http_request_smuggling",
                "execution_context": execution_context,
                "discovery_method": "sonda CL.TE/TE.CL read-only com diferencial de timing reproduzível",
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts

            created = persist_finding_dicts(db, job, raw, default_tool="smuggling_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
