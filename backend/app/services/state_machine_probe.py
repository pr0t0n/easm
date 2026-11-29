"""state_machine_probe.py — a aplicação como grafo de estados, não lista de URLs.

O browser_runner + ObservedRequest já capturam o tráfego real (método, URL,
headers, body, status). Este probe usa esse histórico como ROTEIRO DE ATAQUE
e testa as transições que um pentester testaria:

  1. REPLAY — reexecuta uma transação sensível já realizada (checkout, cupom,
     reset). Se o servidor aceita a mesma transação de novo com efeito, falta
     proteção de idempotência/nonce.
  2. SKIP — chama o passo FINAL do fluxo com uma identidade que nunca executou
     os passos anteriores (ex.: checkout com a cesta de B, que está vazia).
     Pedido confirmado em estado impossível = máquina de estados quebrada.
  3. RACE — dispara N requisições paralelas idênticas num recurso de uso único
     (cupom, voto, like, redeem). Se mais de uma passa, TOCTOU/race condition.

Guardrail: somente com sessões/recursos descartáveis da própria plataforma,
rajadas curtas (N=6), somente em paths sensíveis observados no scan.
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=12.0, write=6.0, pool=6.0)

_SENSITIVE_PATH = re.compile(
    r"checkout|order|coupon|redeem|reset|password|payment|wallet|transfer|"
    r"vote|like|review|feedback|apply", re.I)
_ONE_TIME_PATH = re.compile(r"coupon|redeem|wallet|transfer|vote|like|review", re.I)
_EFFECT_RE = re.compile(r'"status"\s*:\s*"success"|orderConfirmation|orderId|"id"\s*:\s*\d+')
_CHECKOUT_PATH = re.compile(r"checkout", re.I)
_RACE_FANOUT = 6


def _default_request(method: str, url: str, headers: dict | None, json_body: Any) -> tuple[int, str]:
    with httpx.Client(timeout=_TIMEOUT, verify=False, follow_redirects=True) as client:
        resp = client.request(method, url, headers=headers or {}, json=json_body)
        return resp.status_code, resp.text or ""


def select_sensitive_requests(observed: list[dict], *, limit: int = 6) -> list[dict]:
    """Do roteiro observado: requisições mutantes em paths sensíveis que já
    tiveram sucesso (2xx) — são transições reais da máquina de estados."""
    out, seen = [], set()
    for req in observed:
        method = str(req.get("method") or "").upper()
        url = str(req.get("url") or "")
        status = req.get("status_code")
        if method not in ("POST", "PUT", "DELETE") or not url:
            continue
        if status is not None and not (200 <= int(status) < 300):
            continue
        if not _SENSITIVE_PATH.search(url):
            continue
        if url in seen:
            continue
        seen.add(url)
        out.append(req)
        if len(out) >= limit:
            break
    return out


def verify_replay(observed_req: dict, session: dict[str, str], *, request_fn: Any = None) -> dict[str, Any]:
    """Reexecuta a transação observada com a sessão atual. Aceita de novo = replay."""
    req = request_fn or _default_request
    result: dict[str, Any] = {"win": False, "mission": "replay", "attempts": 0}
    method = str(observed_req.get("method") or "POST").upper()
    url = str(observed_req.get("url") or "")
    body = observed_req.get("request_body") if isinstance(observed_req.get("request_body"), dict) else {}
    if not url or not session:
        result["note"] = "sem URL observada ou sessão."
        return result
    status, resp_body = req(method, url, {**session, "Content-Type": "application/json"}, body or None)
    result["attempts"] += 1
    if status in range(200, 300) and _EFFECT_RE.search(resp_body or ""):
        result["win"] = True
        result["severity"] = "high"
        result["endpoint"] = url
        result["evidence"] = (
            f"Replay aceito: a transação {method} {url} (já executada e capturada no "
            f"tráfego) foi reexecutada com a mesma sessão e o servidor processou de novo "
            f"(HTTP {status} com efeito: {_EFFECT_RE.search(resp_body).group(0)}). "
            f"Sem nonce/idempotência, a transição é repetível — pedidos duplicados, "
            f"cupons reutilizados, resets reprocessados."
        )
    else:
        result["note"] = f"reexecução rejeitada/sem efeito (HTTP {status}). Replay bloqueado."
    return result


def verify_skip_flow(checkout_urls: list[str], session: dict[str, str], *, request_fn: Any = None) -> dict[str, Any]:
    """Chama o passo final (checkout) com uma identidade que NÃO executou os
    passos anteriores (cesta vazia). Confirmação = transição impossível aceita."""
    req = request_fn or _default_request
    result: dict[str, Any] = {"win": False, "mission": "skip", "attempts": 0}
    if not session:
        result["note"] = "requer segunda sessão (identidade sem passos anteriores)."
        return result
    for url in checkout_urls[:3]:
        if not _CHECKOUT_PATH.search(url):
            continue
        status, body = req("POST", url, {**session, "Content-Type": "application/json"}, {})
        result["attempts"] += 1
        if status in range(200, 300) and _EFFECT_RE.search(body or ""):
            result["win"] = True
            result["severity"] = "medium"
            result["endpoint"] = url
            result["evidence"] = (
                f"Transição impossível aceita: POST {url} confirmou o passo final do "
                f"fluxo para uma identidade que nunca executou os passos anteriores "
                f"(cesta vazia): HTTP {status} com efeito "
                f"({_EFFECT_RE.search(body).group(0)}). O servidor não valida o estado "
                f"de origem da transição — etapas podem ser puladas."
            )
            return result
    if not result["attempts"]:
        result["note"] = "nenhum endpoint de checkout observado."
    else:
        result["note"] = f"{result['attempts']} tentativas — passo final exigiu estado anterior. Não comprovado."
    return result


def verify_race(observed_req: dict, session: dict[str, str], *, fanout: int = _RACE_FANOUT,
                request_fn: Any = None) -> dict[str, Any]:
    """Dispara `fanout` requisições paralelas idênticas num recurso de uso único.
    Mais de um sucesso = race condition/TOCTOU."""
    req = request_fn or _default_request
    result: dict[str, Any] = {"win": False, "mission": "race", "attempts": 0}
    method = str(observed_req.get("method") or "POST").upper()
    url = str(observed_req.get("url") or "")
    body = observed_req.get("request_body") if isinstance(observed_req.get("request_body"), dict) else {}
    if not url or not session:
        result["note"] = "sem URL observada ou sessão."
        return result

    def _fire(_: int) -> tuple[int, str]:
        try:
            return req(method, url, {**session, "Content-Type": "application/json"}, body or None)
        except Exception:  # noqa: BLE001
            return 0, ""

    with ThreadPoolExecutor(max_workers=fanout) as pool:
        responses = list(pool.map(_fire, range(fanout)))
    result["attempts"] = fanout
    successes = [s for s, _ in responses if 200 <= s < 300]
    if len(successes) > 1 and _ONE_TIME_PATH.search(url):
        severity = "high" if re.search(r"coupon|redeem|wallet|transfer", url, re.I) else "medium"
        result["win"] = True
        result["severity"] = severity
        result["endpoint"] = url
        result["evidence"] = (
            f"Race condition: {len(successes)}/{fanout} requisições paralelas idênticas a "
            f"{method} {url} foram aceitas (esperado: no máximo 1 para recurso de uso "
            f"único). TOCTOU na validação — cupom aplicado múltiplas vezes, voto "
            f"contado em duplicidade, saldo gasto duas vezes."
        )
        result["successes"] = len(successes)
    else:
        result["note"] = (
            f"{len(successes)}/{fanout} sucessos em rajada paralela — "
            f"{'recurso não é de uso único ou' if len(successes) > 1 else ''} race não comprovado."
        )
    return result


def run_state_machine_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Carrega o roteiro (ObservedRequest) + sessões e testa replay/skip/race."""
    from app.models.models import ObservedRequest

    from app.services.auth_session_manager import AuthSessionManager

    result: dict[str, Any] = {"missions": {}, "findings_created": 0}

    rows = (
        db.query(ObservedRequest)
        .filter(ObservedRequest.scan_job_id == job.id, ObservedRequest.is_mutating.is_(True))
        .order_by(ObservedRequest.id.desc())
        .limit(200)
        .all()
    )
    observed = [{
        "method": r.method, "url": r.url, "status_code": r.status_code,
        "request_body": dict(r.request_body or {}),
    } for r in rows]
    sensitive = select_sensitive_requests(observed)

    materials = []
    try:
        materials = AuthSessionManager(db, job).list_material(limit=2)
    except Exception:  # noqa: BLE001
        materials = []
    sessions = []
    for m in materials:
        headers = dict(m.headers)
        if getattr(m, "cookies", None) and "Cookie" not in headers:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in m.cookies.items())
        if headers:
            sessions.append(headers)
    if not sessions:
        result["note"] = "sem sessão válida — máquina de estados exige contexto autenticado."
        return result

    session_a = sessions[0]
    session_b = sessions[1] if len(sessions) > 1 else {}

    # 1) Replay: a transição sensível mais recente.
    mission_replay = verify_replay(sensitive[0], session_a) if sensitive else {
        "win": False, "mission": "replay", "note": "nenhuma transição sensível observada no tráfego.",
    }
    result["missions"]["replay"] = mission_replay

    # 2) Skip: passo final com a identidade que não passou pelos passos.
    checkout_urls = [str(r.get("url")) for r in sensitive if _CHECKOUT_PATH.search(str(r.get("url") or ""))]
    mission_skip = verify_skip_flow(checkout_urls, session_b)
    result["missions"]["skip"] = mission_skip

    # 3) Race: recurso de uso único observado.
    race_target = next((r for r in sensitive if _ONE_TIME_PATH.search(str(r.get("url") or ""))), None)
    mission_race = verify_race(race_target, session_a) if race_target else {
        "win": False, "mission": "race", "note": "nenhum recurso de uso único (cupom/voto/like) observado.",
    }
    result["missions"]["race"] = mission_race

    raw = []
    for mission in (mission_replay, mission_skip, mission_race):
        if not mission.get("win"):
            continue
        raw.append({
            "title": f"Máquina de estados quebrada ({mission['mission']}): {str(mission.get('endpoint') or '')[:100]}",
            "severity": mission.get("severity", "medium"),
            "risk_score": 8 if mission.get("severity") == "high" else 6,
            "details": {
                "tool": "state_machine_probe",
                "asset": mission.get("endpoint"),
                "matched_at": mission.get("endpoint"),
                "kind": f"state_machine_{mission['mission']}",
                "evidence": mission.get("evidence"),
                "owasp_category": "A04:2021 Insecure Design",
                "verification_status": "confirmed",
                "vuln_family": "business_logic",
                "execution_context": str(execution_context or "external"),
                "discovery_method": "teste de transição de estado (replay/skip/race) sobre tráfego observado",
            },
        })
    if raw:
        try:
            from app.services.findings_extractor import persist_finding_dicts

            result["findings_created"] = persist_finding_dicts(
                db, job, raw, default_tool="state_machine_probe",
                default_target=str(getattr(job, "target_query", "") or ""), source_item=None,
            )
        except Exception:  # noqa: BLE001
            pass
    result["wins"] = [m["mission"] for m in (mission_replay, mission_skip, mission_race) if m.get("win")]
    return result
