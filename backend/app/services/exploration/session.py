"""session.py — identidade descartável e sessão autenticada do grafo.

Pentester de verdade não testa só a superfície anônima: ele cria uma conta
descartável, loga, e aí sim cavam-se IDOR/BOLA/privesc/business logic. Este
módulo é o ciclo de vida dessa identidade:

1. ``parse_self_register_output`` — extrai o JSON do self-register-probe
   (conta criada + token/cookie de login), mecânico, sem LLM.
2. ``save_session`` / ``get_session`` — o material de sessão vive em
   ``job.state_data["exploration"]["session"]``: credenciais da conta
   descartável, token bearer e cookie de sessão.
3. ``auth_context_from_session`` — converte o material no formato que
   ``kali_executor._auth_headers_from_skill_context`` já injeta no runner
   (nuclei -H, sqlmap --cookie, dalfox --header, katana -H…), então TODA ação
   posterior do grafo roda autenticada.
4. ``registration_surface_exists`` — heurística mecânica (form com campo de
   senha, URL de register/signup/login) que autoriza o bootstrap de sessão.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

_REGISTER_HINTS = ("register", "signup", "sign-up", "criar-conta", "cadastro")
_LOGIN_HINTS = ("login", "signin", "sign-in", "auth", "session")
_PASSWORD_FIELD_HINTS = ("password", "senha", "passwd", "pwd")


def parse_self_register_output(stdout: str) -> dict[str, Any] | None:
    """Extrai o JSON do self-register-probe do stdout (tolerante a ruído)."""
    text = str(stdout or "")
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or not data.get("registered"):
        return None
    return {
        "email": str(data.get("email") or ""),
        "password": str(data.get("password") or ""),
        "registration_endpoint": str(data.get("registration_endpoint") or ""),
        "logged_in": bool(data.get("logged_in")),
        "login_endpoint": str(data.get("login_endpoint") or ""),
        "auth_token": str(data.get("auth_token") or ""),
        "set_cookie": str(data.get("set_cookie") or ""),
    }


def save_session(db, job, session: dict[str, Any], *, intent_id: int | None = None) -> dict[str, Any]:
    """Persiste o material de sessão no state_data do scan (idempotente)."""
    material = {
        **session,
        "established_at": datetime.now().isoformat(),
        "intent_id": int(intent_id) if intent_id else None,
    }
    state = dict(job.state_data or {})
    exploration = dict(state.get("exploration") or {})
    exploration["session"] = material
    state["exploration"] = exploration
    job.state_data = state
    db.flush()
    return material


def get_session(job) -> dict[str, Any] | None:
    """Material de sessão ativo, se houver (e se o login aconteceu)."""
    state = dict(getattr(job, "state_data", None) or {})
    session = dict((state.get("exploration") or {}).get("session") or {})
    if not session or not session.get("logged_in"):
        return None
    if not (session.get("auth_token") or session.get("set_cookie")):
        return None
    return session


def auth_context_from_session(session: dict[str, Any] | None) -> dict[str, Any]:
    """Converte sessão em auth_context no formato do kali_executor."""
    if not session:
        return {}
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    token = str(session.get("auth_token") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw_cookie = str(session.get("set_cookie") or "").strip()
    if raw_cookie:
        first = raw_cookie.split(";", 1)[0]
        if "=" in first:
            name, value = first.split("=", 1)
            cookies[name.strip()] = value.strip()
    out: dict[str, Any] = {}
    if headers:
        out["headers"] = headers
    if cookies:
        out["cookies"] = cookies
    return out


def registration_surface_exists(db, scan_job_id: int) -> bool:
    """Heurística mecânica: vale tentar criar conta/sessão neste alvo?

    Verdadeiro se a superfície tem URL de register/login OU um form com campo
    de senha (login/registro clássico). Fail-closed: sem superfície, sem probe.
    """
    try:
        from app.models.models import OffensiveEndpoint, OffensiveParameter

        endpoints = (
            db.query(OffensiveEndpoint)
            .filter(OffensiveEndpoint.scan_job_id == int(scan_job_id))
            .order_by(OffensiveEndpoint.id.asc())
            .limit(500)
            .all()
        )
        for ep in endpoints:
            url = str(getattr(ep, "url", "") or "").lower()
            if any(hint in url for hint in _REGISTER_HINTS + _LOGIN_HINTS):
                return True
        params = (
            db.query(OffensiveParameter)
            .filter(OffensiveParameter.scan_job_id == int(scan_job_id))
            .order_by(OffensiveParameter.id.asc())
            .limit(2000)
            .all()
        )
        for param in params:
            name = str(getattr(param, "name", "") or "").lower()
            if any(hint in name for hint in _PASSWORD_FIELD_HINTS):
                return True
        return False
    except Exception:  # noqa: BLE001 — heurística nunca derruba o loop
        logger.debug("registration_surface_exists indisponível", exc_info=True)
        return False
