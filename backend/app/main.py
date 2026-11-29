import logging
import re

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

from app.api.routes_auth import router as auth_router
from app.api.routes_identities import router as identities_router
from app.api.routes_management import router as management_router
from app.api.routes_scans import router as scans_router
from app.api.routes_ws import router as ws_router
from app.api.routes_agent_flow import router as agent_flow_router
from app.api.routes_pentest import router as pentest_router
from app.api.routes_exploration import router as exploration_router
from app.api.routes_bas import router as bas_router
from app.api.routes_api_test import router as api_test_router
from app.core.config import settings
from app.core.security import get_password_hash
from app.db.session import Base, engine
from app.models.models import User


app = FastAPI(title=settings.app_name)


def _build_cors_config() -> tuple[list[str] | str, str | None]:
    """
    Constrói configuração de CORS.
    
    Se um regex custom for configurado, usa apenas regex.
    Caso contrário, usa lista de origins + regex para IPs locais.
    """
    # Se há regex customizado, usa só regex
    if settings.frontend_origin_regex:
        return ["*"], settings.frontend_origin_regex
    
    # Caso contrário, combina origens explícitas com regex para IPs locais
    origins: list[str] = []
    for raw in [settings.frontend_origin, settings.frontend_origins]:
        if not raw:
            continue
        origins.extend([item.strip() for item in str(raw).split(",") if item.strip()])
    
    # Remove duplicatas. Não adicionar "*" quando allow_credentials=True:
    # wildcard torna a política permissiva e contradiz a allowlist/regex.
    origins = list(dict.fromkeys(origins))
    
    # Regex para IPs locais: localhost, 127.0.0.1, 192.168.x.x, 10.x.x.x, 172.16-31.x.x
    regex = (
        r"^https?://(localhost|127\.0\.0\.1|"
        r"192\.168\.\d{1,3}\.\d{1,3}|"
        r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})"
        r"(:\d+)?$"
    )
    
    return origins, regex

_cors_origins_list, _cors_regex = _build_cors_config()
_cors_origin_pattern = re.compile(_cors_regex) if _cors_regex else None


def _origin_allowed(origin: str | None) -> bool:
    if not origin:
        return False
    if origin in _cors_origins_list:
        return True
    return bool(_cors_origin_pattern and _cors_origin_pattern.fullmatch(origin))

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins_list,
    allow_origin_regex=_cors_regex,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception):
    """Garante que erros 500 carreguem cabeçalhos CORS.

    O CORSMiddleware fica fora do ServerErrorMiddleware do Starlette, então uma
    exceção não tratada retorna sem ``Access-Control-Allow-Origin`` — e o
    navegador mascara o 500 real como "erro de CORS". Aqui adicionamos os
    cabeçalhos manualmente para que o frontend veja o erro verdadeiro.
    """
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    headers: dict[str, str] = {}
    origin = request.headers.get("origin")
    if _origin_allowed(origin):
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Vary"] = "Origin"
    return JSONResponse(
        status_code=500,
        content={"detail": "Erro interno do servidor"},
        headers=headers,
    )


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    seed_admin_user()
    seed_skill_library_data()
    start_skill_rag()
    start_platform_guard()
    start_credential_capture_reaper()


def start_skill_rag():
    """Warm the versioned Skill corpus into pgvector on every deployment."""
    from app.services.skill_rag_indexer import start_skill_index_background

    start_skill_index_background()


def start_credential_capture_reaper():
    """Idle-timeout enforcement for interactive CDP session capture.

    Must run in-process with start_capture()'s Playwright objects —
    credential_capture_service._ACTIVE_CAPTURES is a plain in-process dict
    with no cross-process visibility, so a Celery-beat task (a separate
    worker process) could never see or reap entries in it. IDLE_TIMEOUT_SECONDS
    was declared but unenforced before this.
    """
    import asyncio
    from app.services.credential_capture_service import run_idle_capture_reaper_loop

    asyncio.ensure_future(run_idle_capture_reaper_loop())


def start_platform_guard():
    """Guardião autônomo do backend (thread daemon).

    Fecha o meta-SPOF "quem vigia o vigia": o watchdog (beat→worker_scope) se
    auto-cura, mas se o PRÓPRIO laço cair, ninguém o revive. O backend está
    SEMPRE de pé (serve a API), então uma thread leve checa periodicamente a
    saúde e auto-corrige — independente do beat e de qualquer navegador aberto."""
    import os
    import threading
    import time

    if str(os.getenv("PLATFORM_GUARD_ENABLED", "true")).lower() in ("0", "false", "no"):
        logger.info("platform guard desativado por env")
        return

    interval = max(30, int(os.getenv("PLATFORM_GUARD_INTERVAL", "60")))

    def _loop():
        # pequena espera p/ o resto do boot (workers/beat subindo) assentar.
        time.sleep(max(15, interval // 2))
        while True:
            try:
                from app.db.session import SessionLocal
                from app.services.platform_health import run_platform_self_heal, record_guard_heartbeat, record_watchdog_heartbeat
                record_guard_heartbeat()  # prova de vida do PRÓPRIO guardião
                # O heartbeat do watchdog é escrito pela task do beat — que pode
                # atrasar atrás de inundações de worker.heartbeat nas filas e
                # disparar detecção falsa de "watchdog stale" → restarts em
                # loop de celery_beat/worker_scope (incidente 2026-11-04). O
                # guard (sempre de pé) também o grava: latência de fila não
                # pode matar containers. A recuperação real de scans órfãos é
                # a seção 3 do self-heal (baseada em DB, independente do beat).
                record_watchdog_heartbeat()
                db = SessionLocal()
                try:
                    run_platform_self_heal(db, source="backend_thread", force=True)
                finally:
                    db.close()
            except Exception as exc:
                logger.warning("platform guard loop error: %s", exc)
            time.sleep(interval)

    threading.Thread(target=_loop, name="platform-guard", daemon=True).start()
    logger.warning("platform guard iniciado (intervalo=%ss)", interval)


def seed_admin_user():
    db: Session = Session(bind=engine)
    try:
        existing = db.query(User).filter(User.email == settings.admin_email).first()
        if existing:
            if not existing.is_admin:
                existing.is_admin = True
                db.commit()
            return

        admin = User(
            email=settings.admin_email,
            password_hash=get_password_hash(settings.admin_password),
            is_active=True,
            is_admin=True,
        )
        db.add(admin)
        db.commit()
    finally:
        db.close()


def seed_skill_library_data():
    from app.services.skill_library_service import seed_skill_library
    db: Session = Session(bind=engine)
    try:
        seed_skill_library(db)
    finally:
        db.close()


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(auth_router)
app.include_router(scans_router)
app.include_router(management_router)
app.include_router(ws_router)
app.include_router(agent_flow_router)
app.include_router(pentest_router)
app.include_router(exploration_router)
app.include_router(bas_router)
app.include_router(api_test_router)
app.include_router(identities_router)
