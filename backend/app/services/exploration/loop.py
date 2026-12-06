"""loop.py — loop do planner (tick minuto a minuto via Celery beat).

Não é polling burro: o tick agrupa os gatilhos com conteúdo (debounce),
roda UMA rodada do planner por scan ativo, varre intents zumbis e drena a
fronteira de execução.

Fluxo ARTEX-LLM: não existe mais materializador determinístico de cobertura
— os GOALS continuam mecânicos (o que provar/refutar), mas TODO intent
executável nasce do planner LLM com ação concreta (tool Kali + alvo), com o
RAG dos livros H1 como conhecimento no situational. Sem LLM o grafo não
fabrica trabalho: registra stall/gap honesto em vez de emitir cobertura
mecânica.

Stall detector mecânico: se não entra fact novo há ``STALL_ROUND_LIMIT``
rodadas, marca pivot e, persistindo, grava um gap report honesto no
state_data — nunca finge progresso.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from app.models.models import ScanJob
from app.services.exploration.admission import admit_intents
from app.services.exploration.executor import run_open_intents, sweep_zombie_intents
from app.services.exploration.facts import last_fact_at
from app.services.exploration.goals import open_goals
from app.services.exploration.planner import (
    mark_triggers_processed,
    pending_triggers,
    run_planner_round,
)

logger = logging.getLogger(__name__)

ACTIVE_SCAN_STATUSES = {"running", "in_progress", "queued", "processing"}
STALL_ROUND_LIMIT = 3
EXPLORATION_ENGINE = "exploration"


def is_exploration_mode(job: ScanJob) -> bool:
    """Fluxo attacker: o grafo é o motor do scan (sem pipeline faseado)."""
    state = dict(job.state_data or {})
    return str(state.get("scan_engine") or "") == EXPLORATION_ENGINE


def _emit_recon_bootstrap(db, job: ScanJob, planner_round: int) -> list:
    """Primeiro passo do fluxo attacker: recon da raiz alimenta a superfície.

    Idempotente — só emite se não houver endpoints persistidos e nenhum intent
    recon já criado para o scan.
    """
    from app.models.models import OffensiveEndpoint, ScanIntent

    has_surface = (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == int(job.id))
        .count()
    )
    if has_surface:
        return []
    intents = (
        db.query(ScanIntent)
        .filter(ScanIntent.scan_job_id == int(job.id))
        .all()
    )
    for existing in intents:
        metadata = dict(existing.intent_metadata or {})
        if str(metadata.get("type") or "") == "recon_bootstrap":
            return []
    base_url = str(job.target_query or "").strip()
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"
    admitted, _ = admit_intents(
        db,
        int(job.id),
        [{
            "summary": f"recon bootstrap: mapear a superfície de {base_url}",
            "surface": {"url": base_url, "method": "GET"},
            "metadata": {"type": "recon_bootstrap"},
        }],
        owner="exploration-bootstrap",
        planner_round=planner_round,
    )
    return admitted


def _emit_session_bootstrap(db, job: ScanJob, planner_round: int) -> list:
    """Habilitação de pentest real: superfície com registro/login e nenhuma
    sessão ativa ⇒ self-register-probe mecânico (enablement, não teste
    fabricado — sem identidade descartável nada autenticado existe).

    Idempotente: uma sessão ativa, ou um intent self-register já emitido,
    encerram o bootstrap. A recusa do alvo (registered:false) também encerra
    — o fato negativo fica registrado e o grafo segue anônimo.
    """
    from app.models.models import ScanIntent
    from app.services.exploration.session import get_session, registration_surface_exists

    if get_session(job):
        return []
    if not registration_surface_exists(db, int(job.id)):
        return []
    intents = (
        db.query(ScanIntent)
        .filter(ScanIntent.scan_job_id == int(job.id))
        .all()
    )
    for existing in intents:
        metadata = dict(existing.intent_metadata or {})
        action = dict(metadata.get("action") or {})
        if str(metadata.get("type") or "") == "session_bootstrap" or str(action.get("tool") or "") == "self-register-probe":
            return []
    base_url = str(job.target_query or "").strip()
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"
    admitted, _ = admit_intents(
        db,
        int(job.id),
        [{
            "summary": f"estabelecer identidade descartável e sessão autenticada em {base_url}",
            "family_id": "auth_bypass",
            "surface": {"url": base_url, "method": "GET"},
            "action": {"tool": "self-register-probe", "target": base_url, "args": []},
            "mechanism": "self-register-probe",
            "metadata": {"type": "session_bootstrap"},
        }],
        owner="exploration-bootstrap",
        planner_round=planner_round,
    )
    return admitted


HARVEST_PROBE_TOOLS = ("js-harvest-probe", "runtime-harvest-probe")


def _emit_harvest_bootstrap(db, job: ScanJob, planner_round: int) -> list:
    """Elo de orquestração estilo ARTEX (recon → JS/API mining → vuln).

    Após o recon bootstrap gerar superfície, o harvest de bundles JS
    (js-api-mining do ARTEX) e o harvest de runtime (XHRs reais da SPA)
    rodam MECANICAMENTE — é enablement de superfície, não teste fabricado.
    Sem este elo, o planner LLM pequeno mira só nos endpoints do crawl e as
    rotas de API (onde moram sqli/nosql/idor reais) nunca entram no mapa.

    Idempotente: qualquer intent de harvest já emitido encerra o bootstrap.
    """
    from app.models.models import OffensiveEndpoint, ScanIntent

    has_surface = (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == int(job.id))
        .count()
    )
    if not has_surface:
        return []
    intents = (
        db.query(ScanIntent)
        .filter(ScanIntent.scan_job_id == int(job.id))
        .all()
    )
    for existing in intents:
        metadata = dict(existing.intent_metadata or {})
        action = dict(metadata.get("action") or {})
        if str(metadata.get("type") or "") == "harvest_bootstrap" or str(action.get("tool") or "") in HARVEST_PROBE_TOOLS:
            return []
    base_url = str(job.target_query or "").strip()
    if not base_url.startswith(("http://", "https://")):
        base_url = f"http://{base_url}"
    admitted, _ = admit_intents(
        db,
        int(job.id),
        [
            {
                "summary": (
                    f"harvest de superfície ({tool}) em {base_url}: minerar bundles JS/XHRs "
                    "para mapear a API real que o crawl não vê"
                ),
                "surface": {"url": base_url, "method": "GET"},
                "action": {"tool": tool, "target": base_url, "args": []},
                "mechanism": tool,
                "metadata": {"type": "harvest_bootstrap"},
            }
            for tool in HARVEST_PROBE_TOOLS
        ],
        owner="exploration-bootstrap",
        planner_round=planner_round,
    )
    return admitted


def _finalize_if_settled(db, job: ScanJob, *, stall_rounds: int) -> dict[str, Any]:
    """Encerra o scan quando o grafo assenta — nunca finge progresso.

    - Todos os goals provados (sem goals abertos) e fronteira vazia ⇒ completed.
    - Stall persistente sem trabalho na fronteira ⇒ completed_with_gaps + gap
      report honesto (o que ficou sem prova e por quê).
    """
    from app.models.models import ScanIntent

    if job.status != "running":
        return {"settled": False}
    active = (
        db.query(ScanIntent)
        .filter(
            ScanIntent.scan_job_id == int(job.id),
            ScanIntent.state.in_(["open", "running"]),
        )
        .count()
    )
    if active:
        return {"settled": False}

    remaining_open = open_goals(db, int(job.id))
    if not remaining_open:
        job.status = "completed"
        job.current_step = "Exploração concluída: todos os goals provados ou refutados"
        _save_exploration_state(db, job, {
            **_exploration_state(job),
            "settled_at": datetime.now().isoformat(),
            "settled_reason": "all_goals_met",
        })
        db.flush()
        return {"settled": True, "outcome": "completed"}

    if stall_rounds >= STALL_ROUND_LIMIT * 2:
        open_list = [f"{g.vuln_class or 'invariant'} (medida parcial registrada)" for g in remaining_open][:10]
        job.status = "completed_with_gaps"
        job.current_step = "Exploração encerrada com gaps: superfície esgotada sem prova adicional"
        _save_exploration_state(db, job, {
            **_exploration_state(job),
            "settled_at": datetime.now().isoformat(),
            "settled_reason": "stall_without_frontier",
            "open_goals": open_list,
        })
        db.flush()
        return {"settled": True, "outcome": "completed_with_gaps", "open_goals": open_list}

    return {"settled": False}


def _active_scans(db) -> list[ScanJob]:
    return (
        db.query(ScanJob)
        .filter(ScanJob.status.in_(sorted(ACTIVE_SCAN_STATUSES)))
        .order_by(ScanJob.id.asc())
        .limit(20)
        .all()
    )


def _exploration_state(job: ScanJob) -> dict[str, Any]:
    state = dict(job.state_data or {})
    exploration = dict(state.get("exploration") or {})
    return exploration


def _save_exploration_state(db, job: ScanJob, exploration: dict[str, Any]) -> None:
    state = dict(job.state_data or {})
    state["exploration"] = exploration
    job.state_data = state
    db.flush()


def _detect_stall(db, job: ScanJob, *, had_new_fact: bool) -> dict[str, Any]:
    """Rodadas sem fact novo ⇒ pivot forçado; persistindo ⇒ gap report honesto."""
    exploration = _exploration_state(job)
    stall_rounds = 0 if had_new_fact else int(exploration.get("stall_rounds") or 0) + 1
    exploration["stall_rounds"] = stall_rounds
    result: dict[str, Any] = {"stall_rounds": stall_rounds, "pivot_forced": False, "gap_report": False}

    if stall_rounds >= STALL_ROUND_LIMIT:
        result["pivot_forced"] = True
        if stall_rounds >= STALL_ROUND_LIMIT * 2 and not exploration.get("gap_report"):
            exploration["gap_report"] = {
                "generated_at": datetime.now().isoformat(),
                "stall_rounds": stall_rounds,
                "message": (
                    "Scan sem facts novos por múltiplas rodadas. Possíveis causas: "
                    "superfície esgotada, ferramentas indisponíveis ou alvo sem "
                    "resposta. O grafo registra o gap em vez de fabricar progresso."
                ),
            }
            result["gap_report"] = True
    _save_exploration_state(db, job, exploration)
    return result


def run_scan_tick(db, job: ScanJob) -> dict[str, Any]:
    """Um tick completo para um scan: triggers → planner → execução."""
    facts_before = last_fact_at(db, int(job.id))

    bootstrap: list = []
    session_bootstrap: list = []
    harvest_bootstrap: list = []
    if is_exploration_mode(job):
        bootstrap = _emit_recon_bootstrap(db, job, planner_round=0)
        session_bootstrap = _emit_session_bootstrap(db, job, planner_round=0)
        harvest_bootstrap = _emit_harvest_bootstrap(db, job, planner_round=0)

    triggers = pending_triggers(db, int(job.id))
    round_result = run_planner_round(db, job, triggers=triggers or None)
    if triggers:
        mark_triggers_processed(db, triggers)

    swept = sweep_zombie_intents(db, int(job.id))
    # Dreno configurável (settings.exploration_drain_limit / _parallel_executions):
    # o executor claimeia em CAS, commita e executa em threads com sessão
    # própria — a fronteira não fica mais atrás de um único intent lento.
    outcomes = run_open_intents(db, job)

    facts_after = last_fact_at(db, int(job.id))
    had_new_fact = facts_after is not None and facts_after != facts_before
    stall = _detect_stall(db, job, had_new_fact=had_new_fact)

    settled: dict[str, Any] = {"settled": False}
    if is_exploration_mode(job):
        settled = _finalize_if_settled(db, job, stall_rounds=int(stall.get("stall_rounds") or 0))

    return {
        "scan_id": int(job.id),
        "planner_round": round_result.get("round"),
        "triggers_processed": len(triggers),
        "intents_executed": len(outcomes),
        "zombies_swept": len(swept),
        "bootstrap_emitted": len(bootstrap),
        "session_bootstrap_emitted": len(session_bootstrap),
        "harvest_bootstrap_emitted": len(harvest_bootstrap),
        **stall,
        **settled,
    }


def exploration_planner_tick(db=None) -> dict[str, Any]:
    """Entry point do beat: roda um tick por scan ativo. Nunca derruba o beat."""
    own_session = db is None
    if own_session:
        from app.db.session import SessionLocal

        db = SessionLocal()
    results: list[dict[str, Any]] = []
    try:
        for job in _active_scans(db):
            try:
                results.append(run_scan_tick(db, job))
                db.commit()
            except Exception:  # noqa: BLE001 — um scan quebrado não para os outros
                db.rollback()
                logger.exception("exploration tick falhou no scan %s", job.id)
    finally:
        if own_session:
            db.close()
    return {"scans": len(results), "results": results}
