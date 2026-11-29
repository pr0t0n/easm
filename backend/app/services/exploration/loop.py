"""loop.py — loop do planner (tick minuto a minuto via Celery beat).

Não é polling burro: o tick agrupa os gatilhos com conteúdo (debounce),
roda UMA rodada do planner por scan ativo, garante o piso duro via
coverage materializer, varre intents zumbis e drena a fronteira de execução.

Stall detector mecânico: se não entra fact novo há ``STALL_ROUND_LIMIT``
rodadas, força pivot (emite cobertura para goals parados) e, persistindo,
grava um gap report honesto no state_data — nunca finge progresso.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from app.models.models import ScanJob
from app.services.exploration.coverage_materializer import materialize_coverage_intents
from app.services.exploration.executor import run_open_intents, sweep_zombie_intents
from app.services.exploration.facts import last_fact_at
from app.services.exploration.planner import (
    mark_triggers_processed,
    pending_triggers,
    run_planner_round,
)

logger = logging.getLogger(__name__)

ACTIVE_SCAN_STATUSES = {"running", "in_progress", "queued", "processing"}
STALL_ROUND_LIMIT = 3
EXECUTION_DRAIN_LIMIT = 2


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
    """Um tick completo para um scan: triggers → planner → piso → execução."""
    facts_before = last_fact_at(db, int(job.id))

    triggers = pending_triggers(db, int(job.id))
    round_result = run_planner_round(db, job, triggers=triggers or None)
    if triggers:
        mark_triggers_processed(db, triggers)

    coverage = materialize_coverage_intents(db, job, planner_round=int(round_result.get("round") or 0))
    swept = sweep_zombie_intents(db, int(job.id))
    outcomes = run_open_intents(db, job, limit=EXECUTION_DRAIN_LIMIT)

    facts_after = last_fact_at(db, int(job.id))
    had_new_fact = facts_after is not None and facts_after != facts_before
    stall = _detect_stall(db, job, had_new_fact=had_new_fact)

    return {
        "scan_id": int(job.id),
        "planner_round": round_result.get("round"),
        "triggers_processed": len(triggers),
        "coverage_intents": len(coverage),
        "intents_executed": len(outcomes),
        "zombies_swept": len(swept),
        **stall,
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
