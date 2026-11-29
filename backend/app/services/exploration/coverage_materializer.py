"""coverage_materializer.py — piso duro determinístico do grafo de exploração.

Bot mecânico (sem LLM) que garante o piso: nenhum goal de família fica parado
sem trabalho proposto. Se um goal ``family`` está aberto há M rodadas sem
intent ativo e sem fact observado da família, o materializador emite um intent
de cobertura — mesmo com o planner LLM desligado, o grafo nunca fica vazio.

É o equivalente determinístico ao "frontier vazia + goal aberto ⇒ emitir".
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.models import ScanFact, ScanGoal, ScanIntent
from app.services.exploration.admission import admit_intents

logger = logging.getLogger(__name__)

STALE_ROUND_THRESHOLD = 2


def _family_surface_sample(db, scan_job_id: int, family_id: str, *, limit: int = 3) -> list[dict[str, Any]]:
    """Amostra concreta de superfície para o intent de cobertura da família."""
    try:
        from app.services.family_test_runner import resolve_surfaces
        from app.services.skill_book_service import get_skill_book
        from app.models.models import ScanJob

        job = db.query(ScanJob).filter(ScanJob.id == int(scan_job_id)).first()
        book = get_skill_book(db, family_id)
        playbook = dict((book or {}).get("playbook") or {})
        surface_kinds = list(playbook.get("surface_kinds") or [])
        if not job or not surface_kinds:
            return []
        surfaces = resolve_surfaces(db, job, surface_kinds, limit_per_kind=1)
        out: list[dict[str, Any]] = []
        for surface in surfaces[:limit]:
            out.append({
                "url": str(surface.get("url") or ""),
                "method": str(surface.get("method") or "GET"),
                "param": str(surface.get("param") or surface.get("parameter") or ""),
            })
        return [s for s in out if s.get("url")]
    except Exception:  # noqa: BLE001
        logger.debug("coverage materializer: surface sample indisponível", exc_info=True)
        return []


def materialize_coverage_intents(db, job, *, planner_round: int) -> list[ScanIntent]:
    """Emite intents de cobertura para goals de família parados (idempotente)."""
    open_family_goals = (
        db.query(ScanGoal)
        .filter(
            ScanGoal.scan_job_id == int(job.id),
            ScanGoal.status == "open",
            ScanGoal.source == "family",
        )
        .all()
    )
    if not open_family_goals:
        return []

    active_families = {
        str(row.family_id)
        for row in db.query(ScanIntent).filter(
            ScanIntent.scan_job_id == int(job.id),
            ScanIntent.state.in_(["open", "running"]),
            ScanIntent.family_id.isnot(None),
        ).all()
    }
    probed_families = {
        str(row.family_id)
        for row in db.query(ScanFact).filter(
            ScanFact.scan_job_id == int(job.id),
            ScanFact.confidence == "observed",
            ScanFact.family_id.isnot(None),
        ).all()
    }

    proposals: list[dict[str, Any]] = []
    for goal in open_family_goals:
        family_id = str(goal.vuln_class or "")
        if not family_id:
            continue
        if family_id in active_families:
            continue
        stale = int(goal.stale_rounds or 0)
        if family_id in probed_families and stale < STALE_ROUND_THRESHOLD:
            continue
        surfaces = _family_surface_sample(db, int(job.id), family_id)
        if surfaces:
            for surface in surfaces:
                proposals.append({
                    "summary": f"coverage: provar/refutar {family_id} em {surface['url'][:120]}",
                    "family_id": family_id,
                    "surface": surface,
                    "goal_id": int(goal.id),
                })
        else:
            proposals.append({
                "summary": f"coverage: provar/refutar {family_id} na superfície do scan",
                "family_id": family_id,
                "surface": {},
                "goal_id": int(goal.id),
            })

    if not proposals:
        return []
    admitted, rejected = admit_intents(
        db,
        int(job.id),
        proposals,
        owner="coverage-materializer",
        planner_round=planner_round,
        max_admit=6,
    )
    if rejected:
        logger.info("coverage materializer: %d rejeitados (%s)", len(rejected), {r.get("reason") for r in rejected})
    return admitted
