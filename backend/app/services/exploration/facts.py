"""facts.py — serviço de facts do grafo de exploração.

Facts são descobertas afirmativas ou negativas com confiança tipada:
- ``observed``: saiu de output real de ferramenta/proof — verdade operacional.
- ``inferred``: conclusão do planner/correlação — re-checável quando negativo.

Um fact negativo inferido NUNCA vira verdade permanente: ele entra na fila de
recheck (≤1) e só uma observação posterior o confirma ou refuta.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from app.models.models import (
    EXPLORATION_FACT_CONFIDENCES,
    ScanFact,
    ScanPlannerEvent,
)

logger = logging.getLogger(__name__)

MAX_NEGATIVE_RECHECKS = 1


def record_fact(
    db,
    scan_job_id: int,
    *,
    summary: str,
    detail: str | None = None,
    evidence: str | None = None,
    confidence: str = "observed",
    negative: bool = False,
    intent_id: int | None = None,
    finding_id: int | None = None,
    family_id: str | None = None,
    emit_event: bool = True,
) -> ScanFact:
    """Grava um fact e (opcionalmente) emite o evento que acorda o planner."""
    confidence = str(confidence or "observed").lower()
    if confidence not in EXPLORATION_FACT_CONFIDENCES:
        confidence = "observed"

    fact = ScanFact(
        scan_job_id=int(scan_job_id),
        intent_id=int(intent_id) if intent_id else None,
        finding_id=int(finding_id) if finding_id else None,
        family_id=(str(family_id)[:60] if family_id else None),
        summary=str(summary or "")[:4000],
        detail=(str(detail)[:4000] if detail else None),
        evidence=(str(evidence)[:4000] if evidence else None),
        confidence=confidence,
        negative=bool(negative),
    )
    db.add(fact)
    db.flush()

    if emit_event:
        db.add(ScanPlannerEvent(
            scan_job_id=int(scan_job_id),
            kind="fact",
            intent_id=fact.intent_id,
            finding_id=fact.finding_id,
            detail=fact.summary[:2000],
            fact_ids=[fact.id],
        ))
        db.flush()
    return fact


def recheckable_negative_facts(db, scan_job_id: int, *, limit: int = 10) -> list[ScanFact]:
    """Facts negativos inferidos ainda não re-checados — candidatos a recheck."""
    return (
        db.query(ScanFact)
        .filter(
            ScanFact.scan_job_id == int(scan_job_id),
            ScanFact.negative.is_(True),
            ScanFact.confidence == "inferred",
            ScanFact.recheck_count < MAX_NEGATIVE_RECHECKS,
        )
        .order_by(ScanFact.created_at.asc())
        .limit(int(limit))
        .all()
    )


def mark_rechecked(db, fact: ScanFact) -> None:
    fact.recheck_count = int(fact.recheck_count or 0) + 1
    db.flush()


def recent_facts(
    db,
    scan_job_id: int,
    *,
    limit: int = 30,
    include_inferred: bool = True,
) -> list[ScanFact]:
    """Facts mais recentes do scan — janela situacional do planner."""
    q = db.query(ScanFact).filter(ScanFact.scan_job_id == int(scan_job_id))
    if not include_inferred:
        q = q.filter(ScanFact.confidence == "observed")
    return q.order_by(ScanFact.created_at.desc()).limit(int(limit)).all()


def facts_for_intent(db, intent_id: int) -> list[ScanFact]:
    return (
        db.query(ScanFact)
        .filter(ScanFact.intent_id == int(intent_id))
        .order_by(ScanFact.created_at.asc())
        .all()
    )


def fact_counts_by_family(db, scan_job_id: int) -> dict[str, dict[str, int]]:
    """Agregado mecânico usado pela aceitação quantitativa de goals."""
    rows = (
        db.query(ScanFact.family_id, ScanFact.confidence, ScanFact.negative)
        .filter(ScanFact.scan_job_id == int(scan_job_id))
        .all()
    )
    out: dict[str, dict[str, int]] = {}
    for family_id, confidence, negative in rows:
        key = str(family_id or "")
        bucket = out.setdefault(key, {"total": 0, "observed": 0, "inferred": 0, "negative": 0})
        bucket["total"] += 1
        bucket["observed" if confidence == "observed" else "inferred"] += 1
        if negative:
            bucket["negative"] += 1
    return out


def last_fact_at(db, scan_job_id: int) -> datetime | None:
    row = (
        db.query(ScanFact.created_at)
        .filter(ScanFact.scan_job_id == int(scan_job_id))
        .order_by(ScanFact.created_at.desc())
        .first()
    )
    return row[0] if row else None


def summarize_fact(fact: ScanFact) -> dict[str, Any]:
    """Forma compacta para o situational do planner (outputs truncados)."""
    return {
        "id": fact.id,
        "summary": (fact.summary or "")[:240],
        "confidence": fact.confidence,
        "negative": bool(fact.negative),
        "family_id": fact.family_id,
        "intent_id": fact.intent_id,
    }
