"""Rotas da Exploration Layer: grafo de goals/intents/facts e mapa por endpoint."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.api.routes_pentest import _scan_or_404
from app.models.models import (
    ScanFact,
    ScanGoal,
    ScanIntent,
    ScanPlannerEvent,
    ScanPlannerTodo,
    User,
)
from app.services.exploration.evidence_roles import scan_evidence_role_summary
from app.services.exploration.goals import goals_summary

router = APIRouter(prefix="/api/exploration", tags=["exploration"])


def _intent_dict(intent: ScanIntent) -> dict[str, Any]:
    metadata = dict(intent.intent_metadata or {})
    action = metadata.get("action") if isinstance(metadata.get("action"), dict) else None
    return {
        "id": intent.id,
        "summary": intent.summary,
        "family_id": intent.family_id,
        "goal_id": intent.goal_id,
        "surface": dict(intent.surface or {}),
        "state": intent.state,
        "owner": intent.owner,
        "output_conclusion": intent.output_conclusion,
        "blocked_reason": intent.blocked_reason,
        "continue_count": int(intent.continue_count or 0),
        "retry_count": int(intent.retry_count or 0),
        "planner_round": int(intent.planner_round or 0),
        "fact_ids": list(intent.fact_ids or []),
        "parent_ids": list(intent.parent_ids or []),
        "type": str(metadata.get("type") or ""),
        "action": action,
        "created_at": intent.created_at.isoformat() if intent.created_at else None,
    }


def _fact_dict(fact: ScanFact) -> dict[str, Any]:
    return {
        "id": fact.id,
        "summary": fact.summary,
        "detail": fact.detail,
        "confidence": fact.confidence,
        "negative": bool(fact.negative),
        "family_id": fact.family_id,
        "intent_id": fact.intent_id,
        "finding_id": fact.finding_id,
        "recheck_count": int(fact.recheck_count or 0),
        "created_at": fact.created_at.isoformat() if fact.created_at else None,
    }


_SENSITIVE_SESSION_KEYS = frozenset({"password", "auth_token", "set_cookie"})


def _public_exploration_state(scan: Any) -> dict[str, Any]:
    """Estado da exploração seguro para a UI: sessão sem material credencial."""
    state = dict((scan.state_data or {}).get("exploration") or {})
    session = state.get("session")
    if isinstance(session, dict):
        state["session"] = {k: v for k, v in session.items() if k not in _SENSITIVE_SESSION_KEYS}
    return state


@router.get("/scans/{scan_id}/graph")
def exploration_graph(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    intents_limit: int = Query(200, ge=1, le=1000),
    facts_limit: int = Query(200, ge=1, le=1000),
    events_limit: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    """Grafo completo: goals (com medida), intents, facts, todos e eventos."""
    scan = _scan_or_404(db, scan_id, current_user)
    goals = goals_summary(db, scan.id)
    intents = (
        db.query(ScanIntent)
        .filter(ScanIntent.scan_job_id == scan.id)
        .order_by(ScanIntent.id.desc())
        .limit(intents_limit)
        .all()
    )
    facts = (
        db.query(ScanFact)
        .filter(ScanFact.scan_job_id == scan.id)
        .order_by(ScanFact.id.desc())
        .limit(facts_limit)
        .all()
    )
    todos = (
        db.query(ScanPlannerTodo)
        .filter(ScanPlannerTodo.scan_job_id == scan.id)
        .order_by(ScanPlannerTodo.ordem.asc())
        .limit(300)
        .all()
    )
    events = (
        db.query(ScanPlannerEvent)
        .filter(ScanPlannerEvent.scan_job_id == scan.id)
        .order_by(ScanPlannerEvent.id.desc())
        .limit(events_limit)
        .all()
    )
    state_counts: dict[str, int] = {}
    for intent in intents:
        state_counts[str(intent.state)] = state_counts.get(str(intent.state), 0) + 1
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "scan_engine": str((scan.state_data or {}).get("scan_engine") or "pipeline"),
        "goals": goals,
        "intents": [_intent_dict(i) for i in intents],
        "intents_by_state": state_counts,
        "facts": [_fact_dict(f) for f in facts],
        "todos": [
            {
                "id": t.id,
                "ordem": t.ordem,
                "content": t.content,
                "status": t.status,
                "depends_on_fact_ids": list(t.depends_on_fact_ids or []),
                "emitted_intent_id": t.emitted_intent_id,
                "planner_round": t.planner_round,
            }
            for t in todos
        ],
        "events": [
            {
                "id": e.id,
                "kind": e.kind,
                "intent_id": e.intent_id,
                "finding_id": e.finding_id,
                "detail": e.detail,
                "fact_ids": list(e.fact_ids or []),
                "processed_at": e.processed_at.isoformat() if e.processed_at else None,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in events
        ],
        "evidence": scan_evidence_role_summary(db, scan.id),
        "planner_enabled": _planner_enabled(),
        "exploration_state": _public_exploration_state(scan),
    }


@router.get("/scans/{scan_id}/endpoint-map")
def exploration_endpoint_map(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Mapa de endpoints com overlay do grafo: intents/facts/findings por URL.

    Cada nó responde: o que já foi testado (intents, estado), o que foi
    descoberto (facts), o que foi provado (findings com papel de evidência) e
    o que está pendente — a visibilidade pedida para o mapa AST.
    """
    from app.models.models import EvidenceArtifact, Finding, OffensiveEndpoint

    scan = _scan_or_404(db, scan_id, current_user)
    endpoints = (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == scan.id)
        .order_by(OffensiveEndpoint.id.asc())
        .limit(500)
        .all()
    )
    intents = db.query(ScanIntent).filter(ScanIntent.scan_job_id == scan.id).all()
    facts = db.query(ScanFact).filter(ScanFact.scan_job_id == scan.id).all()
    findings = db.query(Finding).filter(Finding.scan_job_id == scan.id).all()

    def _norm(url: str | None) -> str:
        return str(url or "").split("#", 1)[0].split("?", 1)[0].rstrip("/").lower()

    intents_by_url: dict[str, list[ScanIntent]] = {}
    for intent in intents:
        url = _norm((intent.surface or {}).get("url"))
        if url:
            intents_by_url.setdefault(url, []).append(intent)

    facts_by_intent: dict[int, list[ScanFact]] = {}
    facts_by_finding: dict[int, list[ScanFact]] = {}
    for fact in facts:
        if fact.intent_id:
            facts_by_intent.setdefault(int(fact.intent_id), []).append(fact)
        if fact.finding_id:
            facts_by_finding.setdefault(int(fact.finding_id), []).append(fact)

    findings_by_url: dict[str, list[Finding]] = {}
    for finding in findings:
        url = _norm(finding.url or (finding.details or {}).get("url") or (finding.details or {}).get("endpoint"))
        if url:
            findings_by_url.setdefault(url, []).append(finding)

    proof_finding_ids = {
        int(row.finding_id)
        for row in db.query(EvidenceArtifact)
        .filter(
            EvidenceArtifact.scan_job_id == scan.id,
            EvidenceArtifact.finding_id.isnot(None),
            EvidenceArtifact.artifact_role == "proof",
        )
        .all()
    }

    nodes: list[dict[str, Any]] = []
    for ep in endpoints:
        url = _norm(ep.normalized_url or ep.url)
        ep_intents = intents_by_url.get(url, [])
        ep_facts: list[ScanFact] = []
        for intent in ep_intents:
            ep_facts.extend(facts_by_intent.get(int(intent.id), []))
        ep_findings = findings_by_url.get(url, [])
        nodes.append({
            "endpoint_id": ep.id,
            "url": ep.url,
            "normalized_url": ep.normalized_url,
            "method": ep.method,
            "status_code": ep.status_code,
            "content_type": ep.content_type,
            "auth_context": ep.auth_context,
            "tags": list(ep.tags or []),
            "intents": [
                {
                    "id": i.id,
                    "summary": (i.summary or "")[:200],
                    "family_id": i.family_id,
                    "state": i.state,
                    "planner_round": int(i.planner_round or 0),
                }
                for i in ep_intents
            ],
            "facts": [
                {
                    "id": f.id,
                    "summary": (f.summary or "")[:200],
                    "confidence": f.confidence,
                    "negative": bool(f.negative),
                    "family_id": f.family_id,
                }
                for f in ep_facts
            ],
            "findings": [
                {
                    "id": f.id,
                    "title": (f.title or "")[:200],
                    "severity": f.severity,
                    "verification_status": f.verification_status,
                    "has_proof": int(f.id) in proof_finding_ids,
                }
                for f in ep_findings
            ],
            "coverage": {
                "tested": any(i.state in {"done", "exhausted"} for i in ep_intents),
                "in_flight": any(i.state in {"open", "running"} for i in ep_intents),
                "proven": any(int(f.id) in proof_finding_ids for f in ep_findings),
                "untested": not ep_intents,
            },
        })

    covered = sum(1 for n in nodes if n["coverage"]["tested"])
    return {
        "scan_id": scan.id,
        "total_endpoints": len(nodes),
        "covered_endpoints": covered,
        "coverage_pct": round(100.0 * covered / len(nodes), 2) if nodes else 0.0,
        "nodes": nodes,
        "edges": _graph_edges(intents),
    }


def _graph_edges(intents: list[ScanIntent]) -> list[dict[str, Any]]:
    """Arestas do grafo: cadeias seriais via parent_ids (integração entre fases)."""
    edges: list[dict[str, Any]] = []
    for intent in intents:
        for parent in list(intent.parent_ids or []):
            edges.append({
                "from_intent_id": int(parent),
                "to_intent_id": int(intent.id),
                "kind": "serial_chain",
            })
    return edges


def _planner_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(settings.exploration_planner_enabled)
    except Exception:  # noqa: BLE001
        return False
