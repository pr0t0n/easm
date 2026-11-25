"""Linha de raciocínio do scan: como o teste pensou, fase a fase.

O modelo "fase + cheiro" não é uma esteira sequencial — as fases rodam em
paralelo, convergem evidência, disparam oportunidades (cheiros) umas nas
outras, reabrem a fila quando nova evidência chega e o supervisor replaneja
quando uma tentativa não representa resultado da ferramenta. Este serviço
compõe essa narrativa a partir dos work items, do state_data e dos findings,
para o frontend mostrar o fluxo inteiro (e não só barras de status por fase).
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import Finding, ScanJob, ScanWorkItem
from app.services.offensive_operator_core import PHASE_CONTRACTS

_PHASE_ORDER = list(PHASE_CONTRACTS.keys())
_WAITING_PREFIX = "waiting_for:"


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value or "")


def _phase_status(counts: Counter, total: int) -> str:
    if not total:
        return "pending"
    completed = counts.get("completed", 0) + counts.get("done", 0)
    active = counts.get("running", 0) + counts.get("dispatched", 0) + counts.get("queued", 0) + counts.get("retry", 0)
    failed = counts.get("failed", 0) + counts.get("timeout", 0)
    if active:
        return "running"
    if completed and (failed or counts.get("skipped", 0) or counts.get("blocked", 0)):
        return "partial" if completed < total else "executed"
    if completed == total:
        return "executed"
    if completed:
        return "partial"
    if failed:
        return "failed"
    return "skipped"


def _phase_rows(by_phase: dict[str, list[Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    ordered = [p for p in _PHASE_ORDER if p in by_phase] + sorted(p for p in by_phase if p not in _PHASE_ORDER)
    for phase_id in ordered:
        items = by_phase[phase_id]
        counts: Counter = Counter(str(getattr(item, "status", "") or "unknown") for item in items)
        created = [item.created_at for item in items if getattr(item, "created_at", None)]
        finished = [item.finished_at for item in items if getattr(item, "finished_at", None)]
        tools: Counter = Counter(str(getattr(item, "tool_name", "") or "") for item in items if getattr(item, "tool_name", ""))
        waits: Counter = Counter()
        for item in items:
            # O gate de dependência fala em last_error enquanto o item espera;
            # ao drenar na finalização, o motivo original sobrevive em
            # item_metadata.gate_reason (scan #18: 24+ itens drained).
            meta = dict(getattr(item, "item_metadata", None) or {})
            reasons = [str(getattr(item, "last_error", "") or ""), str(meta.get("gate_reason") or "")]
            for error in reasons:
                if error.startswith(_WAITING_PREFIX):
                    waited = error[len(_WAITING_PREFIX):].split(":")[0].split(",")[0].strip()
                    if waited:
                        waits[waited] += 1
                        break
        contract = dict(PHASE_CONTRACTS.get(phase_id) or {})
        rows.append({
            "phase_id": phase_id,
            "name": str(contract.get("name") or ""),
            "status": _phase_status(counts, len(items)),
            "items": len(items),
            "completed": counts.get("completed", 0) + counts.get("done", 0),
            "failed": counts.get("failed", 0) + counts.get("timeout", 0),
            "skipped": counts.get("skipped", 0),
            "blocked": counts.get("blocked", 0),
            "first_at": _iso(min(created)) if created else "",
            "last_at": _iso(max(finished)) if finished else "",
            "top_tools": [tool for tool, _n in tools.most_common(4)],
            "waiting_on": [{"phase_id": waited, "items": n} for waited, n in waits.most_common(4)],
        })
    return rows


def _event(at: str, kind: str, title: str, *, phase_id: str = "", detail: str = "", link_phase_id: str = "") -> dict[str, Any]:
    return {"at": at, "kind": kind, "phase_id": phase_id, "title": title, "detail": detail, "link_phase_id": link_phase_id}


def _collect_events(items: list[Any], state: dict[str, Any], findings: list[Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for entry in list(state.get("evidence_requeues") or [])[-4:]:
        at = str(entry.get("at") or "")
        count = int(entry.get("count") or 0)
        events.append(_event(
            at, "evidence_requeue",
            f"Nova evidência reabriu a fila: {count} item(ns) reenfileirados",
            detail="O gate reabriu porque uma pré-condição de evidência passou a existir — o plano melhora com o que o teste aprendeu.",
        ))
    broken = dict(state.get("broken_glass") or {})
    if broken.get("at"):
        events.append(_event(
            str(broken.get("at")), "broken_glass",
            f"Broken glass: {int(broken.get('blocked_work_items') or 0)} item(ns) encerrados com honestidade operacional",
            detail=f"status={broken.get('status')} — tentativas interrompidas pelo control plane não contam como resultado negativo da ferramenta.",
        ))
    history = list(dict(state.get("runtime_supervisor") or {}).get("history") or [])
    interesting = [h for h in history if str(h.get("action") or "") not in {"", "continue"}]
    # A história do supervisor repete a mesma ação a cada ciclo de avaliação
    # (scan #18: 8x open_broken_glass em P13). Agrupa por ação+fase+categoria
    # mostrando ocorrências e o timestamp mais recente.
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entry in interesting:
        diagnosis = dict(entry.get("diagnosis") or {})
        key = (
            str(entry.get("action") or "?"),
            str(entry.get("phase_id") or ""),
            str(diagnosis.get("category") or entry.get("status") or ""),
        )
        slot = grouped.setdefault(key, {"count": 0, "at": ""})
        slot["count"] += 1
        at = str(entry.get("evaluated_at") or "")
        if at and at >= slot["at"]:
            slot["at"] = at
    for (action, phase_id, category), slot in sorted(grouped.items(), key=lambda kv: kv[1]["at"]):
        title = f"Supervisor: {action.replace('_', ' ')}"
        if slot["count"] > 1:
            title += f" ({slot['count']}×)"
        events.append(_event(
            slot["at"], "supervisor", title,
            phase_id=phase_id,
            detail=category,
        ))
    redrains: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        meta = dict(getattr(item, "item_metadata", None) or {})
        opp = dict(meta.get("opportunity") or {})
        if opp:
            events.append(_event(
                _iso(getattr(item, "created_at", None)), "opportunity",
                f"Cheiro: {opp.get('rule_id') or 'regra'} → {getattr(item, 'tool_name', '')}",
                phase_id=str(getattr(item, "phase_id", "") or ""),
                detail=str(opp.get("note") or "")[:180],
                link_phase_id=str(opp.get("source_phase_id") or ""),
            ))
        redrain = dict(meta.get("post_scan_redrain") or {})
        if redrain.get("at"):
            key = (str(getattr(item, "phase_id", "") or ""), str(redrain.get("via") or ""))
            slot = redrains.setdefault(key, {"count": 0, "at": ""})
            slot["count"] += 1
            at = str(redrain.get("at"))
            if at >= slot["at"]:
                slot["at"] = at
    for (phase_id, via), slot in sorted(redrains.items(), key=lambda kv: kv[1]["at"]):
        events.append(_event(
            slot["at"], "redrain",
            f"Gap do painel redrenado via MCP: {slot['count']} item(ns) com resultado real persistido",
            phase_id=phase_id,
            detail=via[:120],
            link_phase_id="P21",
        ))
    rank = {"critical": 0, "high": 1, "medium": 2}
    confirmed = [
        finding for finding in findings
        if str(getattr(finding, "verification_status", "") or "") == "confirmed"
        and str(getattr(finding, "severity", "") or "").lower() in rank
    ]
    confirmed.sort(key=lambda finding: (
        rank[str(getattr(finding, "severity", "") or "").lower()],
        getattr(finding, "created_at", None) or datetime.min,
    ))
    for finding in confirmed[:6]:
        events.append(_event(
            _iso(getattr(finding, "created_at", None)), "finding",
            f"Achado {str(getattr(finding, 'severity', '')).upper()} confirmado: {str(getattr(finding, 'title', '') or '')[:90]}",
            detail=str(getattr(finding, "tool", "") or ""),
        ))
    events = [event for event in events if event.get("at")]
    events.sort(key=lambda event: event["at"])
    return events[-40:]


def _collect_links(phases: list[dict[str, Any]], items: list[Any]) -> list[dict[str, Any]]:
    links: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(from_phase: str, to_phase: str, kind: str, detail: str = "") -> None:
        key = (from_phase, to_phase, kind)
        entry = links.setdefault(key, {"from_phase": from_phase, "to_phase": to_phase, "kind": kind, "items": 0, "detail": detail})
        entry["items"] += 1

    for row in phases:
        for wait in row.get("waiting_on") or []:
            key = (str(wait["phase_id"]), row["phase_id"], "dependency_gate")
            links[key] = {
                "from_phase": str(wait["phase_id"]), "to_phase": row["phase_id"],
                "kind": "dependency_gate", "items": int(wait["items"]),
                "detail": "itens aguardaram evidência da fase de origem",
            }
    for item in items:
        meta = dict(getattr(item, "item_metadata", None) or {})
        if dict(meta.get("post_scan_redrain") or {}):
            add("P21", str(getattr(item, "phase_id", "") or ""), "quality_gap_redrain", "gap do quality gate redrenado")
        opp = dict(meta.get("opportunity") or {})
        if opp and opp.get("source_phase_id"):
            add(str(opp["source_phase_id"]), str(getattr(item, "phase_id", "") or ""), "opportunity", str(opp.get("rule_id") or ""))
    return sorted(links.values(), key=lambda link: (link["kind"], link["from_phase"], link["to_phase"]))


def _collect_evolution(items: list[Any], state: dict[str, Any]) -> dict[str, Any]:
    history = list(dict(state.get("runtime_supervisor") or {}).get("history") or [])
    actions: Counter = Counter(str(h.get("action") or "?") for h in history if str(h.get("action") or "") not in {"", "continue"})
    learning = list(dict(state.get("pentest_outcome_learning") or {}).get("recent") or [])
    precisions = [float(entry.get("ema_precision") or 0.0) for entry in learning if entry.get("ema_precision") is not None]
    by_dimension: Counter = Counter(str(entry.get("dimension") or "?") for entry in learning)
    requeues = sum(int(entry.get("count") or 0) for entry in list(state.get("evidence_requeues") or []))
    redrained = sum(1 for item in items if dict(dict(getattr(item, "item_metadata", None) or {}).get("post_scan_redrain") or {}))
    opportunities = sum(1 for item in items if dict(dict(getattr(item, "item_metadata", None) or {}).get("opportunity") or {}))
    followups = dict(state.get("endpoint_followups") or {})
    return {
        "supervisor_actions": [{"action": action, "count": n} for action, n in actions.most_common(6)],
        "evidence_requeued_items": requeues,
        "redrained_items": redrained,
        "opportunity_items": opportunities,
        "endpoint_followups": {
            "endpoints": int(followups.get("endpoints") or 0),
            "scheduled_items": int(followups.get("scheduled_items") or 0),
            "last_endpoint": str(followups.get("last_endpoint") or ""),
            "last_at": str(followups.get("last_at") or ""),
        },
        "learning": {
            "samples": len(learning),
            "by_dimension": [{"dimension": dim, "samples": n} for dim, n in by_dimension.most_common(6)],
            "ema_precision_avg": round(sum(precisions) / len(precisions), 3) if precisions else None,
        },
    }


def compose_scan_flow_narrative(items: list[Any], state: dict[str, Any], findings: list[Any]) -> dict[str, Any]:
    """Função pura: compõe a narrativa a partir de work items, state_data e
    findings (testável sem banco)."""
    by_phase: dict[str, list[Any]] = defaultdict(list)
    for item in items:
        by_phase[str(getattr(item, "phase_id", "") or "")].append(item)
    phases = _phase_rows(by_phase)
    return {
        "version": "scan-flow-narrative-v1",
        "phases": phases,
        "events": _collect_events(items, state, findings),
        "links": _collect_links(phases, items),
        "evolution": _collect_evolution(items, state),
    }


def build_scan_flow_narrative(db: Session, job: ScanJob) -> dict[str, Any]:
    items = (
        db.query(ScanWorkItem)
        .filter(ScanWorkItem.scan_job_id == job.id)
        .order_by(ScanWorkItem.id.asc())
        .limit(5000)
        .all()
    )
    findings = (
        db.query(Finding)
        .filter(Finding.scan_job_id == job.id)
        .order_by(Finding.id.asc())
        .limit(2000)
        .all()
    )
    narrative = compose_scan_flow_narrative(items, dict(job.state_data or {}), findings)
    narrative["scan_id"] = int(job.id)
    narrative["generated_at"] = datetime.now().isoformat()
    return narrative
