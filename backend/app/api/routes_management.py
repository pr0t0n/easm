from datetime import datetime, timedelta
import logging
import os
import re
import secrets
import sys

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, TypeAdapter, ValidationError
from sqlalchemy import func
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

from app.api.deps import apply_company_scope, get_current_user, require_admin, resolve_company_group_id
from app.core.config import settings
from app.core.security import get_password_hash, verify_password
from app.db.session import get_db
from app.models.models import AccessGroup, AgentActivityLog, AgentTraceEvent, AppSetting, AuditEvent, BasAgent, BasEnrollmentToken, BasJob, BasNetworkSegmentTag, BasSchedule, ExecutedToolRun, OperationLine, ScanAuthorization, ScanJob, ScanLog, ScanWorkItem, ScheduledScan, User, VulnerabilityLearning, WorkerHeartbeat, user_access_groups
from app.services.audit_service import log_audit
from app.services.policy_service import ensure_default_policy
from app.services.policy_service import is_target_allowed
from app.services.strategy_runtime import evaluate_scan_authorization
from app.services.scan_profiles import normalize_scan_level, scan_profile
from app.services.scan_scope import initial_pentest_current_step_for_targets, is_explicit_target_inventory
from app.models.models import ClientPolicy, PolicyAllowlistEntry
from app.workers.celery_app import celery
from app.workers.tasks import run_scan_job, run_scan_job_scheduled, run_scan_job_unit, create_vulnerability_learning_task, create_github_hackerone_learning_task
from app.workers.worker_groups import (
    SCHEDULED_WORKER_GROUPS,
    UNIT_WORKER_GROUPS,
    WORKER_GROUPS,
    get_worker_agent_profiles,
    validate_worker_group_contracts,
)
from app.graph.mission import MISSION_ITEMS


router = APIRouter(prefix="/api", tags=["management"])
email_adapter = TypeAdapter(EmailStr)


def _validated_email(value) -> str:
    try:
        return str(email_adapter.validate_python(str(value or "").strip())).lower()
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email invalido") from exc

def _warm_skill_rag_for_scan() -> dict:
    try:
        from app.services.skill_rag_indexer import warm_skill_rag

        return warm_skill_rag(force=False, backfill=True, backfill_limit=250)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _parse_targets(targets_text: str) -> list[str]:
    return [item.strip() for item in targets_text.split(";") if item.strip()]


def _resolve_access_group_id(
    db: Session,
    current_user: User,
    access_group_id: int | None,
    access_group_name: str | None = None,
) -> int | None:
    return resolve_company_group_id(db, current_user, access_group_id, access_group_name, required=True)


DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SIMPLE_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")


def _normalize_domain_candidate(raw_target: str) -> str | None:
    """Returns a canonical host string if the target is a valid domain,
    IPv4, or single-label hostname (`localhost`, container name, etc.).

    Strips any URL noise: scheme, port, path, fragment (`/#/...`), querystring.
    Single-label hosts like `localhost` and `juice-shop` ARE accepted because
    the platform routes targets through the docker bridge for in-scope tests.
    """
    raw = str(raw_target or "").strip().lower()
    if not raw:
        return None

    if raw.startswith("http://"):
        raw = raw[7:]
    elif raw.startswith("https://"):
        raw = raw[8:]

    # Strip fragment first so '/#/' doesn't pollute the path split, then trim
    # path, then port. This is what was breaking `http://localhost:3001/#/`.
    raw = raw.split("#", 1)[0]
    raw = raw.split("?", 1)[0]
    raw = raw.split("/", 1)[0]
    raw = raw.split(":", 1)[0]
    raw = raw.strip(".")
    wildcard = raw.startswith("*.")
    host = raw[2:] if wildcard else raw

    is_valid_domain = DOMAIN_RE.match(host)
    is_valid_ipv4 = IPV4_RE.match(host)
    is_valid_simple = SIMPLE_HOSTNAME_RE.match(host)

    if not host or not (is_valid_domain or is_valid_ipv4 or is_valid_simple):
        return None
    if wildcard and not is_valid_domain:
        # `*.localhost` doesn't make sense; only allow wildcard on real FQDNs.
        return None
    return f"*.{host}" if wildcard and is_valid_domain else host


def _state_phase_entries(job: ScanJob) -> list[dict]:
    state = dict(job.state_data or {})
    raw = state.get("phase_ledger_v2") or state.get("phase_ledger") or []
    if isinstance(raw, dict):
        return [dict(value or {}, phase_id=str(key)) for key, value in raw.items()]
    if isinstance(raw, list):
        return [dict(item or {}) for item in raw if isinstance(item, dict)]
    return []


def _parse_state_ts(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _state_duration_seconds(entry: dict) -> float | None:
    start = _parse_state_ts(entry.get("started_at"))
    finish = _parse_state_ts(entry.get("finished_at"))
    if not start or not finish:
        return None
    return round(max((finish - start).total_seconds(), 0.0), 3)


def _work_queue_runtime_state(db: Session, job: ScanJob) -> dict:
    rows = (
        db.query(ScanWorkItem.phase_id, ScanWorkItem.status, func.count(ScanWorkItem.id))
        .filter(ScanWorkItem.scan_job_id == job.id)
        .group_by(ScanWorkItem.phase_id, ScanWorkItem.status)
        .all()
    )
    if not rows:
        return {}

    terminal_statuses = {"completed", "done", "skipped", "failed", "timeout"}
    active_statuses = {"queued", "retry", "submitted", "dispatched", "running"}
    by_phase: dict[str, dict[str, int]] = {}
    total = terminal = blocked = 0
    for phase_id, status_value, count in rows:
        pid = str(phase_id or "")
        status_text = str(status_value or "").lower()
        count_int = int(count or 0)
        phase = by_phase.setdefault(pid, {"total": 0, "terminal": 0, "active": 0, "blocked": 0})
        phase["total"] += count_int
        total += count_int
        if status_text in terminal_statuses:
            phase["terminal"] += count_int
            terminal += count_int
        elif status_text == "blocked":
            phase["blocked"] += count_int
            blocked += count_int
        elif status_text in active_statuses:
            phase["active"] += count_int
        else:
            phase["active"] += count_int

    scan_status = str(job.status or "").lower()
    if scan_status in {"completed", "done", "finished"}:
        progress = 100
    else:
        progress = min(99, int(terminal / max(1, total - blocked) * 100))

    active_phases = sorted(pid for pid, phase in by_phase.items() if phase["active"] > 0)
    blocked_phases = sorted(pid for pid, phase in by_phase.items() if phase["blocked"] > 0)
    current_phase = active_phases[0] if active_phases else (blocked_phases[0] if blocked_phases else "")
    return {
        "current_phase": current_phase,
        "current_step": current_phase or job.current_step,
        "mission_progress": max(0, min(100, progress)),
    }


def _work_queue_tool_summary(db: Session, job: ScanJob) -> dict:
    rows = (
        db.query(ScanWorkItem.tool_name, ScanWorkItem.status, func.count(ScanWorkItem.id))
        .filter(ScanWorkItem.scan_job_id == job.id)
        .group_by(ScanWorkItem.tool_name, ScanWorkItem.status)
        .all()
    )
    summary: dict[str, dict] = {}
    attempted_statuses = {"completed", "done", "failed", "timeout", "skipped", "submitted", "dispatched", "running", "retry"}
    for tool_name, status_value, count in rows:
        tool = str(tool_name or "").strip().lower()
        if not tool:
            continue
        status_text = str(status_value or "").lower()
        count_int = int(count or 0)
        bucket = summary.setdefault(
            tool,
            {
                "tool": tool,
                "executed": 0,
                "failed": 0,
                "skipped": 0,
                "running": 0,
                "queued": 0,
                "blocked": 0,
                "total": 0,
                "attempted": 0,
            },
        )
        bucket["total"] += count_int
        if status_text in attempted_statuses:
            bucket["attempted"] += count_int
        if status_text in {"completed", "done"}:
            bucket["executed"] += count_int
        elif status_text in {"failed", "timeout"}:
            bucket["failed"] += count_int
        elif status_text == "skipped":
            bucket["skipped"] += count_int
        elif status_text in {"submitted", "dispatched", "running", "retry"}:
            bucket["running"] += count_int
        elif status_text == "queued":
            bucket["queued"] += count_int
        elif status_text == "blocked":
            bucket["blocked"] += count_int
    return {
        "tools": summary,
        "total": sum(item.get("attempted", 0) for item in summary.values()),
    }


def _effective_state_progress(job: ScanJob) -> int:
    progress = int(job.mission_progress or 0)
    entries = _state_phase_entries(job)
    counted = sum(
        1 for entry in entries
        if str(entry.get("status") or "").lower() in {"completed", "partial"}
    )
    if counted:
        progress = max(progress, round((counted / 22) * 100))
    if str(job.status or "").lower() in {"running", "queued", "retrying"}:
        progress = min(progress, 99)
    return max(0, min(100, progress))


def _validate_schedule_targets(targets_text: str) -> tuple[list[str], list[str]]:
    parsed = _parse_targets(targets_text)
    valid_targets: list[str] = []
    invalid_targets: list[str] = []

    for target in parsed:
        normalized = _normalize_domain_candidate(target)
        if normalized:
            valid_targets.append(normalized)
        else:
            invalid_targets.append(target)

    deduped_valid = list(dict.fromkeys(valid_targets))
    return deduped_valid, invalid_targets


SCHEDULE_TARGETS_PER_SCAN = max(1, min(200, int(os.getenv("SCHEDULE_TARGETS_PER_SCAN", "25"))))


def _chunk_targets(targets: list[str], chunk_size: int) -> list[list[str]]:
    """Divide alvos em lotes de no máximo chunk_size para enfileiramento no Celery."""
    return [targets[i:i + chunk_size] for i in range(0, len(targets), chunk_size)]


def _resolve_valid_authorization_code(db: Session, authorization_code: str | None) -> ScanAuthorization | None:
    if not authorization_code:
        return None
    row = (
        db.query(ScanAuthorization)
        .filter(
            ScanAuthorization.authorization_code == authorization_code,
            ScanAuthorization.status == "approved",
        )
        .order_by(ScanAuthorization.created_at.desc())
        .first()
    )
    if not row:
        return None
    if row.expires_at and row.expires_at < datetime.now():
        return None
    return row


def _create_scan_from_schedule(
    db: Session,
    actor_user: User,
    owner_id: int,
    target: str,
    authorization_code: str | None,
    access_group_id: int | None,
    mode: str = "scheduled",
    scan_level: str = "full",
) -> ScanJob:
    batch_targets = _parse_targets(target)
    scan_level = normalize_scan_level(scan_level)
    profile = scan_profile(scan_level)
    explicit_target_inventory = is_explicit_target_inventory(batch_targets)
    if access_group_id is None:
        owner = db.query(User).filter(User.id == owner_id).first()
        if owner and len(owner.groups or []) == 1:
            access_group_id = owner.groups[0].id
    if access_group_id is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empresa/grupo obrigatorio para scan agendado")
    authorization_gate = evaluate_scan_authorization(
        db,
        owner_id=owner_id,
        target_query=target,
        authorization_code=authorization_code,
        enforce_public_targets=bool(settings.enforce_scan_authorization_for_public_targets),
    )
    compliance_status = "approved" if authorization_gate.get("approved") else "authorization_required"
    if compliance_status != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "scan_authorization_required",
                "reason": authorization_gate.get("reason") or "authorization_required",
                "mode": authorization_gate.get("mode"),
                "public_targets": authorization_gate.get("public_targets") or [],
                "authorized_scope": authorization_gate.get("authorized_scope") or [],
            },
        )

    job = ScanJob(
        owner_id=owner_id,
        access_group_id=access_group_id,
        target_query=target,
        authorization_code=authorization_gate.get("authorization_code"),
        mode=mode,
        status="queued" if compliance_status == "approved" else "blocked",
        compliance_status=compliance_status,
        authorization_id=authorization_gate.get("authorization_id"),
        current_step=initial_pentest_current_step_for_targets(batch_targets),
        state_data={
            "rag_warmup": _warm_skill_rag_for_scan(),
            "scan_level": scan_level,
            "scan_profile": profile,
            "provided_targets": batch_targets,
            "target_input_mode": "explicit_target_inventory" if explicit_target_inventory else "discovery_seed",
            "explicit_target_inventory": explicit_target_inventory,
            "skip_p01_subdomain_enumeration": explicit_target_inventory,
            "authorization_gate": authorization_gate,
            "strategy_runtime_timeline": [
                {
                    "type": "authorization_gate",
                    "ts": datetime.now().isoformat(),
                    "status": "approved" if authorization_gate.get("approved") else "blocked",
                    "reason": authorization_gate.get("reason"),
                    "mode": authorization_gate.get("mode"),
                    "authorization_attested": bool(authorization_gate.get("authorization_attested")),
                    "public_targets": authorization_gate.get("public_targets") or [],
                    "authorized_scope": authorization_gate.get("authorized_scope") or [],
                }
            ],
        },
    )
    db.add(job)
    db.flush()
    log_audit(
        db,
        event_type="scan.created_from_schedule",
        message=f"Scan criado via agendamento para alvo {target}",
        actor_user_id=actor_user.id,
        scan_job_id=job.id,
        metadata={"target": target, "mode": mode, "owner_id": owner_id},
    )
    return job


@router.post("/compliance/authorizations/request")
def request_authorization(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    target_query = (payload.get("target_query") or payload.get("scope_ref") or "").strip()
    ownership_proof = (payload.get("ownership_proof") or "").strip()
    notes = (payload.get("notes") or "").strip()

    if not target_query or not ownership_proof:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="scope_ref/target_query e ownership_proof sao obrigatorios")

    auth = ScanAuthorization(
        requester_id=current_user.id,
        authorization_code=secrets.token_hex(8),
        target_query=target_query,
        ownership_proof=ownership_proof,
        notes=notes,
        status="requested",
    )
    db.add(auth)
    db.flush()
    log_audit(
        db,
        event_type="authorization.requested",
        message=f"Solicitada autorizacao para alvo {target_query}",
        actor_user_id=current_user.id,
        metadata={"authorization_id": auth.id, "target": target_query},
    )
    db.commit()
    return {"ok": True, "authorization_id": auth.id, "authorization_code": auth.authorization_code}


@router.get("/compliance/authorizations")
def list_authorizations(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    query = db.query(ScanAuthorization)
    if not current_user.is_admin:
        query = query.filter(ScanAuthorization.requester_id == current_user.id)
    rows = query.order_by(ScanAuthorization.created_at.desc()).all()
    return [
        {
            "id": row.id,
            "authorization_code": row.authorization_code,
            "target_query": row.target_query,
            "status": row.status,
            "requester_id": row.requester_id,
            "approved_by_id": row.approved_by_id,
            "approved_at": row.approved_at,
            "expires_at": row.expires_at,
            "notes": row.notes,
            "created_at": row.created_at,
        }
        for row in rows
    ]


@router.put("/compliance/authorizations/{authorization_id}/approve")
def approve_authorization(authorization_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = db.query(ScanAuthorization).filter(ScanAuthorization.id == authorization_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Autorizacao nao encontrada")

    expires_at_raw = payload.get("expires_at")
    expires_at = datetime.fromisoformat(expires_at_raw) if expires_at_raw else None
    row.status = "approved"
    row.approved_by_id = current_user.id
    row.approved_at = datetime.now()
    row.expires_at = expires_at
    row.notes = (payload.get("notes") or row.notes or "").strip()

    log_audit(
        db,
        event_type="authorization.approved",
        message=f"Autorizacao {row.id} aprovada",
        actor_user_id=current_user.id,
        metadata={"authorization_id": row.id, "target": row.target_query},
    )
    db.commit()
    return {"ok": True}


@router.put("/compliance/authorizations/{authorization_id}/revoke")
def revoke_authorization(authorization_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = db.query(ScanAuthorization).filter(ScanAuthorization.id == authorization_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Autorizacao nao encontrada")
    row.status = "revoked"
    row.notes = (payload.get("notes") or row.notes or "").strip()
    log_audit(
        db,
        event_type="authorization.revoked",
        message=f"Autorizacao {row.id} revogada",
        actor_user_id=current_user.id,
        level="WARNING",
        metadata={"authorization_id": row.id, "target": row.target_query},
    )
    db.commit()
    return {"ok": True}


@router.get("/audit/events")
def list_audit_events(
    limit: int = 100,
    active_only: bool = True,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    query = db.query(AuditEvent)
    if active_only:
        existing_ids = db.query(ScanJob.id)
        query = query.filter(
            (AuditEvent.scan_job_id == None) | (AuditEvent.scan_job_id.in_(existing_ids))  # noqa: E711
        )
    rows = query.order_by(AuditEvent.created_at.desc()).limit(max(1, min(limit, 500))).all()
    return [
        {
            "id": row.id,
            "actor_user_id": row.actor_user_id,
            "scan_job_id": row.scan_job_id,
            "event_type": row.event_type,
            "level": row.level,
            "message": row.message,
            "metadata": row.event_metadata,
            "created_at": row.created_at,
        }
        for row in rows
    ]


@router.get("/admin/worker-logs")
def admin_worker_logs(
    scan_id: int | None = None,
    tool: str | None = None,
    limit: int = 500,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Retorna logs completos de execução dos workers: ExecutedToolRun + ScanLog associados.
    - scan_id: filtra por scan específico (obrigatório para máxima verbosidade)
    - tool: filtra por ferramenta específica dentro do scan
    - limit: máximo de linhas de ScanLog retornadas (padrão 500)
    """
    max_limit = max(1, min(int(limit), 2000))

    # ── Scans disponíveis para o seletor ────────────────────────────────────
    all_scans = (
        db.query(ScanJob.id, ScanJob.target_query, ScanJob.status, ScanJob.created_at)
        .order_by(ScanJob.created_at.desc())
        .limit(200)
        .all()
    )
    scans_list = [
        {"id": row.id, "target_query": row.target_query, "status": row.status, "created_at": row.created_at}
        for row in all_scans
    ]

    if scan_id is None:
        return {"scans": scans_list, "executions": [], "logs": [], "scan": None}

    # ── Scan selecionado ─────────────────────────────────────────────────────
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan nao encontrado")

    # ── ExecutedToolRun ──────────────────────────────────────────────────────
    runs_query = db.query(ExecutedToolRun).filter(ExecutedToolRun.scan_job_id == scan_id)
    if tool:
        runs_query = runs_query.filter(ExecutedToolRun.tool_name == tool.strip().lower())
    runs = runs_query.order_by(ExecutedToolRun.created_at.asc()).all()

    executions = [
        {
            "id": r.id,
            "tool": r.tool_name,
            "target": r.target,
            "status": r.status,
            "error_message": r.error_message or "",
            "execution_time_seconds": r.execution_time_seconds,
            "created_at": r.created_at,
        }
        for r in runs
    ]
    if not executions:
        synthetic_id = 0
        for entry in _state_phase_entries(job):
            target = str(entry.get("target") or job.target_query or "")
            duration = _state_duration_seconds(entry)
            succeeded = {str(t).strip().lower() for t in entry.get("tools_success") or entry.get("tools_succeeded") or []}
            failed = {str(t).strip().lower() for t in entry.get("tools_failed") or []}
            skipped = {str(t).strip().lower() for t in entry.get("tools_skipped") or []}
            attempted = [str(t).strip().lower() for t in entry.get("tools_attempted") or [] if str(t).strip()]
            for tool_name in attempted:
                synthetic_id -= 1
                if tool_name in succeeded:
                    status_value = "success"
                elif tool_name in skipped:
                    status_value = "skipped"
                elif tool_name in failed or str(entry.get("status") or "").lower() in {"failed", "blocked"}:
                    status_value = "failed"
                else:
                    status_value = str(entry.get("status") or "unknown")
                executions.append(
                    {
                        "id": synthetic_id,
                        "tool": tool_name,
                        "target": target,
                        "status": status_value,
                        "error_message": str(entry.get("blocking_reason") or ""),
                        "execution_time_seconds": duration,
                        "created_at": entry.get("started_at") or entry.get("finished_at"),
                        "phase_id": entry.get("phase_id"),
                        "phase_name": entry.get("phase_name"),
                        "skill_ids": entry.get("selected_skills") or [],
                        "mcp_executions": entry.get("mcp_executions") or [],
                        "evidence_ids": entry.get("evidence_ids") or [],
                    }
                )

    # ── ScanLog ──────────────────────────────────────────────────────────────
    logs_query = db.query(ScanLog).filter(ScanLog.scan_job_id == scan_id)
    if tool:
        normalized = tool.strip().lower()
        logs_query = logs_query.filter(ScanLog.message.ilike(f"%tool={normalized}%"))
    logs = (
        logs_query
        .order_by(ScanLog.created_at.asc())
        .limit(max_limit)
        .all()
    )

    logs_list = [
        {
            "id": row.id,
            "source": row.source,
            "level": row.level,
            "message": row.message,
            "created_at": row.created_at,
        }
        for row in logs
    ]
    if len(logs_list) <= 2:
        synthetic_id = -1
        for event in dict(job.state_data or {}).get("operation_events") or []:
            synthetic_id -= 1
            logs_list.append(
                {
                    "id": synthetic_id,
                    "source": "offensive_operator",
                    "level": "INFO" if str(event.get("status") or "") not in {"blocked", "failed"} else "ERROR",
                    "message": (
                        f"{event.get('event_type') or 'event'} phase={event.get('phase_id') or '-'} "
                        f"status={event.get('status') or '-'} skill={event.get('skill_id') or '-'}"
                    ),
                    "created_at": event.get("timestamp"),
                }
            )

    trace_rows = (
        db.query(AgentTraceEvent)
        .filter(AgentTraceEvent.scan_id == scan_id)
        .order_by(AgentTraceEvent.created_at.asc())
        .limit(500)
        .all()
    )
    traces = [
        {
            "id": row.id,
            "iteration": row.iteration,
            "event_type": row.event_type,
            "from_node": row.from_node,
            "to_node": row.to_node,
            "skill_id": row.skill_id,
            "tool_name": row.tool_name,
            "capability": row.capability,
            "status": row.status,
            "duration_ms": row.duration_ms,
            "payload": row.payload or {},
            "created_at": row.created_at,
        }
        for row in trace_rows
    ]
    if not traces:
        synthetic_id = -1
        for event in dict(job.state_data or {}).get("operation_events") or []:
            synthetic_id -= 1
            traces.append(
                {
                    "id": synthetic_id,
                    "iteration": 0,
                    "event_type": event.get("event_type") or "phase_event",
                    "from_node": "supervisor" if event.get("event_type") == "phase_started" else "worker",
                    "to_node": "worker" if event.get("event_type") == "phase_started" else "supervisor",
                    "skill_id": event.get("skill_id") or None,
                    "tool_name": None,
                    "capability": event.get("phase_id") or None,
                    "status": event.get("status") or "ok",
                    "duration_ms": None,
                    "payload": event,
                    "created_at": event.get("timestamp"),
                }
            )

    activity_rows = (
        db.query(AgentActivityLog)
        .filter(AgentActivityLog.scan_job_id == scan_id)
        .order_by(AgentActivityLog.created_at.asc())
        .limit(300)
        .all()
    )
    activities = [
        {
            "id": row.id,
            "iteration": row.iteration,
            "activity_demand": row.activity_demand or {},
            "skill_found": row.skill_found or {},
            "skill_lookup_source": row.skill_lookup_source,
            "tool_selected": row.tool_selected,
            "tool_score": row.tool_score,
            "execution_result": row.execution_result or {},
            "agent_report": row.agent_report or {},
            "supervisor_evaluation": row.supervisor_evaluation or {},
            "approved": row.approved,
            "status": row.status,
            "created_at": row.created_at,
            "updated_at": row.updated_at,
        }
        for row in activity_rows
    ]
    if not activities:
        synthetic_id = -1
        for idx, entry in enumerate(_state_phase_entries(job), start=1):
            synthetic_id -= 1
            skills = entry.get("selected_skills") or []
            tools = entry.get("tools_attempted") or []
            success_tools = entry.get("tools_success") or entry.get("tools_succeeded") or []
            activities.append(
                {
                    "id": synthetic_id,
                    "iteration": idx,
                    "activity_demand": {
                        "activity_type": entry.get("phase_name") or entry.get("phase_id"),
                        "target": entry.get("target") or job.target_query,
                        "objective": entry.get("phase_name") or "",
                        "kill_chain_phases": [entry.get("phase_id")],
                    },
                    "skill_found": {
                        "skill_name": ", ".join(skills),
                        "skill_category": entry.get("phase_id") or "",
                        "tools": [{"tool_name": tool, "score": 1.0} for tool in tools],
                    },
                    "skill_lookup_source": "phase_ledger_v2",
                    "tool_selected": ", ".join(tools),
                    "tool_score": 1.0 if success_tools else 0.0,
                    "execution_result": {
                        "mcp_executions": entry.get("mcp_executions") or [],
                        "evidence_ids": entry.get("evidence_ids") or [],
                    },
                    "agent_report": {
                        "operation_performed": entry.get("phase_name") or entry.get("phase_id"),
                        "findings_count": len(entry.get("evidence_ids") or []),
                        "quality_score": 1.0 if success_tools else 0.0,
                        "data_collected": entry.get("evidence_ids") or [],
                    },
                    "supervisor_evaluation": entry.get("validation_result") or {},
                    "approved": bool((entry.get("validation_result") or {}).get("can_advance")),
                    "status": "approved" if str(entry.get("status") or "").lower() == "completed" else str(entry.get("status") or "pending"),
                    "created_at": entry.get("started_at"),
                    "updated_at": entry.get("finished_at"),
                }
            )

    # ── Resumo por ferramenta ────────────────────────────────────────────────
    tool_summary: dict[str, dict] = {}
    for item in executions:
        t = item.get("tool")
        if t not in tool_summary:
            tool_summary[t] = {"tool": t, "executed": 0, "failed": 0, "skipped": 0, "running": 0, "queued": 0, "blocked": 0, "total": 0, "attempted": 0}
        tool_summary[t]["total"] += 1
        tool_summary[t]["attempted"] += 1
        s_ = str(item.get("status") or "").lower()
        if s_ in ("success", "executed"):
            tool_summary[t]["executed"] += 1
        elif s_ == "failed":
            tool_summary[t]["failed"] += 1
        elif s_ == "skipped":
            tool_summary[t]["skipped"] += 1

    runtime_state = _work_queue_runtime_state(db, job)
    work_queue_tools = _work_queue_tool_summary(db, job)
    for tool_name, wq_item in (work_queue_tools.get("tools") or {}).items():
        existing = tool_summary.get(tool_name)
        if not existing:
            tool_summary[tool_name] = dict(wq_item)
            continue
        for key in ("executed", "failed", "skipped", "running", "queued", "blocked", "total", "attempted"):
            existing[key] = max(int(existing.get(key, 0) or 0), int(wq_item.get(key, 0) or 0))
    execution_total = max(len(executions), int(work_queue_tools.get("total") or 0))

    return {
        "scans": scans_list,
        "scan": {
            "id": job.id,
            "target_query": job.target_query,
            "status": job.status,
            "current_step": runtime_state.get("current_step") or job.current_step,
            "current_phase": runtime_state.get("current_phase") or None,
            "mission_progress": int(runtime_state.get("mission_progress") if runtime_state else _effective_state_progress(job)),
            "created_at": job.created_at,
            "updated_at": job.updated_at,
        },
        "tool_summary": sorted(tool_summary.values(), key=lambda item: str(item.get("tool") or "")),
        "execution_total": execution_total,
        "executions": executions,
        "logs": logs_list,
        "traces": traces,
        "activities": activities,
    }


@router.get("/policy/allowlist")
def list_allowlist(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    policy = ensure_default_policy(db, current_user.id)
    entries = (
        db.query(PolicyAllowlistEntry)
        .filter(PolicyAllowlistEntry.policy_id == policy.id)
        .order_by(PolicyAllowlistEntry.id.asc())
        .all()
    )
    return {
        "policy": {"id": policy.id, "name": policy.name, "enabled": policy.enabled},
        "entries": [
            {
                "id": e.id,
                "target_pattern": e.target_pattern,
                "tool_group": e.tool_group,
                "is_active": e.is_active,
            }
            for e in entries
        ],
    }


@router.post("/policy/allowlist")
def create_allowlist_entry(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    target_pattern = (payload.get("target_pattern") or "").strip().lower()
    tool_group = (payload.get("tool_group") or "*").strip().lower()
    if not target_pattern:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target_pattern obrigatorio")

    policy = ensure_default_policy(db, current_user.id)
    entry = PolicyAllowlistEntry(
        policy_id=policy.id,
        target_pattern=target_pattern,
        tool_group=tool_group,
        is_active=bool(payload.get("is_active", True)),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    log_audit(
        db,
        event_type="policy.allowlist_created",
        message=f"Allowlist adicionada: {target_pattern}",
        actor_user_id=current_user.id,
        metadata={"entry_id": entry.id, "tool_group": tool_group},
    )
    db.commit()
    return {"ok": True, "id": entry.id}


@router.put("/policy/allowlist/{entry_id}")
def update_allowlist_entry(entry_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    policy = ensure_default_policy(db, current_user.id)
    entry = (
        db.query(PolicyAllowlistEntry)
        .filter(PolicyAllowlistEntry.id == entry_id, PolicyAllowlistEntry.policy_id == policy.id)
        .first()
    )
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entrada nao encontrada")

    if "target_pattern" in payload:
        entry.target_pattern = (payload.get("target_pattern") or entry.target_pattern).strip().lower()
    if "tool_group" in payload:
        entry.tool_group = (payload.get("tool_group") or "*").strip().lower()
    if "is_active" in payload:
        entry.is_active = bool(payload.get("is_active"))
    db.commit()
    return {"ok": True}


@router.delete("/policy/allowlist/{entry_id}")
def delete_allowlist_entry(entry_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    policy = ensure_default_policy(db, current_user.id)
    entry = (
        db.query(PolicyAllowlistEntry)
        .filter(PolicyAllowlistEntry.id == entry_id, PolicyAllowlistEntry.policy_id == policy.id)
        .first()
    )
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entrada nao encontrada")
    db.delete(entry)
    db.commit()
    return {"ok": True}


@router.get("/dashboard/scans")
def dashboard_scans(
    target: str | None = Query(default=None),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(ScanJob)
    if not current_user.is_admin:
        allowed_ids = [g.id for g in current_user.groups]
        query = apply_company_scope(query, current_user, ScanJob)

    if target:
        query = query.filter(ScanJob.target_query.ilike(f"%{target.strip()}%"))

    if start_date:
        start_dt = datetime.fromisoformat(start_date + "T00:00:00")
        query = query.filter(ScanJob.created_at >= start_dt)

    if end_date:
        end_dt = datetime.fromisoformat(end_date + "T23:59:59")
        query = query.filter(ScanJob.created_at <= end_dt)

    scans = query.order_by(ScanJob.created_at.desc()).all()
    return [
        {
            "id": s.id,
            "target_query": s.target_query,
            "mode": s.mode,
            "status": s.status,
            "current_step": s.current_step,
            "mission_progress": s.mission_progress,
            "created_at": s.created_at,
        }
        for s in scans
    ]


@router.get("/schedules")
def list_schedules(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    query = db.query(ScheduledScan)
    if not current_user.is_admin:
        allowed_ids = [g.id for g in current_user.groups]
        query = apply_company_scope(query, current_user, ScheduledScan)
    rows = query.order_by(ScheduledScan.created_at.desc()).all()
    # Resolve nomes de grupo numa única query (evita N+1 e o front não precisa
    # buscar /access-groups só pra exibir o nome).
    _gids = {row.access_group_id for row in rows if row.access_group_id}
    _gname: dict[int, str] = {}
    if _gids:
        for g in db.query(AccessGroup).filter(AccessGroup.id.in_(list(_gids))).all():
            _gname[g.id] = g.name
    return [
        {
            "id": row.id,
            "access_group_id": row.access_group_id,
            "access_group_name": _gname.get(row.access_group_id),
            "targets_text": row.targets_text,
            "targets": _parse_targets(row.targets_text),
            "scan_type": row.scan_type,
            "frequency": row.frequency,
            "run_time": row.run_time,
            "day_of_week": row.day_of_week,
            "day_of_month": row.day_of_month,
            "enabled": row.enabled,
        }
        for row in rows
    ]


@router.post("/schedules")
def create_schedule(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    targets_text = (payload.get("targets_text") or "").strip()
    if not targets_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="targets_text obrigatorio")

    valid_targets, invalid_targets = _validate_schedule_targets(targets_text)
    if invalid_targets:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Dominios invalidos no agendamento: {', '.join(invalid_targets[:10])}",
        )
    if not valid_targets:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nenhum dominio valido informado")

    frequency = (payload.get("frequency") or "daily").strip().lower()
    allowed_frequencies = {"daily", "weekly", "monthly", "every_3_hours", "every_6_hours", "every_12_hours"}
    if frequency not in allowed_frequencies:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="frequency invalido")

    access_group_id = payload.get("access_group_id")
    if access_group_id in ["", 0]:
        access_group_id = None
    if access_group_id is not None:
        access_group_id = int(access_group_id)
    access_group_id = _resolve_access_group_id(
        db,
        current_user,
        access_group_id,
        payload.get("access_group_name"),
    )

    row = ScheduledScan(
        owner_id=current_user.id,
        access_group_id=access_group_id,
        authorization_code=None,
        targets_text="; ".join(valid_targets),
        scan_type=normalize_scan_level(payload.get("scan_type") or "full"),
        frequency=frequency,
        run_time=(payload.get("run_time") or "00:00").strip(),
        day_of_week=(payload.get("day_of_week") or None),
        day_of_month=payload.get("day_of_month"),
        enabled=bool(payload.get("enabled", True)),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"ok": True, "id": row.id}


@router.put("/schedules/{schedule_id}")
@router.patch("/schedules/{schedule_id}")
def update_schedule(schedule_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    query = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id)
    if not current_user.is_admin:
        allowed_ids = [g.id for g in current_user.groups]
        query = apply_company_scope(query, current_user, ScheduledScan)
    row = query.first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agendamento nao encontrado")

    if "access_group_id" in payload or "access_group_name" in payload:
        access_group_id = payload.get("access_group_id")
        if access_group_id in ["", 0]:
            access_group_id = None
        if access_group_id is not None:
            access_group_id = int(access_group_id)
        access_group_id = _resolve_access_group_id(
            db,
            current_user,
            access_group_id,
            payload.get("access_group_name"),
        )
        row.access_group_id = access_group_id

    allowed_frequencies = {"daily", "weekly", "monthly", "every_3_hours", "every_6_hours", "every_12_hours"}

    for field in ["targets_text", "scan_type", "frequency", "run_time", "day_of_week", "day_of_month", "enabled"]:
        if field in payload:
            if field == "targets_text":
                candidate_targets = str(payload[field] or "").strip()
                valid_targets, invalid_targets = _validate_schedule_targets(candidate_targets)
                if invalid_targets:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Dominios invalidos no agendamento: {', '.join(invalid_targets[:10])}",
                    )
                if not valid_targets:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nenhum dominio valido informado")
                setattr(row, field, "; ".join(valid_targets))
            elif field == "frequency":
                candidate_frequency = str(payload[field] or "").strip().lower()
                if candidate_frequency not in allowed_frequencies:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="frequency invalido")
                setattr(row, field, candidate_frequency)
            else:
                setattr(row, field, payload[field])

    db.commit()
    return {"ok": True}


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    query = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id)
    if not current_user.is_admin:
        allowed_ids = [g.id for g in current_user.groups]
        query = apply_company_scope(query, current_user, ScheduledScan)
    row = query.first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agendamento nao encontrado")

    db.delete(row)
    db.commit()
    return {"ok": True}


@router.post("/schedules/{schedule_id}/execute")
@router.post("/schedules/{schedule_id}/run-now")
def execute_schedule_now(schedule_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agendamento nao encontrado")
    if not row.enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Agendamento desabilitado")

    targets, invalid_targets = _validate_schedule_targets(row.targets_text)
    if invalid_targets:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Agendamento contem dominios invalidos: {', '.join(invalid_targets[:10])}",
        )
    if not targets:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Agendamento sem dominios validos")

    job = _create_scan_from_schedule(
        db=db,
        actor_user=current_user,
        owner_id=row.owner_id,
        target="; ".join(targets),
        authorization_code=None,
        access_group_id=row.access_group_id,
        mode="scheduled",
        scan_level=row.scan_type,
    )
    db.commit()

    try:
        run_scan_job_scheduled.delay(job.id)
    except Exception:
        run_scan_job(job.id)

    return {
        "ok": True,
        "scan_id": job.id,
        "total_targets": len(targets),
        "validated_domains": targets,
        "celery_batch_size": SCHEDULE_TARGETS_PER_SCAN,
    }


@router.get("/config/shodan")
def get_shodan_config(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = (
        db.query(AppSetting)
        .filter(AppSetting.owner_id == current_user.id, AppSetting.key == "shodan_api_key")
        .first()
    )
    api_key = row.value if row else ""
    return {
        "api_key": api_key,
        "configured": bool(api_key),
        "enabled": bool(api_key),
        "status": "ativo" if api_key else "desativado",
    }


@router.put("/config/shodan")
def save_shodan_config(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    api_key = (payload.get("api_key") or "").strip()
    row = (
        db.query(AppSetting)
        .filter(AppSetting.owner_id == current_user.id, AppSetting.key == "shodan_api_key")
        .first()
    )
    if row:
        row.value = api_key
    else:
        row = AppSetting(owner_id=current_user.id, key="shodan_api_key", value=api_key)
        db.add(row)

    db.commit()
    return {"ok": True}


_SSO_PROVIDERS = ("okta", "azure")
_SSO_FIELDS = ("enabled", "client_id", "client_secret", "tenant_or_domain", "metadata_url")


@router.get("/config/sso")
def get_sso_config(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    """Configuração de SSO corporativo (Okta / Azure AD) — mesmos provedores
    exibidos na tela de login. Segredos não são devolvidos em claro (mascarados)."""
    import json as _json
    row = (
        db.query(AppSetting)
        .filter(AppSetting.owner_id == current_user.id, AppSetting.key == "sso_config")
        .first()
    )
    raw = {}
    if row and row.value:
        try:
            raw = _json.loads(row.value)
        except Exception:
            raw = {}
    providers = {}
    for p in _SSO_PROVIDERS:
        cfg = dict(raw.get(p) or {})
        secret = str(cfg.get("client_secret") or "")
        providers[p] = {
            "enabled": bool(cfg.get("enabled")),
            "client_id": cfg.get("client_id") or "",
            "tenant_or_domain": cfg.get("tenant_or_domain") or "",
            "metadata_url": cfg.get("metadata_url") or "",
            "client_secret_set": bool(secret),
            "configured": bool(cfg.get("client_id") and (cfg.get("metadata_url") or cfg.get("tenant_or_domain"))),
        }
    return {"providers": providers}


@router.put("/config/sso")
def save_sso_config(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    """Salva a config de SSO. client_secret só é sobrescrito se um novo valor for
    enviado (string vazia preserva o segredo já gravado)."""
    import json as _json
    row = (
        db.query(AppSetting)
        .filter(AppSetting.owner_id == current_user.id, AppSetting.key == "sso_config")
        .first()
    )
    existing = {}
    if row and row.value:
        try:
            existing = _json.loads(row.value)
        except Exception:
            existing = {}

    incoming = payload.get("providers") or {}
    merged = {}
    for p in _SSO_PROVIDERS:
        prev = dict(existing.get(p) or {})
        new = dict(incoming.get(p) or {})
        cfg = {
            "enabled": bool(new.get("enabled", prev.get("enabled", False))),
            "client_id": str(new.get("client_id", prev.get("client_id", "")) or "").strip(),
            "tenant_or_domain": str(new.get("tenant_or_domain", prev.get("tenant_or_domain", "")) or "").strip(),
            "metadata_url": str(new.get("metadata_url", prev.get("metadata_url", "")) or "").strip(),
        }
        new_secret = str(new.get("client_secret") or "").strip()
        cfg["client_secret"] = new_secret if new_secret else str(prev.get("client_secret") or "")
        merged[p] = cfg

    value = _json.dumps(merged)
    if row:
        row.value = value
    else:
        db.add(AppSetting(owner_id=current_user.id, key="sso_config", value=value))
    db.commit()
    return {"ok": True}


def _get_setting(db: Session, owner_id: int, key: str, default: str = "") -> str:
    row = db.query(AppSetting).filter(AppSetting.owner_id == owner_id, AppSetting.key == key).first()
    if not row:
        return default
    return row.value


def _set_setting(db: Session, owner_id: int, key: str, value: str):
    row = db.query(AppSetting).filter(AppSetting.owner_id == owner_id, AppSetting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(AppSetting(owner_id=owner_id, key=key, value=value))


def _parse_int(payload: dict, key: str, default: int, min_value: int, max_value: int) -> int:
    raw = payload.get(key, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(min_value, min(max_value, value))


def _parse_bool(payload: dict, key: str, default: bool) -> bool:
    raw = payload.get(key, default)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return bool(raw)


def _setting_int(db: Session, owner_id: int, key: str, default: int, min_value: int, max_value: int) -> int:
    raw = _get_setting(db, owner_id, key, str(default))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(min_value, min(max_value, value))


@router.get("/config/runtime")
def get_runtime_flags(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    debug_mode = _get_setting(db, current_user.id, "debug_mode", "false") == "true"
    verbose_mode = _get_setting(db, current_user.id, "verbose_mode", "false") == "true"
    scan_retry_enabled = _get_setting(db, current_user.id, "scan_retry_enabled", "true") == "true"
    scan_retry_max_attempts = _setting_int(db, current_user.id, "scan_retry_max_attempts", 3, 1, 10)
    scan_retry_delay_seconds = _setting_int(db, current_user.id, "scan_retry_delay_seconds", 10, 5, 3600)
    worker_health_stale_after_seconds = _setting_int(db, current_user.id, "worker_health_stale_after_seconds", 60, 10, 3600)
    worker_orphan_cutoff_minutes = _setting_int(db, current_user.id, "worker_orphan_cutoff_minutes", 8, 1, 180)
    worker_orphan_requeue_limit = _setting_int(db, current_user.id, "worker_orphan_requeue_limit", 100, 1, 2000)
    return {
        "debug_mode": debug_mode,
        "verbose_mode": verbose_mode,
        "scan_retry_enabled": scan_retry_enabled,
        "scan_retry_max_attempts": scan_retry_max_attempts,
        "scan_retry_delay_seconds": scan_retry_delay_seconds,
        "worker_health_stale_after_seconds": worker_health_stale_after_seconds,
        "worker_orphan_cutoff_minutes": worker_orphan_cutoff_minutes,
        "worker_orphan_requeue_limit": worker_orphan_requeue_limit,
    }


@router.put("/config/runtime")
def save_runtime_flags(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    debug_mode = _parse_bool(payload, "debug_mode", False)
    verbose_mode = _parse_bool(payload, "verbose_mode", False)
    scan_retry_enabled = _parse_bool(payload, "scan_retry_enabled", True)
    scan_retry_max_attempts = _parse_int(payload, "scan_retry_max_attempts", 3, 1, 10)
    scan_retry_delay_seconds = _parse_int(payload, "scan_retry_delay_seconds", 10, 5, 3600)
    worker_health_stale_after_seconds = _parse_int(payload, "worker_health_stale_after_seconds", 60, 10, 3600)
    worker_orphan_cutoff_minutes = _parse_int(payload, "worker_orphan_cutoff_minutes", 8, 1, 180)
    worker_orphan_requeue_limit = _parse_int(payload, "worker_orphan_requeue_limit", 100, 1, 2000)

    _set_setting(db, current_user.id, "debug_mode", "true" if debug_mode else "false")
    _set_setting(db, current_user.id, "verbose_mode", "true" if verbose_mode else "false")
    _set_setting(db, current_user.id, "scan_retry_enabled", "true" if scan_retry_enabled else "false")
    _set_setting(db, current_user.id, "scan_retry_max_attempts", str(scan_retry_max_attempts))
    _set_setting(db, current_user.id, "scan_retry_delay_seconds", str(scan_retry_delay_seconds))
    _set_setting(db, current_user.id, "worker_health_stale_after_seconds", str(worker_health_stale_after_seconds))
    _set_setting(db, current_user.id, "worker_orphan_cutoff_minutes", str(worker_orphan_cutoff_minutes))
    _set_setting(db, current_user.id, "worker_orphan_requeue_limit", str(worker_orphan_requeue_limit))
    db.commit()
    return {"ok": True}


@router.get("/config/ai-status")
def ai_status(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    health = "offline"
    models: list[str] = []
    error_message = ""

    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(f"{settings.ollama_base_url}/api/tags")
            if resp.status_code == 200:
                payload = resp.json()
                models = [m.get("name", "") for m in payload.get("models", []) if m.get("name")]
                health = "online"
            else:
                error_message = f"Ollama retornou status {resp.status_code}"
    except Exception as exc:
        error_message = str(exc)

    error_logs = (
        db.query(ScanLog)
        .join(ScanJob, ScanJob.id == ScanLog.scan_job_id)
        .filter(ScanLog.level == "ERROR")
        .order_by(ScanLog.created_at.desc())
        .limit(20)
    )
    error_logs = apply_company_scope(error_logs, current_user, ScanJob).all()

    # P5 — capacidade de aceleração detectada (read-only, à prova de falha).
    # A plataforma reporta sozinha se há GPU utilizável; no Docker do Mac/CI
    # cai corretamente para "cpu".
    try:
        from app.services.gpu_detect import capability_summary
        accelerator = capability_summary(settings.ollama_base_url)
    except Exception as exc:  # noqa: BLE001
        accelerator = {"accelerator": "unknown", "gpu_usable": False, "error": str(exc)}

    return {
        "ollama": {
            "health": health,
            "base_url": settings.ollama_base_url,
            "configured_model": settings.ollama_model,
            "available_models": models,
            "error": error_message,
        },
        "accelerator": accelerator,
        "runtime": {
            "debug_mode": _get_setting(db, current_user.id, "debug_mode", "false") == "true",
            "verbose_mode": _get_setting(db, current_user.id, "verbose_mode", "false") == "true",
            "scan_retry_enabled": _get_setting(db, current_user.id, "scan_retry_enabled", "true") == "true",
            "scan_retry_max_attempts": _setting_int(db, current_user.id, "scan_retry_max_attempts", 3, 1, 10),
            "scan_retry_delay_seconds": _setting_int(db, current_user.id, "scan_retry_delay_seconds", 10, 5, 3600),
            "worker_health_stale_after_seconds": _setting_int(db, current_user.id, "worker_health_stale_after_seconds", 60, 10, 3600),
            "worker_orphan_cutoff_minutes": _setting_int(db, current_user.id, "worker_orphan_cutoff_minutes", 8, 1, 180),
            "worker_orphan_requeue_limit": _setting_int(db, current_user.id, "worker_orphan_requeue_limit", 100, 1, 2000),
        },
        "recent_errors": [
            {
                "id": row.id,
                "source": row.source,
                "message": row.message,
                "created_at": row.created_at,
            }
            for row in error_logs
        ],
    }


@router.get("/worker-manager/lines")
def list_operation_lines(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    rows = (
        db.query(OperationLine)
        .filter(OperationLine.owner_id == current_user.id)
        .order_by(OperationLine.position.asc(), OperationLine.id.asc())
        .all()
    )
    return [
        {
            "id": row.id,
            "name": row.name,
            "category": row.category,
            "enabled": row.enabled,
            "position": row.position,
            "definition": row.definition,
        }
        for row in rows
    ]


@router.get("/worker-manager/groups")
def list_worker_groups_config(current_user: User = Depends(require_admin)):
    return {
        "unit": UNIT_WORKER_GROUPS,
        "scheduled": SCHEDULED_WORKER_GROUPS,
        "agents": {
            "unit": get_worker_agent_profiles("unit"),
            "scheduled": get_worker_agent_profiles("scheduled"),
        },
        "validation": {
            "unit": validate_worker_group_contracts("unit"),
            "scheduled": validate_worker_group_contracts("scheduled"),
        },
    }


@router.get("/worker-manager/pipeline")
def worker_manager_pipeline(current_user: User = Depends(require_admin)):
    """Retorna pipeline supervisor-centric e agentes operacionais mapeados."""
    unit_agents = get_worker_agent_profiles("unit")

    canonical_order = [
        "scope_validation",
        "reconnaissance",
        "weaponization",
        "delivery",
        "exploitation",
        "installation",
        "command_control",
        "actions_on_objectives",
        "reporting",
    ]
    operational_agents = [
        {
            "id": unit_agents[group]["agent_id"],
            "name": unit_agents[group]["agent_name"],
            "internal_only": False,
            "purpose": unit_agents[group]["purpose"],
            "mission": unit_agents[group]["mission"],
            "techniques": unit_agents[group]["techniques"],
            "phases": unit_agents[group]["phases"],
            "evidence_focus": unit_agents[group]["evidence_focus"],
            "decision_rules": unit_agents[group]["decision_rules"],
            "tools": unit_agents[group]["tools"],
            "queue": unit_agents[group]["queue"],
        }
        for group in canonical_order
        if group in unit_agents
    ]
    pipeline_agents = [
        {
            "id": "supervisor",
            "name": "Supervisor",
            "internal_only": True,
            "purpose": "Planeja, roteia capacidades e aplica contratos de validação/evidência.",
            "mission": "Orquestrar todos os agentes por Cyber Kill Chain, aplicar escopo, decidir pivots e exigir prova antes de promover achados.",
            "techniques": ["strategic planning", "graph routing", "evidence adjudication", "governance"],
            "tools": ["supervisor", "strategic_planning", "evidence_adjudication"],
            "queue": None,
        },
        *operational_agents,
    ]

    return {
        "architecture": "supervisor_centric",
        "linear_flow": ["supervisor", *[agent["id"] for agent in operational_agents], "END"],
        "edges": [
            *[
                {"from": "supervisor", "to": agent["id"]}
                for agent in operational_agents
            ],
            *[
                {"from": agent["id"], "to": "supervisor"}
                for agent in operational_agents
            ],
            {"from": "supervisor", "to": "END"},
        ],
        "agents": pipeline_agents,
        "mission_items_full": MISSION_ITEMS,
        "total_mission_items": len(MISSION_ITEMS),
        "validation": validate_worker_group_contracts("unit"),
    }


@router.get("/worker-manager/overview")
def worker_manager_overview(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    lines = (
        db.query(OperationLine)
        .filter(OperationLine.owner_id == current_user.id)
        .order_by(OperationLine.position.asc(), OperationLine.id.asc())
        .all()
    )
    scans = db.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(100).all()

    durations_by_node: dict[str, list[float]] = {}
    transition_counter: dict[str, int] = {}
    lateral_assets: list[int] = []
    discovered_ports_sizes: list[int] = []

    for scan in scans:
        state = scan.state_data or {}
        metrics = state.get("activity_metrics", [])
        for metric in metrics:
            node = str(metric.get("node", "unknown"))
            duration = float(metric.get("duration_ms", 0))
            durations_by_node.setdefault(node, []).append(duration)

        history = state.get("node_history", [])
        for idx in range(len(history) - 1):
            edge = f"{history[idx]}->{history[idx + 1]}"
            transition_counter[edge] = transition_counter.get(edge, 0) + 1

        assets = state.get("lista_ativos", [])
        lateral_assets.append(max(0, len(assets) - 1))
        discovered_ports_sizes.append(len(state.get("discovered_ports", [])))

    node_timing = {
        node: {
            "avg_ms": round(sum(values) / len(values), 2) if values else 0.0,
            "max_ms": round(max(values), 2) if values else 0.0,
            "samples": len(values),
        }
        for node, values in durations_by_node.items()
    }

    return {
        "worker_groups": {
            "unit": UNIT_WORKER_GROUPS,
            "scheduled": SCHEDULED_WORKER_GROUPS,
            "agents": {
                "unit": get_worker_agent_profiles("unit"),
                "scheduled": get_worker_agent_profiles("scheduled"),
            },
            "validation": {
                "unit": validate_worker_group_contracts("unit"),
                "scheduled": validate_worker_group_contracts("scheduled"),
            },
        },
        "priorities": [
            {
                "line_id": row.id,
                "name": row.name,
                "category": row.category,
                "priority": row.position,
                "enabled": row.enabled,
            }
            for row in lines
        ],
        "interaction_metrics": {
            "transition_counts": transition_counter,
            "node_timing": node_timing,
            "avg_lateral_growth_assets": round(sum(lateral_assets) / len(lateral_assets), 2) if lateral_assets else 0.0,
            "avg_discovered_ports": round(sum(discovered_ports_sizes) / len(discovered_ports_sizes), 2) if discovered_ports_sizes else 0.0,
            "scans_analyzed": len(scans),
        },
    }


LEGACY_SUPERVISOR_WORKER_NODES = {"recon", "scan", "fuzzing", "vuln", "analista_ia", "osint"}
SENIOR_ANALYST_PIPELINE = [
    "supervisor",
    "strategic_planning",
    "asset_discovery",
    "threat_intel",
    "adversarial_hypothesis",
    "risk_assessment",
    "evidence_adjudication",
    "governance",
    "executive_analyst",
]


def _validate_supervisor_path(node_history: list[str]) -> dict:
    if not node_history:
        return {
            "valid": False,
            "starts_with_supervisor": False,
            "has_osint_node": False,
            "invalid_edges": [],
            "transitions": [],
        }

    transitions: list[str] = []
    invalid_edges: list[str] = []
    starts_with_supervisor = node_history[0] == "supervisor"
    has_osint_node = "osint" in node_history
    starts_with_framework = node_history[0] == "supervisor"

    senior_capabilities = {
        "asset_discovery",
        "threat_intel",
        "adversarial_hypothesis",
        "risk_assessment",
        "evidence_adjudication",
        "governance",
        "executive_analyst",
    }

    framework_detected = "legacy-supervisor"
    senior_capabilities_only = set(SENIOR_ANALYST_PIPELINE[1:])
    if any(node in senior_capabilities_only for node in node_history):
        framework_detected = "senior-analyst"

    for idx in range(len(node_history) - 1):
        src = str(node_history[idx])
        dst = str(node_history[idx + 1])
        edge = f"{src}->{dst}"
        transitions.append(edge)

        if framework_detected == "senior-analyst":
            if src == "supervisor":
                if dst not in senior_capabilities:
                    invalid_edges.append(edge)
                continue
            if src in senior_capabilities:
                if dst not in {"supervisor"}:
                    invalid_edges.append(edge)
                continue
            invalid_edges.append(edge)
            continue

        if src == "supervisor":
            if dst not in LEGACY_SUPERVISOR_WORKER_NODES:
                invalid_edges.append(edge)
            continue

        if src in LEGACY_SUPERVISOR_WORKER_NODES:
            if dst != "supervisor":
                invalid_edges.append(edge)
            continue

        invalid_edges.append(edge)

    return {
        "valid": (
            (framework_detected == "senior-analyst" and starts_with_framework and len(invalid_edges) == 0)
            or (framework_detected != "senior-analyst" and starts_with_supervisor and len(invalid_edges) == 0)
        ),
        "starts_with_supervisor": starts_with_supervisor,
        "has_osint_node": has_osint_node,
        "starts_with_framework": starts_with_framework,
        "framework_detected": framework_detected,
        "invalid_edges": invalid_edges,
        "transitions": transitions,
    }


@router.get("/worker-manager/supervisor-trail")
def worker_manager_supervisor_trail(
    scan_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    query = db.query(ScanJob)
    if scan_id is not None:
        query = query.filter(ScanJob.id == scan_id)

    scans = query.order_by(ScanJob.created_at.desc()).limit(limit).all()
    items: list[dict] = []
    valid_count = 0
    osint_count = 0

    for scan in scans:
        state = scan.state_data or {}
        node_history = [str(n) for n in (state.get("node_history") or [])]
        logs = [str(line) for line in (state.get("logs_terminais") or [])]
        supervisor_logs = [line for line in logs if line.startswith("Supervisor:")]

        validation = _validate_supervisor_path(node_history)
        if validation["valid"]:
            valid_count += 1
        if validation["has_osint_node"]:
            osint_count += 1

        items.append(
            {
                "scan_id": scan.id,
                "target_query": scan.target_query,
                "status": scan.status,
                "mode": scan.mode,
                "created_at": scan.created_at,
                "updated_at": scan.updated_at,
                "validation": validation,
                "node_history": node_history,
                "supervisor_logs": supervisor_logs,
            }
        )

    return {
        "summary": {
            "scans_analyzed": len(scans),
            "valid_supervisor_flow": valid_count,
            "invalid_supervisor_flow": max(0, len(scans) - valid_count),
            "scans_with_osint_node": osint_count,
            "scans_without_osint_node": max(0, len(scans) - osint_count),
            "required_worker_nodes": sorted(LEGACY_SUPERVISOR_WORKER_NODES),
            "senior_analyst_pipeline": SENIOR_ANALYST_PIPELINE,
        },
        "scans": items,
    }


def _extract_scan_id(task: dict) -> int | None:
    kwargs = task.get("kwargs") or {}
    if isinstance(kwargs, dict) and "scan_id" in kwargs:
        try:
            return int(kwargs.get("scan_id"))
        except (TypeError, ValueError):
            return None

    args = task.get("args")
    if isinstance(args, (list, tuple)) and args:
        try:
            return int(args[0])
        except (TypeError, ValueError):
            return None

    # Alguns brokers serializam args como string "(123,)".
    if isinstance(args, str):
        digits = "".join(ch for ch in args if ch.isdigit())
        if digits:
            try:
                return int(digits)
            except ValueError:
                return None
    return None


def _active_scan_ids() -> tuple[dict[str, set[int]], bool, dict[int, int]]:
    """Returns (scan_ids_by_mode, inspect_ok, task_counts_by_scan_id).

    task_counts counts EVERY active run_scan_job_* task per scan_id (not deduped)
    so callers can detect duplicate concurrent chains (count > 1)."""
    try:
        inspector = celery.control.inspect(timeout=1.5)
        active = inspector.active()
    except Exception:
        # Broker unreachable: signal inspect_ok=False so callers never take a
        # destructive decision (e.g. killing a scan) on incomplete information.
        return {"unit": set(), "scheduled": set()}, False, {}
    if active is None:
        return {"unit": set(), "scheduled": set()}, False, {}

    result = {"unit": set(), "scheduled": set()}
    counts: dict[int, int] = {}
    for _, tasks in active.items():
        for task in tasks or []:
            name = str(task.get("name") or "")
            scan_id = _extract_scan_id(task)
            if scan_id is None:
                continue
            if name == "run_scan_job_unit":
                result["unit"].add(scan_id)
                counts[scan_id] = counts.get(scan_id, 0) + 1
            elif name == "run_scan_job_scheduled":
                result["scheduled"].add(scan_id)
                counts[scan_id] = counts.get(scan_id, 0) + 1
    return result, True, counts


def _phase_from_task_name(task_name: str | None) -> str:
    value = str(task_name or "").strip().lower()
    if ".reconhecimento." in value or "recon" in value:
        return "reconhecimento"
    if ".analise_vulnerabilidade." in value or "vulnerab" in value or "vuln" in value:
        return "analise_vulnerabilidade"
    if ".osint." in value or "osint" in value:
        return "osint"
    return "desconhecido"


def _phase_from_scan(scan: ScanJob | None) -> str:
    if not scan:
        return "desconhecido"

    state = scan.state_data or {}
    node_history = [str(n or "").strip().lower() for n in (state.get("node_history") or []) if str(n or "").strip()]
    current_step = str(scan.current_step or "").strip().lower()

    if node_history:
        last_node = node_history[-1]
        if last_node in {"recon", "scan", "fingerprint", "crawler"}:
            return "reconhecimento"
        if last_node in {"vuln", "fuzzing", "api", "code_js"}:
            return "analise_vulnerabilidade"
        if last_node == "osint":
            return "osint"

    if any(token in current_step for token in ["recon", "subdomain", "dns", "asset", "scan de superficie", "amass", "subfinder", "naabu", "nmap"]):
        return "reconhecimento"
    if any(token in current_step for token in ["vulnerab", "vuln", "nikto", "wapiti", "waf", "sslscan", "dalfox"]):
        return "analise_vulnerabilidade"
    if any(token in current_step for token in ["osint", "theharvester", "h8mail", "metagoofil", "urlscan", "shodan"]):
        return "osint"

    return "desconhecido"


def _environment_health(db: Session, now: datetime, task_counts: dict[int, int]) -> dict:
    """Caixa de AMBIENTE: saúde da chain por scan ativo + estado do broker.

    Expõe os sinais que faltavam (e que esconderam a duplicação do scan #8):
      • chain_lock_alive / chain_lock_ttl — há uma chain viva? por quanto tempo?
      • active_task_count — quantas tasks run_scan_job_* executando (>1 = DUPLICADO)
      • seconds_since_last_event — fuso CORRIGIDO (scan_logs naïve UTC vs utcnow())
      • driver_alive — lock vivo OU task ativa; running sem isso = driver morto
    """
    out: dict = {"redis_ok": False, "scans": [], "duplicate_chain_scans": [],
                 "driverless_running_scans": []}
    r = None
    try:
        from app.services.scan_work_queue import _redis_client
        r = _redis_client()
        r.ping()
        out["redis_ok"] = True
    except Exception:
        r = None

    rows = (
        db.query(ScanJob)
        .filter(ScanJob.status.in_(["running", "queued", "retrying"]))
        .order_by(ScanJob.id.desc())
        .all()
    )
    for job in rows:
        lock_alive, lock_ttl = False, None
        if r is not None:
            try:
                key = f"scan_chain_lock:{job.id}"
                lock_alive = bool(r.get(key))
                if lock_alive:
                    lock_ttl = int(r.ttl(key))
            except Exception:
                pass
        atc = int(task_counts.get(job.id, 0))
        last_evt = (
            db.query(func.max(ScanLog.created_at))
            .filter(ScanLog.scan_job_id == job.id)
            .scalar()
        )
        secs = int((now - last_evt).total_seconds()) if last_evt else None
        driver_alive = bool(lock_alive or atc > 0)
        entry = {
            "scan_id": job.id,
            "status": job.status,
            "current_step": job.current_step,
            "target_query": job.target_query,
            "chain_lock_alive": lock_alive,
            "chain_lock_ttl": lock_ttl,
            "active_task_count": atc,
            "seconds_since_last_event": secs,
            "duplicate_chains": atc > 1,
            "driver_alive": driver_alive,
        }
        out["scans"].append(entry)
        if atc > 1:
            out["duplicate_chain_scans"].append(job.id)
        if str(job.status or "").lower() == "running" and not driver_alive:
            out["driverless_running_scans"].append(job.id)
    return out


@router.get("/worker-manager/health")
def worker_manager_health(
    stale_after_seconds: int | None = Query(default=None, ge=10, le=3600),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    if stale_after_seconds is None:
        stale_after_seconds = _setting_int(db, current_user.id, "worker_health_stale_after_seconds", 60, 10, 3600)

    now = datetime.now()
    cutoff = now - timedelta(seconds=stale_after_seconds)

    active_scan_ids, inspect_ok, active_task_counts = _active_scan_ids()
    active_unit = active_scan_ids.get("unit", set())
    active_scheduled = active_scan_ids.get("scheduled", set())

    active_scan_union = set(active_unit) | set(active_scheduled)
    active_scan_map: dict[int, ScanJob] = {}
    if active_scan_union:
        scan_rows = db.query(ScanJob).filter(ScanJob.id.in_(list(active_scan_union))).all()
        active_scan_map = {row.id: row for row in scan_rows}

    # GHOST CUTOFF: o worker_name = HOSTNAME (hash do container), que muda a cada
    # restart → a tabela acumula heartbeats de instâncias MORTAS (dias atrás). Sem
    # filtrar, total_workers conta esses fantasmas e phase_counts os marca todos
    # como 'desconhecido'/idle → o painel mostra "workers sempre IDLE". Considera
    # apenas heartbeats vistos dentro da janela de fantasma (workers de fato vivos).
    ghost_after_seconds = _setting_int(db, current_user.id, "worker_health_ghost_after_seconds", 900, 120, 86400)
    ghost_cutoff = now - timedelta(seconds=ghost_after_seconds)
    all_rows = db.query(WorkerHeartbeat).order_by(WorkerHeartbeat.last_seen_at.desc()).all()
    rows = [r for r in all_rows if r.last_seen_at and r.last_seen_at >= ghost_cutoff]
    ghost_workers = len(all_rows) - len(rows)

    heartbeat_scan_ids = {int(row.current_scan_id) for row in rows if row.current_scan_id is not None}
    linked_scan_map: dict[int, ScanJob] = {}
    if heartbeat_scan_ids:
        linked_rows = db.query(ScanJob).filter(ScanJob.id.in_(list(heartbeat_scan_ids))).all()
        linked_scan_map = {row.id: row for row in linked_rows}

    workers = []
    online_count = 0
    phase_counts = {"reconhecimento": 0, "analise_vulnerabilidade": 0, "osint": 0, "desconhecido": 0}

    for row in rows:
        heartbeat_online = bool(row.last_seen_at and row.last_seen_at >= cutoff)

        running_scan = None
        if row.current_scan_id:
            running_scan = active_scan_map.get(row.current_scan_id) or linked_scan_map.get(row.current_scan_id)

        scan_indicates_alive = False
        if running_scan and str(row.status or "").lower() in {"busy", "alive", "running"}:
            scan_updated_at = running_scan.updated_at or running_scan.created_at
            if scan_updated_at and scan_updated_at >= (now - timedelta(seconds=max(120, stale_after_seconds * 5))):
                if str(running_scan.status or "").lower() in {"queued", "running", "retrying"}:
                    scan_indicates_alive = True

        online = bool(heartbeat_online or scan_indicates_alive)
        online_count += 1 if online else 0

        task_phase = _phase_from_task_name(row.last_task_name)
        scan_phase = _phase_from_scan(running_scan)
        execution_phase = scan_phase if scan_phase != "desconhecido" else task_phase
        if execution_phase not in phase_counts:
            execution_phase = "desconhecido"
        phase_counts[execution_phase] += 1

        last_seen_lag_seconds = None
        if row.last_seen_at:
            last_seen_lag_seconds = max(0, int((now - row.last_seen_at).total_seconds()))

        workers.append(
            {
                "worker_name": row.worker_name,
                "mode": row.mode,
                "status": row.status,
                "current_scan_id": row.current_scan_id,
                "last_task_name": row.last_task_name,
                "last_seen_at": row.last_seen_at,
                "online": online,
                "online_reason": "heartbeat" if heartbeat_online else ("active_scan" if scan_indicates_alive else "stale"),
                "execution_phase": execution_phase,
                "execution_phase_from_task": task_phase,
                "execution_phase_from_scan": scan_phase,
                "last_seen_lag_seconds": last_seen_lag_seconds,
                "active_scan": {
                    "id": running_scan.id,
                    "target_query": running_scan.target_query,
                    "mode": running_scan.mode,
                    "status": running_scan.status,
                    "current_step": running_scan.current_step,
                }
                if running_scan
                else None,
            }
        )

    capacity_info: dict = {}
    try:
        from app.services.adaptive_capacity import get_level, get_capacity, MIN_L, MAX_L
        cap_level = get_level()
        cap_breakdown = get_capacity()
        cap_total = sum(cap_breakdown.values())
        capacity_info = {
            "level": cap_level,
            "min": MIN_L,
            "max": MAX_L,
            "breakdown": cap_breakdown,
            "total_slots": cap_total,
        }
    except Exception:
        pass

    environment = _environment_health(db, now, active_task_counts)

    return {
        "summary": {
            "total_workers": len(rows),
            "online_workers": online_count,
            "offline_workers": max(0, len(rows) - online_count),
            "ghost_workers": ghost_workers,
            "stale_after_seconds": stale_after_seconds,
            "ghost_after_seconds": ghost_after_seconds,
            "inspect_ok": inspect_ok,
            "phase_counts": phase_counts,
            "running_scans": len(environment["scans"]),
            "duplicate_chain_scans": len(environment["duplicate_chain_scans"]),
            "driverless_running_scans": len(environment["driverless_running_scans"]),
        },
        "capacity": capacity_info,
        "environment": environment,
        "workers": workers,
    }


@router.post("/worker-manager/requeue-orphans")
def requeue_orphan_scans(
    payload: dict | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """
    Recoloca em fila scans com status=running sem task ativa correspondente.

    payload:
      - older_than_seconds (int, default=300)
      - limit (int, default=100)
      - dry_run (bool, default=true)
    """
    body = payload or {}
    default_cutoff_minutes = _setting_int(db, current_user.id, "worker_orphan_cutoff_minutes", 8, 1, 180)
    default_requeue_limit = _setting_int(db, current_user.id, "worker_orphan_requeue_limit", 100, 1, 2000)

    older_than_seconds = int(body.get("older_than_seconds", default_cutoff_minutes * 60))
    limit = int(body.get("limit", default_requeue_limit))
    dry_run = bool(body.get("dry_run", True))

    if older_than_seconds < 30:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="older_than_seconds deve ser >= 30")

    cutoff = datetime.now() - timedelta(seconds=older_than_seconds)
    active_by_mode, inspect_ok, _ = _active_scan_ids()
    if not inspect_ok:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Nao foi possivel consultar workers ativos no Celery inspect",
        )

    candidates = (
        db.query(ScanJob)
        .filter(ScanJob.status == "running", ScanJob.updated_at < cutoff)
        .order_by(ScanJob.updated_at.asc())
        .limit(limit)
        .all()
    )

    orphan_ids: list[int] = []
    requeued_ids: list[int] = []
    skipped_active: list[int] = []

    for job in candidates:
        mode = "scheduled" if job.mode == "scheduled" else "unit"
        if job.id in active_by_mode[mode]:
            skipped_active.append(job.id)
            continue

        orphan_ids.append(job.id)
        if dry_run:
            continue

        job.status = "queued"
        job.current_step = "Reenfileirado por reconciliacao de orfao"
        db.add(
            ScanLog(
                scan_job_id=job.id,
                source="worker-manager",
                level="WARNING",
                message="Scan running sem worker ativo detectado; reenfileirando automaticamente",
            )
        )
        if mode == "scheduled":
            run_scan_job_scheduled.delay(job.id)
        else:
            run_scan_job_unit.delay(job.id)
        requeued_ids.append(job.id)

    log_audit(
        db,
        event_type="worker_manager.requeue_orphans",
        message="Reconciliacao de scans orfaos executada",
        actor_user_id=current_user.id,
        metadata={
            "dry_run": dry_run,
            "older_than_seconds": older_than_seconds,
            "candidates": [j.id for j in candidates],
            "orphans": orphan_ids,
            "requeued": requeued_ids,
            "skipped_active": skipped_active,
        },
    )
    db.commit()

    return {
        "ok": True,
        "dry_run": dry_run,
        "older_than_seconds": older_than_seconds,
        "candidates": len(candidates),
        "orphans": orphan_ids,
        "requeued": requeued_ids,
        "skipped_active": skipped_active,
    }


@router.post("/worker-manager/lines")
def create_operation_line(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = OperationLine(
        owner_id=current_user.id,
        name=(payload.get("name") or "Nova linha").strip(),
        category=(payload.get("category") or "recon").strip(),
        enabled=bool(payload.get("enabled", True)),
        position=int(payload.get("position", 0)),
        definition=payload.get("definition") or {},
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"ok": True, "id": row.id}


@router.put("/worker-manager/lines/{line_id}")
def update_operation_line(line_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = (
        db.query(OperationLine)
        .filter(OperationLine.id == line_id, OperationLine.owner_id == current_user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linha nao encontrada")

    for field in ["name", "category", "enabled", "position", "definition"]:
        if field in payload:
            setattr(row, field, payload[field])

    db.commit()
    return {"ok": True}


@router.delete("/worker-manager/lines/{line_id}")
def delete_operation_line(line_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = (
        db.query(OperationLine)
        .filter(OperationLine.id == line_id, OperationLine.owner_id == current_user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linha nao encontrada")

    db.delete(row)
    db.commit()
    return {"ok": True}


def _validate_industry_sector(value) -> str | None:
    if not value:
        return None
    from app.services.external_benchmarks import WAVESTONE_CYBER_BENCHMARK_2026

    key = str(value).strip()
    if key not in WAVESTONE_CYBER_BENCHMARK_2026:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"industry_sector desconhecido: {key}")
    return key


@router.get("/access-groups")
def list_access_groups(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    query = db.query(AccessGroup)
    if not current_user.is_admin:
        allowed_ids = [g.id for g in current_user.groups]
        query = query.filter(AccessGroup.id.in_(allowed_ids))
    rows = query.order_by(AccessGroup.name.asc()).all()
    return [{"id": g.id, "name": g.name, "description": g.description, "industry_sector": g.industry_sector} for g in rows]


@router.post("/access-groups")
def create_access_group(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nome do grupo obrigatorio")
    exists = db.query(AccessGroup).filter(AccessGroup.name == name).first()
    if exists:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Grupo ja existe")
    industry_sector = _validate_industry_sector(payload.get("industry_sector"))
    row = AccessGroup(
        owner_id=current_user.id, name=name, description=(payload.get("description") or "").strip(),
        industry_sector=industry_sector,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"ok": True, "id": row.id}


@router.put("/access-groups/{group_id}")
def update_access_group(group_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = db.query(AccessGroup).filter(AccessGroup.id == group_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Grupo nao encontrado")
    if "name" in payload:
        name = (payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nome do grupo obrigatorio")
        exists = db.query(AccessGroup).filter(AccessGroup.name == name, AccessGroup.id != group_id).first()
        if exists:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Grupo ja existe")
        row.name = name
    if "description" in payload:
        row.description = (payload.get("description") or "").strip()
    if "industry_sector" in payload:
        row.industry_sector = _validate_industry_sector(payload.get("industry_sector"))
    db.commit()
    return {"ok": True}


@router.delete("/access-groups/{group_id}")
def delete_access_group(group_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    row = db.query(AccessGroup).filter(AccessGroup.id == group_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Grupo nao encontrado")
    user_links = db.execute(
        user_access_groups.delete().where(user_access_groups.c.group_id == group_id)
    ).rowcount or 0
    scan_links = (
        db.query(ScanJob)
        .filter(ScanJob.access_group_id == group_id)
        .update({ScanJob.access_group_id: None}, synchronize_session=False)
    )
    schedule_links = (
        db.query(ScheduledScan)
        .filter(ScheduledScan.access_group_id == group_id)
        .update({ScheduledScan.access_group_id: None}, synchronize_session=False)
    )
    bas_enrollment_token_links = db.query(BasEnrollmentToken).filter(
        BasEnrollmentToken.access_group_id == group_id
    ).update({BasEnrollmentToken.access_group_id: None}, synchronize_session=False)
    bas_agent_links = db.query(BasAgent).filter(BasAgent.access_group_id == group_id).update(
        {BasAgent.access_group_id: None}, synchronize_session=False
    )
    bas_schedule_links = db.query(BasSchedule).filter(BasSchedule.access_group_id == group_id).update(
        {BasSchedule.access_group_id: None}, synchronize_session=False
    )
    bas_job_links = db.query(BasJob).filter(BasJob.access_group_id == group_id).update(
        {BasJob.access_group_id: None}, synchronize_session=False
    )
    bas_network_segment_links = db.query(BasNetworkSegmentTag).filter(
        BasNetworkSegmentTag.access_group_id == group_id
    ).update({BasNetworkSegmentTag.access_group_id: None}, synchronize_session=False)
    db.delete(row)
    db.commit()
    return {
        "ok": True,
        "detached": {
            "users": int(user_links),
            "scans": int(scan_links or 0),
            "schedules": int(schedule_links or 0),
            "bas_enrollment_tokens": int(bas_enrollment_token_links or 0),
            "bas_agents": int(bas_agent_links or 0),
            "bas_schedules": int(bas_schedule_links or 0),
            "bas_jobs": int(bas_job_links or 0),
            "bas_network_segments": int(bas_network_segment_links or 0),
        },
    }


def _load_user_groups(db: Session, group_ids: list[int] | None, *, required: bool) -> list[AccessGroup]:
    normalized: list[int] = []
    for raw in group_ids or []:
        try:
            gid = int(raw)
        except (TypeError, ValueError):
            continue
        if gid and gid not in normalized:
            normalized.append(gid)

    if required and not normalized:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Usuario precisa estar associado a uma empresa/grupo")
    if not normalized:
        return []

    groups = db.query(AccessGroup).filter(AccessGroup.id.in_(normalized)).all()
    found_ids = {g.id for g in groups}
    missing = [gid for gid in normalized if gid not in found_ids]
    if missing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Empresa/grupo nao encontrado: {missing[0]}")
    return groups


@router.get("/users")
def list_users(db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    rows = db.query(User).order_by(User.email.asc()).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "is_admin": u.is_admin,
            "is_active": u.is_active,
            "group_ids": [g.id for g in u.groups],
            "group_names": [g.name for g in u.groups],
        }
        for u in rows
    ]


@router.post("/users")
def create_user(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    email = _validated_email(payload.get("email"))
    password = (payload.get("password") or "").strip()
    if not password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="password obrigatorio")
    exists = db.query(User).filter(User.email == email).first()
    if exists:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email ja cadastrado")

    is_admin = bool(payload.get("is_admin", False))
    user = User(email=email, password_hash=get_password_hash(password), is_admin=is_admin)
    group_ids = payload.get("group_ids") or []
    user.groups = _load_user_groups(db, group_ids, required=not is_admin)

    db.add(user)
    db.commit()
    db.refresh(user)
    return {"ok": True, "id": user.id}


@router.put("/users/{user_id}")
def update_user(user_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Usuario nao encontrado")

    if "email" in payload:
        email = _validated_email(payload.get("email"))
        exists = db.query(User).filter(User.email == email, User.id != user_id).first()
        if exists:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email ja cadastrado")
        user.email = email

    if "is_admin" in payload:
        if user.id == current_user.id and not bool(payload["is_admin"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nao e permitido remover seu proprio perfil admin")
        user.is_admin = bool(payload["is_admin"])
    if "is_active" in payload:
        if user.id == current_user.id and not bool(payload["is_active"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nao e permitido desativar seu proprio usuario")
        user.is_active = bool(payload["is_active"])
    if "group_ids" in payload:
        group_ids = payload.get("group_ids") or []
        user.groups = _load_user_groups(db, group_ids, required=not user.is_admin)
    if not user.is_admin and not user.groups:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Usuario precisa estar associado a uma empresa/grupo")

    db.commit()
    return {"ok": True}


@router.delete("/users/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Usuario nao encontrado")
    if user.id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nao e permitido excluir seu proprio usuario")

    admins_count = db.query(User).filter(User.is_admin.is_(True)).count()
    if user.is_admin and admins_count <= 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nao e permitido excluir o ultimo administrador")

    db.delete(user)
    db.commit()
    return {"ok": True}


@router.put("/users/me/password")
def change_own_password(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    current_password = (payload.get("current_password") or "").strip()
    new_password = (payload.get("new_password") or "").strip()
    if not verify_password(current_password, current_user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Senha atual invalida")
    if not new_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nova senha obrigatoria")

    current_user.password_hash = get_password_hash(new_password)
    db.commit()
    return {"ok": True}


@router.put("/users/{user_id}/password")
def admin_change_user_password(user_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Usuario nao encontrado")
    new_password = (payload.get("new_password") or "").strip()
    if not new_password:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Nova senha obrigatoria")
    user.password_hash = get_password_hash(new_password)
    db.commit()
    return {"ok": True}


@router.get("/admin/skill-pack-health")
def admin_skill_pack_health(
    current_user: User = Depends(require_admin),
):
    """Saúde dos skill packs (orquestrador): precision por família, FP events,
    profundidade H1 e propostas pendentes."""
    from app.db.session import SessionLocal
    from app.models.models import FamilySkillPack, PolicyProposal

    db = SessionLocal()
    try:
        packs = db.query(FamilySkillPack).all()
        pending = db.query(PolicyProposal).filter(PolicyProposal.status == "pending").count()
        return {
            "packs_total": len(packs),
            "policy_proposals_pending": int(pending),
            "families": [
                {
                    "family": p.family,
                    "precision": float(p.precision or 0.0),
                    "outcomes_validated": int(p.outcomes_validated or 0),
                    "fp_events": int(p.fp_events or 0),
                    "quality_score": float(p.quality_score or 0.0),
                    "h1_depth": int(p.h1_depth or 0),
                    "platform_complete": bool(p.platform_complete),
                    "payloads": len(list(p.payloads or [])),
                }
                for p in sorted(packs, key=lambda r: (float(r.precision or 0), -int(r.fp_events or 0)))
            ],
        }
    finally:
        db.close()


@router.get("/admin/scan-validation-metrics/{scan_id}")
def admin_scan_validation_metrics(
    scan_id: int,
    current_user: User = Depends(require_admin),
):
    """Fase 4 — métricas de eficácia da validação de candidates de um scan.

    Persistidas pelo sweep pós-scan; se ainda não existirem, computa on-demand.
    """
    from app.db.session import SessionLocal
    from app.models.models import ScanValidationMetrics
    from app.services.scan_validation_metrics import compute_scan_validation_metrics

    db = SessionLocal()
    try:
        row = db.query(ScanValidationMetrics).filter(ScanValidationMetrics.scan_job_id == int(scan_id)).first()
        if row is None:
            computed = compute_scan_validation_metrics(db, int(scan_id))
            db.commit()
            if computed.get("error"):
                raise HTTPException(status_code=404, detail=f"scan {scan_id} não encontrado")
            row = db.query(ScanValidationMetrics).filter(ScanValidationMetrics.scan_job_id == int(scan_id)).first()
        if row is None:
            raise HTTPException(status_code=404, detail="métricas indisponíveis")
        return {
            "scan_id": row.scan_job_id,
            "findings_total": row.findings_total,
            "candidates": row.candidates,
            "confirmed": row.confirmed,
            "refuted": row.refuted,
            "not_applicable": row.not_applicable,
            "needs_human_review": row.needs_human_review,
            "blocked": row.blocked,
            "inconclusive": row.inconclusive,
            "hypothesis": row.hypothesis,
            "orphans_total": row.orphans_total,
            "wires_total": row.wires_total,
            "wires_completed": row.wires_completed,
            "wires_failed": row.wires_failed,
            "jev_decisions": row.jev_decisions,
            "candidate_residual_pct": row.candidate_residual_pct,
            "quality_gate_grade": row.quality_gate_grade,
            "computed_at": row.computed_at.isoformat() if row.computed_at else None,
        }
    finally:
        db.close()


@router.get("/admin/logs")
def admin_environment_logs(
    kind: str = Query(default="workers", pattern="^(workers|comms|jev)$"),
    tail: int = Query(default=50, ge=1, le=500),
    current_user: User = Depends(require_admin),
):
    """Admin · Logs — últimas linhas dos Workers, comunicações e do JEV.

    kind=workers → containers dos workers (+ agendador). kind=comms → gateway MCP
    (interno), Kali (requisições externas aos alvos) e API. kind=jev → motor de
    decisão tipada (jev_local) e seu backend semântico (ollama). Tail padrão = 50."""
    from app.services.platform_health import get_environment_logs
    return get_environment_logs(kind=kind, tail=tail)


@router.get("/kali-runner/health")
def kali_runner_health(current_user: User = Depends(get_current_user)):
    """Surfaces Kali runner health + the global feature-flag status.
    Used by the frontend to badge whether tools are dispatched centrally.
    """
    from app.core.config import settings
    from app.services.kali_executor import runner_health, TOOL_TO_PROFILE
    from app.services.kali_catalog import kali_installation_report

    health = runner_health()
    catalog = kali_installation_report(expected_tools=list(TOOL_TO_PROFILE.keys()))
    return {
        "use_kali_executor": settings.use_kali_executor,
        "kali_runner_url": settings.kali_runner_url,
        "canary_tools": [
            t.strip() for t in (settings.kali_executor_tools or "").split(",") if t.strip()
        ],
        "tool_profile_mappings": len(TOOL_TO_PROFILE),
        "kali_catalog": {
            "source": catalog.get("source"),
            "runner_reachable": catalog.get("runner_reachable"),
            "kali_tools_detected": catalog.get("kali_tools_detected"),
            "profiles_loaded": catalog.get("profiles_loaded"),
            "profiled_tools_ready": len(catalog.get("installed") or []),
            "profiled_tools_missing": len(catalog.get("missing") or []),
            "coverage_ratio": catalog.get("coverage_ratio"),
        },
        "runner": health,
    }


@router.get("/knowledge/health")
def knowledge_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Surfaces whether the RAG knowledge layer (skills + accepted HackerOne
    learnings) is actually populated and trustworthy, not just whether the
    ingestion/indexing code exists. Catches: rag_knowledge_store never indexed,
    and VulnerabilityLearning rows marked accepted without real LLM synthesis.
    """
    from app.services.rag_repository import knowledge_health as _knowledge_health

    return _knowledge_health(db=db)


@router.post("/knowledge/warmup")
def knowledge_warmup(
    force: bool = Query(False),
    backfill: bool = Query(True),
    backfill_limit: int = Query(500, ge=1, le=5000),
    current_user: User = Depends(require_admin),
):
    from app.services.skill_rag_indexer import warm_skill_rag

    return warm_skill_rag(force=force, backfill=backfill, backfill_limit=backfill_limit)


@router.get("/kali-runner/catalog")
def kali_runner_catalog(
    include_unprofiled: bool = Query(False),
    limit: int = Query(500, ge=1, le=5000),
    force: bool = Query(False),
    current_user: User = Depends(get_current_user),
):
    """Maps Kali tools to runner profiles, workers, mission phases and skills."""
    from app.services.kali_catalog import build_kali_tool_matrix

    return build_kali_tool_matrix(
        include_unprofiled=include_unprofiled,
        limit=limit,
        force=force,
    )


@router.get("/kali-runner/profiles")
def kali_runner_profiles(current_user: User = Depends(get_current_user)):
    """Proxies the runner's /profiles endpoint so the frontend doesn't talk
    directly to the runner (CORS + auth)."""
    import requests
    from app.core.config import settings
    try:
        r = requests.get(f"{settings.kali_runner_url.rstrip('/')}/profiles", timeout=8)
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.get("/kali-runner/tools")
def kali_runner_tools(current_user: User = Depends(get_current_user)):
    """Proxy the Kali runner live PATH catalog."""
    import requests
    from app.core.config import settings
    try:
        r = requests.get(f"{settings.kali_runner_url.rstrip('/')}/tools", timeout=12)
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.get("/kali-runner/modules")
def kali_runner_modules(current_user: User = Depends(get_current_user)):
    """Proxy the runner's tool-module catalog (click-to-install status)."""
    import requests
    from app.core.config import settings
    try:
        r = requests.get(f"{settings.kali_runner_url.rstrip('/')}/modules", timeout=12)
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.get("/kali-runner/modules/{module_id}")
def kali_runner_module_detail(module_id: str, current_user: User = Depends(get_current_user)):
    """Proxy a single module's status (used to poll install progress)."""
    import requests
    from app.core.config import settings
    try:
        r = requests.get(
            f"{settings.kali_runner_url.rstrip('/')}/modules/{module_id}", timeout=12
        )
        if r.status_code == 404:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown module")
        r.raise_for_status()
        return r.json()
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.post("/kali-runner/modules/{module_id}/install")
def kali_runner_module_install(
    module_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Trigger a click-to-install of a Kali tool module (admin only)."""
    import requests
    from app.core.config import settings
    try:
        r = requests.post(
            f"{settings.kali_runner_url.rstrip('/')}/modules/{module_id}/install", timeout=12
        )
        if r.status_code == 404:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown module")
        if r.status_code == 409:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="install already in progress")
        r.raise_for_status()
        log_audit(
            db,
            event_type="kali.module.install",
            message=f"Instalação do módulo Kali '{module_id}' iniciada",
            actor_user_id=current_user.id,
            metadata={"module": module_id},
        )
        db.commit()
        return r.json()
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.post("/kali-runner/modules/{module_id}/uninstall")
def kali_runner_module_uninstall(
    module_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Remove an installed Kali tool module (admin only)."""
    import requests
    from app.core.config import settings
    try:
        r = requests.post(
            f"{settings.kali_runner_url.rstrip('/')}/modules/{module_id}/uninstall", timeout=20
        )
        if r.status_code == 404:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown module")
        r.raise_for_status()
        log_audit(
            db,
            event_type="kali.module.uninstall",
            message=f"Módulo Kali '{module_id}' removido",
            actor_user_id=current_user.id,
            metadata={"module": module_id},
        )
        db.commit()
        return r.json()
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"runner unreachable: {exc}")


@router.get("/learning/vulnerabilities")
def list_vulnerability_learnings(
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import (
        serialize_vulnerability_learning,
        vulnerability_learning_summary,
    )
    from app.services.vulnerability_learning_catalog import CURATED_VULNERABILITY_LEARNINGS

    query = db.query(VulnerabilityLearning)
    if status_filter:
        query = query.filter(VulnerabilityLearning.status == status_filter)
    rows = (
        query
        .order_by(VulnerabilityLearning.created_at.desc())
        .limit(limit)
        .all()
    )

    items = [serialize_vulnerability_learning(row) for row in rows]

    if not items and (not status_filter or status_filter == "pending_review"):
        from datetime import datetime as _dt
        baseline = _dt.utcnow().isoformat()
        for idx, seed in enumerate(CURATED_VULNERABILITY_LEARNINGS[:limit]):
            items.append({
                "id": f"catalog-{seed['key']}",
                "status": "pending_review",
                "title": seed.get("title") or seed.get("vulnerability_type") or seed["key"],
                "vulnerability_type": seed.get("vulnerability_type"),
                "url": "",
                "final_url": "",
                "summary": seed.get("impact") or "",
                "impact": seed.get("impact") or "",
                "remediation": seed.get("remediation") or "",
                "evidence_signals": seed.get("evidence_signals") or [],
                "safe_validation_steps": seed.get("safe_validation_steps") or [],
                "affected_phases": seed.get("affected_phases") or [],
                "affected_skills": seed.get("affected_skills") or [],
                "recommended_tools": seed.get("recommended_tools") or [],
                "aliases": seed.get("aliases") or [],
                "technique_count": len(seed.get("safe_validation_steps") or []) or 1,
                "novelty_score": None,
                "novelty_reason": "Curated learning seed (not yet promoted to DB)",
                "source": "curated_catalog",
                "source_kind": "curated_learning_seed",
                "model": "curated-learning-catalog",
                "raw_response": "",
                "created_at": baseline,
                "updated_at": baseline,
                "reviewed_at": None,
                "is_catalog_seed": True,
            })

    return {
        "summary": vulnerability_learning_summary(db),
        "items": items,
    }


@router.post("/learning/vulnerabilities/check")
def check_learning_urls_already_learned(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Pre-flight: tells the UI which URLs were already learned BEFORE
    spending an LLM call. Returns one entry per URL with already_learned
    flag + the matching learning_id when applicable.
    """
    from app.services.vulnerability_learning_service import (
        parse_learning_urls,
        find_existing_learning_for_urls,
    )

    urls_text = str(payload.get("urls_text") or payload.get("urls") or "").strip()
    if not urls_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Informe URLs separadas por ponto e virgula.")
    try:
        urls = parse_learning_urls(urls_text)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    matches = find_existing_learning_for_urls(db, urls)
    already = sum(1 for m in matches if m.get("already_learned"))
    return {
        "total_urls": len(urls),
        "already_learned_count": already,
        "new_count": len(urls) - already,
        "items": matches,
    }


@router.post("/learning/vulnerabilities")
def create_learning_from_urls(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import (
        create_vulnerability_learning,
        serialize_vulnerability_learning,
        vulnerability_learning_summary,
        AlreadyLearnedError,
    )

    urls_text = str(payload.get("urls_text") or payload.get("urls") or "").strip()
    force = bool(payload.get("force"))
    if not urls_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Informe URLs separadas por ponto e virgula.")

    try:
        # When force=True we skip the async path so the operator gets the
        # response synchronously (otherwise we lose the AlreadyLearnedError
        # signal across the Celery boundary).
        if force:
            raise RuntimeError("force=True forces sync execution")

        # Try async task first
        task = create_vulnerability_learning_task.apply_async(
            args=(current_user.id, urls_text),
            task_id=f"learning-{current_user.id}-{int(datetime.now().timestamp()*1000)}",
            queue="worker.unit.reporting",
            countdown=1,  # Delay slightly to allow async processing
        )
        return {
            "task_id": task.id,
            "status": "processing",
            "message": "URLs estão sendo processadas pelo LLM. Atualize a página em alguns segundos.",
            "summary": vulnerability_learning_summary(db),
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("Falha ao enfileirar aprendizado; executando sincronamente: %s", exc)
        # Fallback to synchronous execution if Celery not available
        try:
            rows = create_vulnerability_learning(db, current_user, urls_text, force=force)
            # Granular sources (e.g. juice-shop walkthrough) emit one row per
            # technique. Caller can review each one independently.
            primary = rows[0]
            return {
                "summary": vulnerability_learning_summary(db),
                "item": serialize_vulnerability_learning(primary),
                "items": [serialize_vulnerability_learning(r) for r in rows],
                "items_count": len(rows),
                "novelty": ((primary.raw_extraction or {}).get("novelty")) if primary.raw_extraction else None,
            }
        except AlreadyLearnedError as exc:
            # 409 CONFLICT — payload tells the UI which entries already exist
            # and lets it offer "abrir aprendizado existente" or "reanalisar (force)".
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "reason": "already_learned",
                    "message": str(exc),
                    "matches": exc.matches,
                },
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Falha no aprendizado: {exc}") from exc


@router.post("/learning/vulnerabilities/manual-analyze")
def create_learning_from_manual_prompt(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import (
        create_manual_vulnerability_learning,
        serialize_vulnerability_learning,
        vulnerability_learning_summary,
    )

    attack_id = str(payload.get("attack_id") or "").strip()
    phase_id = str(payload.get("phase_id") or "").strip()
    instruction_text = str(payload.get("instruction_text") or payload.get("prompt") or "").strip()
    urls_text = str(payload.get("urls_text") or "").strip()

    try:
        row = create_manual_vulnerability_learning(
            db,
            current_user,
            attack_id=attack_id,
            phase_id=phase_id,
            instruction_text=instruction_text,
            urls_text=urls_text,
        )
        return {
            "summary": vulnerability_learning_summary(db),
            "item": serialize_vulnerability_learning(row),
            "message": "Proposta criada. Revise abaixo e aceite para liberar aos agentes.",
        }
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Falha ao analisar prompt manual: {exc}") from exc


@router.get("/learning/vulnerabilities/task/{task_id}")
def check_learning_task_status(
    task_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Check the status of a background learning task."""
    from celery.result import AsyncResult
    from app.services.vulnerability_learning_service import vulnerability_learning_summary
    
    result = AsyncResult(task_id, app=celery)
    
    return {
        "task_id": task_id,
        "status": result.status,
        "result": result.result if result.ready() else None,
        "summary": vulnerability_learning_summary(db),
    }


@router.post("/learning/vulnerabilities/seed-catalog")
def seed_vulnerability_learning_catalog(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import (
        create_curated_learning_catalog,
        serialize_vulnerability_learning,
        vulnerability_learning_summary,
    )

    rows = create_curated_learning_catalog(db, current_user)
    return {
        "created": len(rows),
        "items": [serialize_vulnerability_learning(row) for row in rows],
        "summary": vulnerability_learning_summary(db),
    }


@router.post("/learning/vulnerabilities/github-crawler")
def run_github_hackerone_learning_crawler(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import vulnerability_learning_summary

    min_per_phase = int(payload.get("min_per_phase") or 50)
    min_per_skill = int(payload.get("min_per_skill") or 150)
    max_created = min(10000, max(1, int(payload.get("max_created") or 10000)))
    purge_source = bool(payload.get("purge_source", True))
    # auto_approve=True (padrão): relatórios são aprovados automaticamente e
    # consolidados nos livros por família (1 aprendizado concentrado por skill),
    # sem fila de revisão e sem milhares de linhas raw.
    auto_approve = bool(payload.get("auto_approve", True))
    task = create_github_hackerone_learning_task.apply_async(
        args=(current_user.id, min_per_phase, min_per_skill, max_created, purge_source, auto_approve),
        task_id=f"github-h1-learning-{current_user.id}-{int(datetime.now().timestamp()*1000)}",
        queue="worker.unit.reporting",
        countdown=1,
    )
    return {
        "task_id": task.id,
        "status": "processing",
        "message": (
            f"Crawler GitHub/HackerOne iniciado: meta {min_per_skill} por skill, "
            f"{min_per_phase} por fase, limite {max_created} novos registros"
            + (" com consolidação automática nos skill books." if auto_approve else " (revisão humana).")
        ),
        "summary": vulnerability_learning_summary(db),
    }


@router.post("/learning/skill-books/rebuild")
def rebuild_skill_books_endpoint(
    payload: dict | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Aprova pendências do crawler H1 e (re)consolida os livros por família."""
    from app.services.skill_book_service import (
        auto_approve_h1_crawler_learnings,
        consolidate_h1_crawler_learnings,
        list_skill_books,
    )

    auto_approve = bool((payload or {}).get("auto_approve", True))
    approved = auto_approve_h1_crawler_learnings(db, current_user) if auto_approve else 0
    stats = consolidate_h1_crawler_learnings(db, current_user)
    return {
        "ok": True,
        "auto_approved": approved,
        "consolidation": stats,
        "books": list_skill_books(db),
    }


@router.get("/learning/skill-books")
def list_skill_books_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.services.skill_book_service import list_skill_books

    books = list_skill_books(db)
    return {"books": books, "total": len(books)}


@router.get("/learning/skill-books/{family_id}")
def get_skill_book_endpoint(
    family_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.services.skill_book_service import get_skill_book_markdown

    book = get_skill_book_markdown(db, family_id)
    if book is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Livro de skill nao encontrado")
    return book


@router.post("/learning/vulnerabilities/bulk-review")
def bulk_review_vulnerability_learnings(
    payload: dict,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import (
        bulk_review_all_pending,
        serialize_vulnerability_learning,
        update_learning_review,
        vulnerability_learning_summary,
    )

    action = str(payload.get("action") or "accepted").strip().lower()
    status_value = "accepted" if action in {"accept", "accepted"} else "rejected" if action in {"reject", "rejected"} else ""
    if not status_value:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="action deve ser accept ou reject.")

    raw_ids = payload.get("ids") or payload.get("learning_ids") or []
    notes = str(payload.get("review_notes") or "").strip() or None

    # "select all" in the UI only ever loads a page of the list (default 50,
    # capped at 200) — sending back that page's ids as "all" would silently
    # skip everything else in the backlog. The client signals a true
    # apply-to-everything action with the literal sentinel "all" instead of
    # an id list, and we go straight to the DB for every pending_review row.
    if raw_ids == "all" or payload.get("scope") == "all_pending":
        result = bulk_review_all_pending(db, current_user, status_value, notes=notes)
        return {
            "ok": True,
            "status": status_value,
            "reviewed_count": result["reviewed_count"],
            "skipped_count": result.get("skipped_count", 0),
            "missing_ids": [],
            "items": [],
            "summary": vulnerability_learning_summary(db),
        }

    if not isinstance(raw_ids, list):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="ids deve ser uma lista ou \"all\".")
    # Accept both numeric IDs and catalog-<key> IDs (materialized on first use)
    learning_ids: list[str | int] = [
        int(item) if str(item).strip().isdigit() else str(item).strip()
        for item in raw_ids
        if str(item).strip()
    ]
    if not learning_ids:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Selecione pelo menos um aprendizado.")

    rows: list[VulnerabilityLearning] = []
    missing_ids: list[str | int] = []
    for raw in learning_ids:
        row = _resolve_or_materialize_learning(db, raw, owner_id=current_user.id)
        if row:
            rows.append(row)
        else:
            missing_ids.append(raw)

    reviewed = []
    for row in rows:
        reviewed.append(update_learning_review(db, row, current_user, status_value, notes=notes))

    return {
        "ok": True,
        "status": status_value,
        "reviewed_count": len(reviewed),
        "missing_ids": missing_ids,
        "items": [serialize_vulnerability_learning(row) for row in reviewed],
        "summary": vulnerability_learning_summary(db),
    }


@router.get("/learning/vulnerabilities/attack-index")
def learning_vulnerability_attack_index(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import vulnerability_learning_attack_index

    return vulnerability_learning_attack_index(db)


@router.get("/learning/vulnerabilities/phase-index")
def learning_vulnerability_phase_index(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import vulnerability_learning_phase_index

    return vulnerability_learning_phase_index(db)


@router.post("/learning/vulnerabilities/mission-prompt")
def build_learning_vulnerability_mission_prompt(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import build_consolidated_vulnerability_mission_prompt

    return build_consolidated_vulnerability_mission_prompt(db)


@router.post("/agents/supervisor/decide")
def supervisor_orchestration_decide(
    payload: dict,
    current_user: User = Depends(require_admin),
):
    """Run the orchestration supervisor on a playbook + execution_context.
    Body: { playbook: dict, execution_context: dict, tool_catalog: list|str (optional) }
    Returns the validated JSON decision (or 423 BlockedDecision if blocked).
    """
    from app.agents.supervisor_runtime import decide_next_technique, BlockedDecision
    from app.services.tool_catalog import render_tool_catalog_for_prompt

    playbook = payload.get("playbook") or {}
    execution_context = payload.get("execution_context") or {}
    tool_catalog = payload.get("tool_catalog")
    if tool_catalog is None:
        try:
            tool_catalog = render_tool_catalog_for_prompt(only_installed=True)
        except Exception:
            tool_catalog = "(tool catalog unavailable)"

    try:
        decision = decide_next_technique(
            playbook=playbook,
            execution_context=execution_context,
            tool_catalog=tool_catalog,
        )
    except BlockedDecision as exc:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail={"reason": str(exc), "decision": exc.raw},
        )
    return decision


@router.get("/agents/supervisor/prompt")
def supervisor_orchestration_prompt(current_user: User = Depends(require_admin)):
    """Returns the static SUPERVISOR_ORCHESTRATION_SYSTEM_PROMPT verbatim
    so the frontend Learning page can show what the agent is being told.
    """
    from app.agents.supervisor_prompt import SUPERVISOR_ORCHESTRATION_SYSTEM_PROMPT

    return {"prompt": SUPERVISOR_ORCHESTRATION_SYSTEM_PROMPT}


@router.delete("/learning/vulnerabilities/{learning_id}")
def delete_vulnerability_learning(
    learning_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import vulnerability_learning_summary

    row = db.query(VulnerabilityLearning).filter(VulnerabilityLearning.id == learning_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Aprendizado nao encontrado")
    db.delete(row)
    db.commit()
    return {"ok": True, "deleted_id": learning_id, "summary": vulnerability_learning_summary(db)}


def _resolve_or_materialize_learning(db: Session, learning_id_raw: str | int, owner_id: int | None) -> VulnerabilityLearning | None:
    """Convert a learning_id (numeric or 'catalog-<key>') into a real DB row.

    Catalog seeds are materialized into the DB the first time they're acted on,
    so they can be accepted/rejected like any other learning.
    """
    raw = str(learning_id_raw).strip()
    if raw.isdigit():
        return db.query(VulnerabilityLearning).filter(VulnerabilityLearning.id == int(raw)).first()
    if raw.startswith("catalog-"):
        key = raw[len("catalog-"):]
        from app.services.vulnerability_learning_catalog import get_curated_seed
        seed = get_curated_seed(key)
        if not seed:
            return None
        # check if already materialized
        existing = db.query(VulnerabilityLearning).filter(
            VulnerabilityLearning.vulnerability_type == seed.get("vulnerability_type"),
            VulnerabilityLearning.title == (seed.get("title") or seed.get("vulnerability_type")),
        ).first()
        if existing:
            return existing
        from datetime import datetime as _dt
        steps = seed.get("safe_validation_steps") or []
        row = VulnerabilityLearning(
            owner_id=owner_id or 1,
            title=(seed.get("title") or seed.get("vulnerability_type") or key)[:255],
            vulnerability_type=(seed.get("vulnerability_type") or "")[:120],
            summary=seed.get("impact") or "",
            impact=seed.get("impact") or "",
            remediation=seed.get("remediation") or "",
            learned_techniques=steps,
            technique_count=len(steps) or 1,
            affected_phases=seed.get("affected_phases") or [],
            affected_skills=seed.get("affected_skills") or [],
            recommended_tools=seed.get("recommended_tools") or [],
            raw_extraction={"seed_key": key, "evidence_signals": seed.get("evidence_signals") or []},
            llm_model="curated-learning-catalog",
            source_kind="curated_learning_seed",
            source_urls=[],
            url_count=0,
            status="pending_review",
            created_at=_dt.utcnow(),
            updated_at=_dt.utcnow(),
        )
        db.add(row)
        db.flush()
        return row
    return None


@router.put("/learning/vulnerabilities/{learning_id}/accept")
def accept_vulnerability_learning(
    learning_id: str,
    payload: dict | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import serialize_vulnerability_learning, update_learning_review

    row = _resolve_or_materialize_learning(db, learning_id, owner_id=current_user.id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Aprendizado nao encontrado")
    row = update_learning_review(db, row, current_user, "accepted", notes=(payload or {}).get("review_notes"))
    return {"ok": True, "item": serialize_vulnerability_learning(row)}


@router.put("/learning/vulnerabilities/{learning_id}/reject")
def reject_vulnerability_learning(
    learning_id: str,
    payload: dict | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    from app.services.vulnerability_learning_service import serialize_vulnerability_learning, update_learning_review

    row = _resolve_or_materialize_learning(db, learning_id, owner_id=current_user.id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Aprendizado nao encontrado")
    row = update_learning_review(db, row, current_user, "rejected", notes=(payload or {}).get("review_notes"))
    return {"ok": True, "item": serialize_vulnerability_learning(row)}


# ── Fase 4: push de resultado do Kali runner ─────────────────────────────────

class KaliResultCallback(BaseModel):
    job_id: str
    status: str
    scan_id: int | None = None


@router.post("/internal/kali-result-callback")
def kali_result_callback(
    payload: KaliResultCallback,
    request: Request,
) -> dict:
    """Wake-up push do runner: grava o status terminal em Redis para o poll
    loop do executor short-circuitar (docs/LANGGRAPH_BRAIN_PLAN.md Fase 4).

    Só aceita com o token interno compartilhado; nunca toca o banco — apenas
    Redis com TTL, então um spam de callbacks não tem superfície de dano.
    """
    from app.core.config import settings as _settings
    from app.services.kali_executor import store_pushed_terminal_status

    token = str(request.headers.get("X-Internal-Token") or "")
    expected = str(getattr(_settings, "mcp_internal_token", "") or "")
    if not expected or token != expected:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid internal token")
    if str(payload.status) not in {"done", "failed", "timeout", "skipped"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="non-terminal status")
    stored = store_pushed_terminal_status(payload.job_id, payload.status, payload.scan_id)
    return {"ok": stored}
