import os
import base64
import gzip
import logging
import random
import re
import threading
import time
import json
import zlib
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.core.config import settings
from app.graph.workflow import build_graph, initial_state
from app.models.models import AppSetting, Asset, AgentTraceEvent, ExecutedToolRun, Finding, ScanJob, ScanLog, ScheduledScan, SkillScore, Vulnerability, WorkerHeartbeat, ScanAuditLog
from app.services.ai_recommendation_service import generate_portuguese_recommendations
from app.services.audit_service import log_audit
from app.services.cyber_autoagent_alignment import evaluate_execution_quality
from app.services.cve_enrichment_service import enrichment_service
from app.services.llm_risk_service import parse_scan_llm_risk_config, run_llm_risk_assessment
from app.services.strategy_runtime import evaluate_scan_authorization
from app.services.scan_profiles import normalize_scan_level, scan_profile
from app.services.tool_adapters import run_tool_execution
from app.workers.celery_app import celery
from app.workers.worker_groups import (
    UNIT_WORKER_GROUPS,
    SCHEDULED_WORKER_GROUPS,
    SCAN_UNIT_QUEUE,
    SCAN_SCHEDULED_QUEUE,
    SCAN_PARALLEL_QUEUE,
    SCAN_POLL_QUEUE,
    PLATFORM_CONTROL_QUEUE,
    ScanMode,
    find_group_by_tool,
    get_worker_agent_profile,
)


logger = logging.getLogger(__name__)


SCHEDULE_TARGETS_PER_SCAN = max(1, min(200, int(os.getenv("SCHEDULE_TARGETS_PER_SCAN", "25"))))
HALTED_SCAN_STATUSES = {"stopped", "paused"}
TERMINAL_SCAN_STATUSES = {"completed", "completed_with_gaps", "failed", "cancelled", "canceled"}
# A late/stray error arriving after a scan already finalized successfully
# (e.g. a work item created just before finalization but flushed just after
# it, hitting the terminal-scan guard) must never clobber that success back
# to "failed" -- confirmed live: this exact race turned a fully-completed
# scan into FAILED. Checked before every unconditional job.status="failed"
# write in this module.
SUCCESS_TERMINAL_SCAN_STATUSES = {"completed", "completed_with_gaps"}
NON_EXECUTABLE_SCAN_STATUSES = TERMINAL_SCAN_STATUSES | HALTED_SCAN_STATUSES | {"blocked"}


def _is_transient_worker_error(exc: BaseException | str) -> bool:
    text = str(exc)
    return any(
        token in text
        for token in (
            "DeadlockDetected",
            "deadlock detected",
            "OperationalError",
            "server closed the connection unexpectedly",
            "connection already closed",
            "terminating connection",
            "transaction has been rolled back",
            "PendingRollbackError",
            "SSL SYSCALL error",
            "HTTPStatusError",
            "503 Service Unavailable",
            "502 Bad Gateway",
            "504 Gateway Timeout",
        )
    )


def _is_work_item_batch_target(target: str | None) -> bool:
    return str(target or "").strip().startswith("__batch__")


def _halted_scan_result(scan_status: str | None) -> dict[str, Any]:
    status = str(scan_status or "").lower()
    error = "scan_paused" if status == "paused" else "scan_stopped"
    return {"ok": False, "error": error, "retryable": False}


def _scan_is_terminal(scan_status: str | None) -> bool:
    return str(scan_status or "").lower() in TERMINAL_SCAN_STATUSES


def _is_post_scan_revalidation(item: Any, job: Any | None = None) -> bool:
    """Allow only a fully-bound P21 wire to execute after scan finalisation."""
    try:
        from app.models.models import is_post_scan_revalidation_item

        return is_post_scan_revalidation_item(
            item,
            str(getattr(job, "status", "") or "") if job is not None else None,
        )
    except Exception:
        return False


def _collect_post_scan_followup_ids(db: Session, item: Any) -> list[int]:
    """Collect newly materialised return wires after a terminal P21 result."""
    try:
        from app.models.models import ScanWorkItem

        finding_id = (dict(getattr(item, "item_metadata", None) or {})).get("verifies_finding_id")
        if not finding_id:
            return []
        rows = (
            db.query(ScanWorkItem)
            .filter(
                ScanWorkItem.phase_id == "P21",
                ScanWorkItem.status.in_(["queued", "retry"]),
            )
            .all()
        )
        return [
            int(row.id) for row in rows
            if int((dict(row.item_metadata or {})).get("verifies_finding_id") or 0) == int(finding_id)
            and _is_post_scan_revalidation(row)
        ]
    except Exception:
        return []


def _consume_validation_wire_and_collect_followups(db: Session, job: Any, item: Any) -> list[int]:
    metadata = dict(getattr(item, "item_metadata", None) or {})
    if str(getattr(item, "phase_id", "") or "") != "P21" or not metadata.get("validation_wire_id"):
        return []
    try:
        from app.services.finding_adjudication import consume_terminal_validation_wire

        with db.begin_nested():
            consume_terminal_validation_wire(db, job, item)
        db.flush()
        return _collect_post_scan_followup_ids(db, item)
    except Exception as exc:  # noqa: BLE001
        logger.warning("validation wire terminal consume failed item=%s: %s", getattr(item, "id", None), exc)
        return []


def _schedule_post_scan_followups(item_ids: list[int], *, countdown: int = 1) -> None:
    for followup_id in sorted(set(int(value) for value in item_ids)):
        try:
            schedule_post_scan_validation_wire(followup_id, countdown=countdown)
        except Exception as exc:  # noqa: BLE001
            logger.warning("post-scan validation wire scheduling failed item=%s: %s", followup_id, exc)


def _scan_execution_preflight(scan_id: int) -> dict[str, Any] | None:
    """Return a skip result when a delayed scan task must not execute.

    Celery redeliveries and handoff retries can arrive minutes or hours after a
    user stopped a scan.  Historically ``run_scan_job_unit`` acquired/logged the
    chain lock before checking DB status, so terminal scans showed fresh
    ``chain_lock_acquired`` events and looked alive/stuck in the UI.  This guard
    is intentionally before lock acquisition and before contention requeue.
    """
    db: Session | None = None
    try:
        db = SessionLocal()
        job = db.query(ScanJob.id, ScanJob.status).filter(ScanJob.id == int(scan_id)).first()
        if not job:
            return {"ok": False, "scan_id": int(scan_id), "error": "scan_not_found", "retryable": False}
        status = str(job.status or "").lower()
        if status in HALTED_SCAN_STATUSES:
            return _halted_scan_result(status)
        if status in TERMINAL_SCAN_STATUSES or status == "blocked":
            return {
                "ok": True,
                "scan_id": int(scan_id),
                "skipped": True,
                "reason": f"scan_{status}",
                "status": status,
            }
        return None
    except Exception:
        # Fail open: the locked path still performs a DB status check.
        return None
    finally:
        try:
            if db is not None:
                db.close()
        except Exception:
            pass


def _patch_scan_state(db: Session, scan_id: int, patch: dict[str, Any]) -> ScanJob | None:
    """Apply only changed state keys under a row lock, with lock retry.

    Work-item post-processors can run for minutes. Assigning the full
    ``job.state_data`` snapshot afterwards erases qualification and queue
    updates committed by other workers in the meantime. Patch-on-fresh-state
    makes these hooks composable without turning the JSON document into a
    last-writer-wins race — and M6 (scan_state.run_with_lock_retry) turns
    lock timeouts/deadlocks into a fresh retry instead of a lost update.
    """
    from app.services.scan_state import patch_scan_state_with_retry

    return patch_scan_state_with_retry(db, scan_id, patch)


def _set_scan_postprocessor_status(
    db: Session,
    scan_id: int,
    kind: str,
    target: str,
    status: str,
    *,
    item_id: int | None = None,
    error: str = "",
) -> ScanJob | None:
    """Persist the completion barrier independently of volatile Redis keys.

    M6: a entrada vive em scan_state_shards (uma linha por chave) — sem lock
    da hot row scan_jobs a cada flip de status. Leitores frescos usam
    scan_state.get_postprocessor_ledger (shard sobrepõe o legado do state_data).
    """
    from app.services.scan_state import put_postprocessor_status

    return put_postprocessor_status(
        db, scan_id, kind, target, status, item_id=item_id, error=error
    )


def _finish_scan_postprocessor_state(
    db: Session,
    scan_id: int,
    kind: str,
    target: str,
    status: str,
    *,
    item_id: int | None = None,
    error: str = "",
    done: bool = True,
) -> ScanJob | None:
    """Atomically persist a postprocessor terminal state and its done marker.

    Completion uses ``postprocessor_ledger`` as the durable source of truth.
    Writing ``postprocessor_done:*`` separately from the terminal ledger status
    creates a last-writer-wins window: logs can say the hook finished while the
    UI/quality barrier still sees ``running``. M6: both fields são shards
    independentes em scan_state_shards, gravados na mesma transação do caller —
    sem lock da hot row scan_jobs.
    """
    from app.services.scan_state import put_postprocessor_status

    return put_postprocessor_status(
        db, scan_id, kind, target, status, item_id=item_id, error=error, done=done
    )


def _postprocessor_outcome_from_result(result: dict[str, Any]) -> tuple[str, str]:
    """Map a best-effort hook result to durable ledger status + reason."""
    raw_status = str(result.get("status") or "").strip().lower()
    skipped_reason = str(result.get("skipped") or result.get("reason") or "").strip()
    if raw_status in {"skipped", "not_applicable"} or skipped_reason:
        return "skipped", skipped_reason or raw_status or "skipped"
    return "completed", ""


_POSTPROCESSOR_TERMINAL_STATUSES = {"completed", "failed", "skipped"}


def _merge_postprocessor_ledger(
    incoming: dict[str, Any],
    durable: dict[str, Any],
) -> dict[str, Any]:
    """Merge postprocessor ledger entries without resurrecting stale running rows."""
    merged = dict(incoming or {})
    for key, durable_entry_raw in dict(durable or {}).items():
        durable_entry = dict(durable_entry_raw or {})
        current_entry = dict(merged.get(key) or {})
        durable_status = str(durable_entry.get("status") or "")
        current_status = str(current_entry.get("status") or "")
        if durable_status in _POSTPROCESSOR_TERMINAL_STATUSES and current_status not in _POSTPROCESSOR_TERMINAL_STATUSES:
            merged[key] = durable_entry
            continue
        if current_status not in _POSTPROCESSOR_TERMINAL_STATUSES:
            merged[key] = {**current_entry, **durable_entry}
    return merged


def _merge_runtime_scan_state(
    incoming: dict[str, Any] | None,
    durable: dict[str, Any] | None,
) -> dict[str, Any]:
    """Merge long-lived runtime keys into a snapshot before assigning JSONB.

    Several scan subsystems run concurrently and historically assign
    ``job.state_data = snapshot``.  If that snapshot predates a postprocessor or
    dispatcher update, it can erase terminal evidence and make the platform show
    stale ``running`` states.  This helper keeps runtime ledgers monotonic.
    """
    from app.services.scan_state_sanitizer import sanitize_scan_state_for_hot_update

    result = sanitize_scan_state_for_hot_update(dict(incoming or {}))
    current = sanitize_scan_state_for_hot_update(dict(durable or {}))
    result["postprocessor_ledger"] = _merge_postprocessor_ledger(
        dict(result.get("postprocessor_ledger") or {}),
        dict(current.get("postprocessor_ledger") or {}),
    )
    for key, value in current.items():
        if str(key).startswith("postprocessor_done:") and value:
            result[key] = value
    def _explicit_inventory_counts(value: dict[str, Any] | None) -> tuple[int, int, int, int]:
        current_value = dict(value or {})
        total = int(current_value.get("explicit_inventory_total_targets") or 0)
        cursor = int(current_value.get("explicit_inventory_seed_cursor") or 0)
        batch_index = int(current_value.get("explicit_inventory_batch_index") or 0)
        batch_size = int(current_value.get("explicit_inventory_execution_batch_size") or 0)
        return total, cursor, batch_index, batch_size

    # Explicit target inventories are a windowed producer.  The cursor is
    # monotonic and completion must stay open until every window has been
    # seeded.  Otherwise a stale dispatcher snapshot can either publish a false
    # terminal scan after only the first window, or wait forever for a producer
    # that it never re-arms.
    result_total, result_cursor, result_batch_index, result_batch_size = _explicit_inventory_counts(result)
    current_total, current_cursor, current_batch_index, current_batch_size = _explicit_inventory_counts(current)
    explicit_total = max(result_total, current_total)
    explicit_cursor = max(result_cursor, current_cursor)
    explicit_batch_index = max(result_batch_index, current_batch_index)
    explicit_batch_size = max(result_batch_size, current_batch_size)
    if explicit_total:
        explicit_cursor = min(explicit_total, explicit_cursor)
        result["explicit_target_inventory"] = bool(
            result.get("explicit_target_inventory")
            or current.get("explicit_target_inventory")
            or explicit_total
        )
        result["skip_p01_subdomain_enumeration"] = True
        result["explicit_inventory_total_targets"] = explicit_total
        result["explicit_inventory_seed_cursor"] = explicit_cursor
        result["explicit_inventory_remaining_targets"] = max(0, explicit_total - explicit_cursor)
        result["explicit_inventory_batch_index"] = explicit_batch_index
        if explicit_batch_size:
            result["explicit_inventory_execution_batch_size"] = explicit_batch_size
            result["explicit_inventory_batches_total"] = max(
                int(result.get("explicit_inventory_batches_total") or 0),
                int(current.get("explicit_inventory_batches_total") or 0),
                max(1, ((explicit_total + explicit_batch_size - 1) // explicit_batch_size)),
            )

    explicit_inventory_pending = explicit_total > 0 and explicit_cursor < explicit_total

    # P01/P02/P06 target production is monotonic for a scan generation: once
    # the operator has refined the target set or sealed the producer barrier, a
    # concurrent dispatcher/postprocessor snapshot must not move it backwards.
    # Scan #24 exposed this exact race: P01 enqueued work and set
    # work_producers_sealed=True in memory, while the dispatcher loaded the old
    # P01_discovery/False JSONB snapshot and later wrote it back over the fresh
    # producer state.  Preserve the newest durable producer contract here.
    def _stage_rank(value: Any) -> int:
        stage = str(value or "").strip()
        if stage.startswith("sealed") or stage in {"legacy_requalification"}:
            return 30
        if stage in {"explicit_inventory_window"}:
            return 25
        if stage in {"P02_P06_qualification"}:
            return 20
        if stage in {"P01_discovery"}:
            return 10
        return 0

    if explicit_inventory_pending:
        result["work_producers_sealed"] = False
        result["work_producer_stage"] = "explicit_inventory_window"
    elif explicit_total > 0 and explicit_cursor >= explicit_total:
        result["work_producers_sealed"] = True
        result["work_producer_stage"] = "sealed"
    elif current.get("work_producers_sealed") is True and result.get("work_producers_sealed") is not True:
        result["work_producers_sealed"] = True
    if (
        not explicit_inventory_pending
        and _stage_rank(current.get("work_producer_stage")) > _stage_rank(result.get("work_producer_stage"))
    ):
        result["work_producer_stage"] = current.get("work_producer_stage")

    def _ordered_union(left: Any, right: Any) -> list[Any]:
        out: list[Any] = []
        seen: set[str] = set()
        for values in (left, right):
            for value in list(values or []) if isinstance(values, list) else []:
                key = str(value)
                if key not in seen:
                    seen.add(key)
                    out.append(value)
        return out

    def _merge_preflight_state(incoming_pf: Any, durable_pf: Any) -> dict[str, Any]:
        merged = dict(incoming_pf or {}) if isinstance(incoming_pf, dict) else {}
        durable_map = dict(durable_pf or {}) if isinstance(durable_pf, dict) else {}
        merged_targets = dict(merged.get("targets") or {})
        durable_targets = dict(durable_map.get("targets") or {})

        positive_bool_keys = {
            "dns_resolves",
            "p02_complete",
            "p02_input_covered",
            "p02_positive_evidence",
            "p06_complete",
            "p06_input_covered",
            "p06_http_live",
            "p06_positive_evidence",
            "non_public_rejected",
        }
        union_list_keys = {
            "open_ports",
            "ports",
            "http",
            "p02_success_tools",
            "p02_terminal_tools",
            "p06_success_tools",
            "p06_terminal_tools",
        }
        status_rank = {
            "": 0,
            "dns_inconclusive": 5,
            "p02_inconclusive": 8,
            "p06_inconclusive": 9,
            "dns_live": 10,
            "tcp_scanned_no_open_ports": 20,
            "tcp_closed": 20,
            "no_http_response": 25,
            "runner_connectivity_blocked": 27,
            "tcp_live": 30,
            "http_live": 40,
            "non_public_rejected": 50,
        }
        terminal_negative = {"invalid", "dns_dead", "dead", "unresolved", "no_tcp"}
        for target, durable_profile_raw in durable_targets.items():
            durable_profile = dict(durable_profile_raw or {})
            incoming_profile = dict(merged_targets.get(target) or {})
            combined = {**durable_profile, **incoming_profile}
            for key in positive_bool_keys:
                if durable_profile.get(key) is True or incoming_profile.get(key) is True:
                    combined[key] = True
            for key in union_list_keys:
                combined[key] = _ordered_union(incoming_profile.get(key), durable_profile.get(key))
            durable_status = str(durable_profile.get("status") or "").lower()
            incoming_status = str(incoming_profile.get("status") or "").lower()
            if durable_status in terminal_negative and not incoming_profile.get("p02_complete") and not incoming_profile.get("p06_complete"):
                combined["status"] = durable_status
            elif status_rank.get(durable_status, 0) > status_rank.get(incoming_status, 0):
                combined["status"] = durable_status
            merged_targets[target] = combined
        if merged_targets:
            merged["targets"] = merged_targets
        for key, value in durable_map.items():
            if key not in merged and key != "targets":
                merged[key] = value
        return merged

    if current.get("preflight"):
        result["preflight"] = _merge_preflight_state(result.get("preflight"), current.get("preflight"))

    for key in (
        "target_set",
        "host_ip_map",
        "dead_targets",
        "non_public_targets",
        "dns_inconclusive_targets",
        "dns_resolved_targets",
        "tcp_live_targets",
        "http_live_targets",
        "qualified_target_set",
        "ip_groups",
        "parallel_delegated_targets",
    ):
        durable_value = current.get(key)
        incoming_value = result.get(key)
        if key in {"dns_resolved_targets", "tcp_live_targets", "http_live_targets", "qualified_target_set"}:
            result[key] = _ordered_union(incoming_value, durable_value)
        elif durable_value and not incoming_value:
            result[key] = durable_value

    for key in (
        "dns_resolution_complete",
        "dns_resolution_reason",
        "parallel_engine",
        "parallel_batch_size",
        "target_inventory_generation",
        "qualification_contract_version",
        "target_set_semantics",
    ):
        if key == "qualification_contract_version":
            result[key] = max(int(result.get(key) or 0), int(current.get(key) or 0))
        elif key in current and key not in result:
            result[key] = current.get(key)
    return sanitize_scan_state_for_hot_update(result)


def _assign_scan_state(db: Session, job: ScanJob, state: dict[str, Any]) -> dict[str, Any]:
    """Assign JSONB state preserving concurrent runtime updates."""
    try:
        db.refresh(job)
    except Exception:
        pass
    merged = _merge_runtime_scan_state(state, dict(job.state_data or {}))
    job.state_data = merged
    flag_modified(job, "state_data")
    return merged


def _reconcile_postprocessor_ledger_from_logs(db: Session, scan_id: int) -> int:
    """Self-heal postprocessor ledger from durable terminal ScanLog entries.

    M6: lê via accessor (shard + legado) e grava cada entrada como shard —
    sem lock da hot row scan_jobs durante a reconciliação.
    """
    import re as _re

    from app.services.scan_state import get_postprocessor_ledger, put_postprocessor_status

    ledger = get_postprocessor_ledger(db, scan_id)
    pattern = _re.compile(
        r"postprocessor_(finished|failed) kind=([^ ]+) item=([^ ]+) target=(.*?)(?: error=(.*))?$",
        _re.DOTALL,
    )
    updates = 0
    logs = (
        db.query(ScanLog)
        .filter(
            ScanLog.scan_job_id == int(scan_id),
            or_(
                ScanLog.message.ilike("postprocessor_finished%"),
                ScanLog.message.ilike("postprocessor_failed%"),
            ),
        )
        .order_by(ScanLog.created_at.asc(), ScanLog.id.asc())
        .limit(1000)
        .all()
    )
    for log in logs:
        match = pattern.search(str(log.message or ""))
        if not match:
            continue
        action, kind, item_id, target, error = match.groups()
        status = "failed" if action == "failed" else "completed"
        key = f"{kind}:{target}"
        previous = dict(ledger.get(key) or {})
        if str(previous.get("status") or "") == status and int(previous.get("item_id") or 0) == int(item_id):
            continue
        if str(previous.get("status") or "") in _POSTPROCESSOR_TERMINAL_STATUSES and int(previous.get("item_id") or 0) > int(item_id):
            continue
        put_postprocessor_status(
            db, scan_id, kind, target, status,
            item_id=int(item_id), error=str(error or "")[:500], done=(status == "completed"),
        )
        ledger[key] = {**previous, "status": status, "item_id": int(item_id)}
        updates += 1
    if updates:
        _patch_scan_state(db, scan_id, {"postprocessor_ledger_reconciled_at": datetime.now().isoformat()})
        db.add(ScanLog(
            scan_job_id=int(scan_id),
            source="postprocessor",
            level="INFO",
            message=f"postprocessor_ledger_reconciled updates={updates} source=terminal_scan_logs",
        ))
        db.flush()
    return updates


def _scan_work_producers_sealed(state: dict[str, Any] | None) -> bool:
    """Return whether the operator can no longer add first-generation work.

    The work-item queue is a consumer.  An empty consumer queue is not a
    completion signal while P01/P02/P06 are still discovering and qualifying
    targets.  New scans explicitly open this barrier when the phase queue starts
    and seal it only after the qualified target set has been enqueued.

    States created before this contract do not contain the marker.  They retain
    the legacy behavior so a deployment does not strand already-running scans.
    """
    current = dict(state or {})
    explicit_total = int(current.get("explicit_inventory_total_targets") or 0)
    explicit_cursor = int(current.get("explicit_inventory_seed_cursor") or 0)
    if explicit_total > 0 and explicit_cursor < explicit_total:
        return False
    if "work_producers_sealed" in current:
        return bool(current.get("work_producers_sealed"))
    return True


def _explicit_inventory_producer_pending(state: dict[str, Any] | None) -> bool:
    current = dict(state or {})
    explicit_total = int(current.get("explicit_inventory_total_targets") or 0)
    explicit_cursor = int(current.get("explicit_inventory_seed_cursor") or 0)
    return explicit_total > 0 and explicit_cursor < explicit_total


def _step_with_phase(state: dict, message: str) -> str:
    """Prefix a status message with the current phase id when known.

    ScansPage.jsx's card badge derives the active phase by regex-matching
    /P(\\d+)/ against ScanJob.current_step (extractPhase()) — a generic
    status string like "Recuperacao automatica: retomando fila persistida"
    has no match, so the badge falls back to showing the first phase (P01)
    regardless of how far the scan actually is.
    """
    phase = str((state or {}).get("current_pentest_phase_id") or "").strip()
    return f"{phase} · {message}" if phase else message


def _format_work_queue_current_step(
    state: dict[str, Any] | None,
    counts: dict[str, int] | None,
    *,
    phase_id: str | None = None,
) -> str:
    """Render current_step from live queue state instead of a stale snapshot."""
    current = dict(state or {})
    live_counts = dict(counts or {})
    phase = str(
        phase_id
        or current.get("current_pentest_phase_id")
        or ""
    ).strip()
    if not phase:
        for candidate in ("P02", "P03", "P04", "P05", "P06", "P07", "P08", "P09", "P10", "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P18", "P19", "P20", "P21", "P22"):
            if str(candidate) in str(current.get("current_step") or ""):
                phase = candidate
                break

    total_targets = int(current.get("explicit_inventory_total_targets") or 0)
    cursor = int(current.get("explicit_inventory_seed_cursor") or 0)
    batch_index = int(current.get("explicit_inventory_batch_index") or 0)
    batches_total = int(current.get("explicit_inventory_batches_total") or 0)
    batch_size = int(current.get("explicit_inventory_execution_batch_size") or 0)
    if total_targets and not batches_total:
        batches_total = max(1, (total_targets + max(1, batch_size or 10) - 1) // max(1, batch_size or 10))
    if total_targets:
        prefix = (
            f"lote {max(1, batch_index)}/{max(1, batches_total)} em execução "
            f"({min(cursor, total_targets)}/{total_targets} alvos semeados)"
        )
    else:
        prefix = "fila de pentest em execução"

    surface = str(current.get("current_surface") or "").strip().upper()
    g1_status = str(current.get("g1_status") or current.get("internal_execution_status") or "").strip()
    g0_status = str(current.get("g0_status") or current.get("external_execution_status") or "").strip()
    if surface == "G1":
        track = "G1 interno"
        if g0_status == "waiting_for_internal":
            track += " · G0 externo aguardando"
    elif surface == "G0":
        track = "G0 externo"
        if g1_status == "completed":
            track = "G1 interno concluído · G0 externo"
    else:
        track = ""
    message = f"{prefix} {live_counts}"
    if track:
        message = f"{track} · {message}"
    return f"{phase} · {message}" if phase else message


def _first_active_work_queue_phase_for_scan(db: Session, scan_id: int) -> str:
    """Return the earliest phase with executable/non-terminal work."""
    try:
        from app.models.models import ScanWorkItem
        from app.services.offensive_operator_core import PHASE_ORDER

        active_statuses = ("queued", "retry", "dispatched", "running", "submitted")
        rows = (
            db.query(ScanWorkItem.phase_id)
            .filter(
                ScanWorkItem.scan_job_id == int(scan_id),
                ScanWorkItem.status.in_(active_statuses),
            )
            .distinct()
            .all()
        )
        active = {str(row[0] or "") for row in rows if row and row[0]}
        for phase in PHASE_ORDER:
            if str(phase) in active:
                return str(phase)
    except Exception:
        if not db.is_active:
            db.rollback()
    return ""


def _finish_work_item_for_terminal_scan(item: Any, scan_status: str | None, reason: str) -> None:
    now = datetime.now()
    item.status = "skipped"
    item.lease_until = None
    item.finished_at = now
    item.updated_at = now
    item.last_error = f"skipped:scan_{str(scan_status or 'terminal').lower()}:{reason}"[:2000]
    result = dict(getattr(item, "result", None) or {})
    result.update({
        "status": "skipped",
        "skipped_reason": item.last_error,
        "finished_at": now.isoformat(),
    })
    item.result = result


def _work_item_tool_is_required(item: Any) -> bool:
    try:
        from app.services.offensive_operator_core import PHASE_CONTRACTS

        phase = PHASE_CONTRACTS.get(str(getattr(item, "phase_id", "") or "")) or {}
        return str(getattr(item, "tool_name", "") or "") in set(phase.get("required_tools") or [])
    except Exception:
        return True


def _terminal_result_error(result: dict[str, Any], raw_status: str, exit_code: Any) -> str | None:
    """Return an explicit terminal reason; failures must never be opaque."""
    detail = str(
        result.get("error")
        or result.get("stderr")
        or result.get("message")
        or ""
    ).strip()
    if detail:
        return detail[:2000]
    status = str(raw_status or "").strip().lower()
    if status in {"failed", "timeout", "skipped"}:
        code = "unknown" if exit_code is None else str(exit_code)
        return f"runner_{status}_without_detail exit_code={code}"
    return None


def _is_recoverable_runner_infra_error(error: str | None) -> bool:
    """Infrastructure loss must retry; it is not a tool/skill failure.

    The Kali runner keeps job state in-process. When the watchdog restarts that
    container, in-flight jobs can surface as failed with
    ``runner_restarted_before_job_finished``. Treating that as a terminal tool
    failure contaminates scan quality and leaves coverage gaps even while the
    work item still has attempts available.
    """
    detail = str(error or "").strip().lower()
    if detail in {
        "runner_restarted_before_job_finished",
        "kali_runner_restarted_before_job_finished",
    }:
        return True
    return (
        "modulenotfounderror" in detail
        or "importerror" in detail
        or "no module named" in detail
        or "pkg_resources" in detail
        or "exit_code=28" in detail
        or "operation timed out" in detail
        or "connection timed out" in detail
    )


def _backend_local_terminal_status(raw_status: str, exit_code: Any, error: str = "") -> str:
    """Map an in-process result without converting preconditions into failures."""
    normalized = str(raw_status or "").strip().lower()
    detail = str(error or "").strip()
    if detail == "source_code_required":
        return "skipped"
    if normalized in {"blocked", "blocked_precondition", "not_applicable"}:
        return "skipped"
    if normalized in {"done", "success", "completed", "partial"} and int(exit_code or 0) == 0:
        return "completed"
    return "failed"


def _singleflight_publish(
    key: str,
    *,
    countdown: int,
    publish: Any,
    ttl_seconds: int | None = None,
) -> bool:
    """Publish at most one future Celery message for a logical operation."""
    token = uuid.uuid4().hex
    redis_client = None
    try:
        from app.services.scan_work_queue import _redis_client

        redis_client = _redis_client()
        ttl = max(90, int(ttl_seconds or 0), int(countdown) + 120)
        if not redis_client.set(key, token, nx=True, ex=ttl):
            return False
    except Exception:
        # Redis is a coordination layer. Keep recovery fail-open if it is down.
        redis_client = None

    try:
        publish(token)
        return True
    except Exception:
        if redis_client is not None:
            try:
                if _redis_value_text(redis_client.get(key) or "") == token:
                    redis_client.delete(key)
            except Exception:
                pass
        raise


def _redis_value_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _singleflight_claim(key: str, token: str | None) -> bool:
    """Claim the exact pending token carried by a scheduled message."""
    if not token:
        return True
    try:
        from app.services.scan_work_queue import _redis_client

        redis_client = _redis_client()
        current = redis_client.get(key)
        if current is None:
            # Redis may have restarted or the coordination key may have expired
            # after the broker accepted the message.  Fail open only once per
            # short guard window; otherwise a backlog of old tokened messages
            # can recreate the same poll storm single-flight was meant to avoid.
            return _legacy_delivery_allowed(f"{key}:missing_token_guard", ttl=10)
        if _redis_value_text(current) != str(token):
            return False
        redis_client.delete(key)
        return True
    except Exception:
        return True


def _legacy_delivery_allowed(key: str, ttl: int = 5) -> bool:
    """Rate-limit tokenless messages created before single-flight deployment."""
    try:
        from app.services.scan_work_queue import _redis_client

        return bool(_redis_client().set(key, uuid.uuid4().hex, nx=True, ex=max(1, ttl)))
    except Exception:
        return True


def _schedule_scan_postprocessor(
    scan_id: int,
    item_id: int,
    kind: str,
    target: str,
    *,
    queue: str,
    countdown: int = 1,
    db: Session | None = None,
) -> bool:
    if db is not None:
        from app.services.scan_state import get_postprocessor_ledger

        current = get_postprocessor_ledger(db, scan_id)
        current_status = str((current.get(f"{kind}:{target}") or {}).get("status") or "")
        if current_status in {"completed", "skipped"}:
            return False
        _set_scan_postprocessor_status(
            db, scan_id, kind, target, "pending", item_id=item_id
        )
        db.commit()
    key = f"scan_postprocessor_pending:{int(scan_id)}:{kind}:{target}"
    try:
        return _singleflight_publish(
            key,
            countdown=countdown,
            ttl_seconds=3600,
            publish=lambda token: run_scan_postprocessor.apply_async(
                args=[int(scan_id), int(item_id), str(kind), str(target)],
                kwargs={"_postprocess_token": token},
                queue=queue,
                countdown=countdown,
            ),
        )
    except Exception as exc:
        if db is not None:
            _set_scan_postprocessor_status(
                db, scan_id, kind, target, "failed", item_id=item_id, error=f"publish_failed:{exc!s}"
            )
            db.commit()
        raise


def _run_surface_expansion_postprocessor(db: Session, job: ScanJob, item: Any) -> dict[str, Any]:
    """Process crawler/fuzzer discoveries outside the poll critical path.

    The work-item poller must release the runner result quickly.  Surface
    expansion can normalize hundreds of URLs, enqueue fresh work and run
    scan-wide probes; keeping that inline held DB transactions open while other
    workers tried to advance the same scan.
    """
    from app.services.cross_target_propagator import (
        propagate_credential_findings,
        propagate_certificate_sans,
    )

    full_result = dict(item.result or {})
    tool_lower = str(item.tool_name or "").lower()
    execution_context = str(getattr(item, "execution_context", "external") or "external")
    summary: dict[str, Any] = {
        "tool": item.tool_name,
        "phase_id": item.phase_id,
        "execution_context": execution_context,
    }

    def _release_processor_transaction(checkpoint: Any) -> Any:
        checkpoint_id = getattr(checkpoint, "id", None)
        try:
            db.commit()
            db.refresh(job)
            db.commit()
        except Exception:
            db.rollback()
            raise
        if checkpoint_id is None:
            return checkpoint
        try:
            from app.models.models import ProcessorCheckpoint

            return db.query(ProcessorCheckpoint).filter(ProcessorCheckpoint.id == checkpoint_id).first() or checkpoint
        except Exception:
            return checkpoint

    # Credenciais: gitleaks/trufflehog → credential stuffing em outros targets.
    # Savepoint por frente: um UniqueViolation num seed derivado (item duplicado
    # por constraint scan/phase/tool/target) só reverte aquele insert — não
    # envenena a sessão inteira do postprocessor nem deixa o item pai preso
    # em 'submitted' (scan #13: 18h parado por essa poison transaction).
    if tool_lower in {"gitleaks", "trufflehog", "git-dumper", "h8mail"}:
        _nested = getattr(db, "begin_nested", None)
        with (_nested() if callable(_nested) else __import__("contextlib").nullcontext()):
            propagate_credential_findings(db, job.id, item.target, item.tool_name, full_result)
        summary["credentials_propagated"] = True

    # Certificado: extrai SANs → novos subdomínios in-scope.
    if tool_lower in {"sslscan", "testssl"}:
        _nested = getattr(db, "begin_nested", None)
        with (_nested() if callable(_nested) else __import__("contextlib").nullcontext()):
            propagate_certificate_sans(db, job.id, item.target, item.tool_name, full_result, job)
        summary["certificate_sans_propagated"] = True

    # Frente E: crawl/fuzz → inventário → reinjeção de novos endpoints in-scope.
    if tool_lower in {
        "ffuf", "ffuf-content", "ffuf-params", "ffuf-values", "ffuf-post",
        "feroxbuster", "gobuster", "dirsearch", "katana", "gospider",
        "hakrawler", "gau", "waybackurls", "linkfinder", "paramspider",
    } and item.target:
        from app.services.endpoint_discovery import expand_attack_surface

        surface_meta = dict(item.item_metadata or {})
        surface_base = item.target
        if _is_work_item_batch_target(item.target):
            surface_base = str((surface_meta.get("batch_targets") or [job.target_query])[0])
        summary["surface_expansion"] = None
        # Fecha a transação aberta antes do trecho pesado de rede (fetch de
        # páginas): o idle_transaction_reaper matava a conexão no meio do
        # expansion e o postprocessor morria com 'Can't operate on closed'
        # (scan #22). O retry em sessão fresca continua como backstop.
        try:
            db.commit()
        except Exception:
            db.rollback()
        _nested = getattr(db, "begin_nested", None)
        _ctx = _nested() if callable(_nested) else __import__("contextlib").nullcontext()
        with _ctx:
            summary["surface_expansion"] = expand_attack_surface(
                db,
                job.id,
                surface_base,
                item.tool_name,
                full_result,
                job,
                execution_context=execution_context,
            )
        # Make any state_data endpoint updates visible to downstream processors.
        try:
            db.commit()
            db.refresh(job)
        except Exception:
            db.rollback()
            raise
        try:
            from app.services.surface_reanalysis_orchestrator import run_surface_reanalysis

            summary["surface_reanalysis"] = run_surface_reanalysis(
                db,
                job,
                trigger=f"surface_expansion:{tool_lower}",
                execution_context=execution_context,
                source_item_id=int(item.id),
                expansion_summary=dict(summary.get("surface_expansion") or {}),
                drain_batch_size=80,
            )
            db.commit()
        except Exception:
            db.rollback()
            raise

    # Análise estática de JS (endpoints/params/sinks/segredos).
    if item.phase_id in ("P03", "P08", "P09") and item.status == "completed":
        state_j = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_j, checkpoint_j, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="js-analysis", processor_version="v2-auth-context",
        )
        if run_j and (state_j.get("discovered_endpoints") or state_j.get("internal_discovered_endpoints")):
            from app.services.js_analyzer import run_js_analysis_for_scan

            checkpoint_j = _release_processor_transaction(checkpoint_j)
            js_result = run_js_analysis_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_j, js_result)
            summary["js_analysis"] = js_result

    # Scan-wide hypothesis generation and coverage refresh are coalesced.
    if item.phase_id in ("P03", "P08", "P09", "P10", "P12", "P13", "P16", "P17") and item.status == "completed":
        _schedule_pentest_inventory_refresh(
            job.id,
            mode=("scheduled" if str(getattr(job, "mode", "") or "").lower() == "scheduled" else "unit"),
            countdown=2,
        )
        summary["inventory_refresh_scheduled"] = True

    # Excessive Data Exposure / Mass Assignment (API).
    if item.phase_id in ("P09", "P16") and item.status == "completed":
        state_a = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_a, checkpoint_a, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="api-probe", processor_version="v2-auth-context",
        )
        if run_a and (state_a.get("discovered_endpoints") or state_a.get("internal_discovered_endpoints")):
            from app.services.api_probe import run_api_probe_for_scan

            checkpoint_a = _release_processor_transaction(checkpoint_a)
            api_result = run_api_probe_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_a, api_result)
            summary["api_probe"] = api_result

    # Lógica de negócio.
    if item.phase_id in ("P09", "P16", "P10") and item.status == "completed":
        state_bl = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_bl, checkpoint_bl, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="business-logic", processor_version="v2-auth-context",
        )
        if run_bl and (state_bl.get("discovered_endpoints") or state_bl.get("internal_discovered_endpoints")):
            from app.services.business_logic_probe import run_business_logic_for_scan

            checkpoint_bl = _release_processor_transaction(checkpoint_bl)
            bl_result = run_business_logic_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_bl, bl_result)
            summary["business_logic_probe"] = bl_result

    # SQLi profunda: prova de mapeamento de schema via SQLMap no Kali (guiada
    # pelo skill book consolidado — engine primária), com fallback para o probe
    # python (bypass de login + UNION + schema + own-row) quando o runner não
    # confirma. O finding sqli_schema_mapped alimenta a tag
    # database_schema_mapped da cadeia SQL Injection → Database Exfiltration.
    if item.phase_id in ("P10", "P16") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_sd, checkpoint_sd, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="sqli-deep-probe", processor_version="v1",
        )
        if run_sd:
            from app.services.sqli_exfiltration_proof import run_sqli_exfiltration_proof_for_scan

            checkpoint_sd = _release_processor_transaction(checkpoint_sd)
            sd_result = run_sqli_exfiltration_proof_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_sd, sd_result)
            summary["sqli_deep_probe"] = sd_result

    # Execução guiada pelos skill books: para cada família cuja fase PRIMÁRIA
    # é esta, o PLAYBOOK do livro (validators + prova + evidence bar, seed +
    # ranking H1) dirige a execução no Kali — nada de estratégia hardcoded.
    # Famílias com engine/probe dedicado ficam fora (bloco próprio cuida).
    if item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint
        from app.services.family_test_runner import run_family_guided_test
        from app.services.test_families import families_for_phase

        _dedicated_probe_families = {
            "sqli", "nosql_injection", "jwt_oauth", "weak_encoding", "bola_bfla",
            "business_logic", "http_request_smuggling", "user_enum",
            "type_juggling", "websocket", "prototype_pollution", "recon",
        }
        for fam in families_for_phase(item.phase_id, primary_only=True):
            family_id = str(fam.get("id") or "")
            if not family_id or family_id in _dedicated_probe_families:
                continue
            run_fg, checkpoint_fg, _ = processor_should_run(
                db, job, execution_context=execution_context,
                processor_name=f"family-guided:{family_id}", processor_version="v1",
            )
            if not run_fg:
                continue
            checkpoint_fg = _release_processor_transaction(checkpoint_fg)
            fg_result = run_family_guided_test(db, job, family_id, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_fg, fg_result)
            if not fg_result.get("skipped"):
                summary[f"family_guided_{family_id}"] = fg_result

    # NoSQL injection.
    if item.phase_id in ("P09", "P16", "P10") and item.status == "completed":
        state_n = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_n, checkpoint_n, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="nosql-probe", processor_version="v2-context-auth",
        )
        has_nosql_surface = bool(state_n.get("discovered_endpoints") or (
            execution_context == "internal" and state_n.get("internal_discovered_endpoints")
        ))
        if run_n and has_nosql_surface:
            from app.services.nosql_probe import run_nosql_for_scan

            checkpoint_n = _release_processor_transaction(checkpoint_n)
            nosql_result = run_nosql_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_n, nosql_result)
            summary["nosql_probe"] = nosql_result

    # JWT depth: forja de token (alg=none, tamper, confusão RS256→HS256,
    # segredo fraco) contra endpoint protegido. Depende de uma sessão JWT
    # válida (identity_provisioning/auth_config) — sem ela retorna skipped.
    if item.phase_id in ("P08", "P14") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_jwt, checkpoint_jwt, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="jwt-depth-probe", processor_version="v1",
        )
        if run_jwt:
            from app.services.jwt_depth_probe import run_jwt_depth_for_scan

            checkpoint_jwt = _release_processor_transaction(checkpoint_jwt)
            jwt_result = run_jwt_depth_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_jwt, jwt_result)
            summary["jwt_depth_probe"] = jwt_result

    # Win conditions: missões orientadas a objetivo nos fluxos centrais
    # (login sem credencial, conta admin criada+logada, IDOR cruzado A→B,
    # pedido com total zerado). Roda tarde (P14/P18) para adjudicar as provas
    # já produzidas e operar com as sessões provisionadas.
    if item.phase_id in ("P14", "P18") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_wc, checkpoint_wc, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="win-conditions-probe", processor_version="v1",
        )
        if run_wc:
            from app.services.win_conditions_probe import run_win_conditions_for_scan

            checkpoint_wc = _release_processor_transaction(checkpoint_wc)
            wc_result = run_win_conditions_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_wc, wc_result)
            summary["win_conditions_probe"] = wc_result

    # Máquina de estados: replay/skip/race sobre o tráfego observado
    # (ObservedRequest como roteiro de ataque, não só inventário).
    if item.phase_id in ("P14", "P18") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_sm, checkpoint_sm, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="state-machine-probe", processor_version="v1",
        )
        if run_sm:
            from app.services.state_machine_probe import run_state_machine_for_scan

            checkpoint_sm = _release_processor_transaction(checkpoint_sm)
            sm_result = run_state_machine_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_sm, sm_result)
            summary["state_machine_probe"] = sm_result

    # Síntese de cadeias: cada attack path "proven" (todos os elos confirmados
    # COM evidência) vira um finding composto com a prova hop a hop — o P20
    # deixa de emitir só achados isolados por severidade.
    if item.phase_id in ("P17", "P20") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_ac, checkpoint_ac, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="attack-chain-synthesis", processor_version="v1",
        )
        if run_ac:
            from app.services.attack_chain_synthesis import run_attack_chain_synthesis_for_scan

            checkpoint_ac = _release_processor_transaction(checkpoint_ac)
            ac_result = run_attack_chain_synthesis_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_ac, ac_result)
            summary["attack_chain_synthesis"] = ac_result

    # DOM XSS source→sink: consolida as hipóteses do js_analyzer (sink + fonte
    # controlável) e valida a execução no browser headless via kali.
    if item.phase_id in ("P12", "P17") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_dx, checkpoint_dx, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="dom-xss-probe", processor_version="v1",
        )
        if run_dx:
            from app.services.dom_xss_probe import run_dom_xss_for_scan

            checkpoint_dx = _release_processor_transaction(checkpoint_dx)
            dx_result = run_dom_xss_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_dx, dx_result)
            summary["dom_xss_probe"] = dx_result

    # Type juggling em campos de autenticação.
    if item.phase_id in ("P10", "P14", "P16") and item.status == "completed":
        state_tj = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_tj, checkpoint_tj, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="type-juggling-probe", processor_version="v1",
        )
        if run_tj and state_tj.get("discovered_parameterized_requests"):
            from app.services.type_juggling_probe import run_type_juggling_for_scan

            checkpoint_tj = _release_processor_transaction(checkpoint_tj)
            tj_result = run_type_juggling_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_tj, tj_result)
            summary["type_juggling_probe"] = tj_result

    # Enumeração de usuários (login/registro/recuperação).
    if item.phase_id in ("P07", "P14", "P16") and item.status == "completed":
        state_ue = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_ue, checkpoint_ue, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="user-enum-probe", processor_version="v1",
        )
        if run_ue and state_ue.get("discovered_parameterized_requests"):
            from app.services.user_enum_probe import run_user_enum_for_scan

            checkpoint_ue = _release_processor_transaction(checkpoint_ue)
            ue_result = run_user_enum_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_ue, ue_result)
            summary["user_enum_probe"] = ue_result

    # Prototype pollution em endpoints JSON.
    if item.phase_id in ("P08", "P12") and item.status == "completed":
        state_pp = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_pp, checkpoint_pp, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="prototype-pollution-probe", processor_version="v1",
        )
        if run_pp and (state_pp.get("discovered_endpoints") or state_pp.get("internal_discovered_endpoints")):
            from app.services.prototype_pollution_probe import run_prototype_pollution_for_scan

            checkpoint_pp = _release_processor_transaction(checkpoint_pp)
            pp_result = run_prototype_pollution_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_pp, pp_result)
            summary["prototype_pollution_probe"] = pp_result

    # WebSocket (origem, CSWSH, auth de mensagens).
    if item.phase_id in ("P08", "P16") and item.status == "completed":
        state_ws = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_ws, checkpoint_ws, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="websocket-probe", processor_version="v1",
        )
        if run_ws and (state_ws.get("discovered_endpoints") or state_ws.get("internal_discovered_endpoints")):
            from app.services.websocket_probe import run_websocket_for_scan

            checkpoint_ws = _release_processor_transaction(checkpoint_ws)
            ws_result = run_websocket_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_ws, ws_result)
            summary["websocket_probe"] = ws_result

    # HTTP request smuggling (CL.TE/TE.CL timing diferencial).
    if item.phase_id in ("P05", "P12", "P16") and item.status == "completed":
        state_sm = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_sm, checkpoint_sm, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="smuggling-probe", processor_version="v1",
        )
        if run_sm and state_sm.get("discovered_urls"):
            from app.services.smuggling_probe import run_smuggling_for_scan

            checkpoint_sm = _release_processor_transaction(checkpoint_sm)
            sm_result = run_smuggling_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_sm, sm_result)
            summary["smuggling_probe"] = sm_result

    # Revalidação anti-FP: 200 de content discovery que é página de bloqueio de WAF.
    if item.phase_id in ("P04", "P05") and item.status == "completed":
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_waf, checkpoint_waf, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="waf-block-revalidation", processor_version="v1",
        )
        if run_waf:
            from app.services.waf_block_detector import revalidate_scan_content_discovery

            checkpoint_waf = _release_processor_transaction(checkpoint_waf)
            waf_result = revalidate_scan_content_discovery(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_waf, waf_result)
            summary["waf_block_revalidation"] = waf_result

    # BOLA/BFLA autenticado: somente G1/internal.
    if item.phase_id in ("P16", "P19", "P09") and item.status == "completed":
        state_b = dict(job.state_data or {})
        from app.services.auth_session_manager import has_any_valid_session
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_b, checkpoint_b, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="bola-bfla", processor_version="v2-context-controls",
        )
        if execution_context == "internal" and run_b and (has_any_valid_session(db, job) or state_b.get("auth_config")):
            from app.services.bola_probe import run_bola_for_scan

            checkpoint_b = _release_processor_transaction(checkpoint_b)
            bola_result = run_bola_for_scan(db, job)
            complete_processor_checkpoint(db, checkpoint_b, bola_result)
            summary["bola_probe"] = bola_result

    # Exploração ativa genérica, se autorizada.
    if item.phase_id in ("P16", "P19", "P09", "P10") and item.status == "completed":
        state_ae = dict(job.state_data or {})
        from app.services.execution_context_service import processor_should_run, complete_processor_checkpoint

        run_ae, checkpoint_ae, _ = processor_should_run(
            db, job, execution_context=execution_context,
            processor_name="active-app-pentest", processor_version="v2-context-auth",
        )
        if state_ae.get("active_exploit_authorized") and run_ae:
            from app.services.app_pentest import run_app_pentest_for_scan

            checkpoint_ae = _release_processor_transaction(checkpoint_ae)
            app_result = run_app_pentest_for_scan(db, job, execution_context=execution_context)
            complete_processor_checkpoint(db, checkpoint_ae, app_result)
            summary["app_pentest"] = app_result

    # Sondagem adaptativa de erro verboso.
    if item.phase_id in ("P03", "P16", "P19", "P09", "P10") and item.status == "completed":
        state_ap = dict(job.state_data or {})
        if state_ap.get("active_exploit_authorized"):
            try:
                from app.services.adaptive_error_probe import _candidate_endpoints as _ap_candidate_endpoints

                ap_candidates = tuple(sorted(_ap_candidate_endpoints(db, job, item.target)))
            except Exception:
                ap_candidates = ()
            ap_seen_key = f"adaptive_probe_seen_{item.target}"
            ap_fingerprint = "|".join(ap_candidates)
            if ap_candidates and state_ap.get(ap_seen_key) != ap_fingerprint:
                from app.services.adaptive_error_probe import run_adaptive_probe_for_scan

                adaptive_result = run_adaptive_probe_for_scan(db, job, item.target)
                _patch_scan_state(db, job.id, {ap_seen_key: ap_fingerprint})
                summary["adaptive_error_probe"] = adaptive_result

    db.commit()
    return summary


def _reconcile_orphaned_postprocessors(
    db: Session,
    scan_id: int,
    state: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    from app.services.scan_state import get_postprocessor_ledger, put_postprocessor_status

    ledger = get_postprocessor_ledger(db, scan_id, state)
    item_ids = sorted({
        int(row.get("item_id") or 0)
        for row in ledger.values()
        if str((row or {}).get("status") or "") in {"pending", "running"}
        and int((row or {}).get("item_id") or 0) > 0
    })
    if not item_ids:
        return state, 0
    from app.models.models import ScanWorkItem

    terminal_items = {
        int(row[0])
        for row in (
            db.query(ScanWorkItem.id)
            .filter(
                ScanWorkItem.scan_job_id == int(scan_id),
                ScanWorkItem.id.in_(item_ids),
                ScanWorkItem.status.in_(["completed", "failed", "skipped", "timeout", "done"]),
            )
            .all()
        )
    }
    if not terminal_items:
        return state, 0
    updates = 0
    now_iso = datetime.now().isoformat()
    done_mirror: dict[str, Any] = {}
    for key, entry in list(ledger.items()):
        row = dict(entry or {})
        if str(row.get("status") or "") not in {"pending", "running"}:
            continue
        item_id = int(row.get("item_id") or 0)
        if item_id not in terminal_items:
            continue
        kind, _, target = str(key).partition(":")
        put_postprocessor_status(
            db, scan_id, kind, target, "skipped",
            item_id=item_id, error="source_item_terminal_without_postprocessor", done=True,
        )
        row["status"] = "skipped"
        row["error"] = "source_item_terminal_without_postprocessor"
        row["updated_at"] = now_iso
        ledger[key] = row
        done_mirror[f"postprocessor_done:{key}"] = True
        state[f"postprocessor_done:{key}"] = True
        updates += 1
    if updates:
        state["postprocessor_ledger"] = ledger
        state["postprocessor_ledger_reconciled_at"] = now_iso
        # Espelho legado no state_data via patch sob lock com retry (M6) — os
        # shards já são a fonte autoritativa; o espelho serve leitores antigos.
        _patch_scan_state(db, scan_id, {
            "postprocessor_ledger": ledger,
            "postprocessor_ledger_reconciled_at": now_iso,
            **done_mirror,
        })
        db.add(ScanLog(
            scan_job_id=int(scan_id),
            source="postprocessor",
            level="WARNING",
            message=f"postprocessor_orphaned_ledger_reconciled updates={updates} source=terminal_work_items",
        ))
        db.flush()
    return state, updates


def _scan_postprocessors_pending(
    scan_id: int, state: dict[str, Any] | None = None, db: Session | None = None
) -> bool:
    if db is not None:
        # M6: o ledger fresco vive em shards; o state_data é apenas o espelho
        # legado (scans antigos). O shard sobrepõe o legado.
        from app.services.scan_state import get_postprocessor_ledger

        ledger = get_postprocessor_ledger(db, scan_id, state)
    else:
        ledger = dict((state or {}).get("postprocessor_ledger") or {})
    now = datetime.now()
    saw_durable_ledger = bool(ledger)
    for entry in ledger.values():
        row = dict(entry or {})
        if str(row.get("status") or "") not in {"pending", "running"}:
            continue
        try:
            updated = datetime.fromisoformat(str(row.get("updated_at") or "").replace("Z", "+00:00")).replace(tzinfo=None)
            if (now - updated).total_seconds() > 3600:
                continue
        except (TypeError, ValueError):
            pass
        return True
    if saw_durable_ledger:
        # Redis keys are best-effort single-flight coordination.  They may
        # legitimately outlive a completed task if a worker retries around the
        # claim/delete boundary; once the durable DB ledger is terminal, a stale
        # Redis key must not hold the scan completion barrier.
        return False
    try:
        from app.services.scan_work_queue import _redis_client

        redis_client = _redis_client()
        patterns = (
            f"scan_postprocessor_pending:{int(scan_id)}:*",
            f"scan_postprocessor_running:{int(scan_id)}:*",
        )
        return any(next(redis_client.scan_iter(match=pattern), None) is not None for pattern in patterns)
    except Exception:
        return False


def _schedule_scan_work_dispatch(
    scan_id: int,
    limit: int | None = None,
    *,
    countdown: int = 0,
) -> bool:
    key = f"dispatch_pending:{int(scan_id)}"
    return _singleflight_publish(
        key,
        countdown=countdown,
        publish=lambda token: dispatch_scan_work_items.apply_async(
            args=[int(scan_id), limit],
            kwargs={"_dispatch_token": token},
            countdown=countdown,
        ),
    )


def _schedule_work_item_poll(item_id: int, *, countdown: int) -> bool:
    key = f"poll_pending:{int(item_id)}"
    return _singleflight_publish(
        key,
        countdown=countdown,
        publish=lambda token: poll_scan_work_item.apply_async(
            args=[int(item_id)],
            kwargs={"_poll_token": token},
            countdown=countdown,
            queue=SCAN_POLL_QUEUE,
        ),
    )


def _terminalize_from_runner(db: Any, item: Any, kali_job_id: str, now: Any) -> bool:
    """Última linha de defesa: busca o resultado direto no kali_runner e
    terminaliza o item, sem depender do poll/postprocess (que pode estar em
    loop de falha). True se terminalizou."""
    from datetime import datetime, timedelta

    import httpx

    from app.core.config import settings

    url = f"{str(getattr(settings, 'kali_runner_url', '') or 'http://kali_runner:8088').rstrip('/')}/jobs/{kali_job_id}/result?stdout_cap=12000"
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(url)
            resp.raise_for_status()
            data = resp.json() or {}
    except Exception as exc:
        item.status = "failed"
        item.last_error = f"terminalize_fetch_failed:{type(exc).__name__}"
        item.finished_at = datetime.now()
        return True

    runner_status = str(data.get("status") or "")
    stdout = data.get("stdout")
    if stdout is None and isinstance(data, dict):
        stdout = data.get("result", {}).get("stdout") if isinstance(data.get("result"), dict) else None
    result_state = dict(item.result or {})
    result_state.update({
        "status": "executed",
        "return_code": data.get("return_code"),
        "stdout": stdout or "",
        "stderr": data.get("stderr") or "",
        "terminalized_by": "stale_rehydration_circuit_breaker",
        "kali_job_id": kali_job_id,
    })
    item.result = result_state
    if runner_status in {"done", "failed", "timeout"} or data.get("return_code") is not None:
        item.status = "completed" if str(data.get("return_code")) == "0" else "failed"
        item.last_error = None if item.status == "completed" else f"runner_{runner_status or 'rc'}"
    else:
        item.status = "failed"
        item.last_error = "runner_job_unresolvable"
    item.finished_at = datetime.now()
    item.lease_until = now + timedelta(seconds=60)
    db.add(item)
    try:
        from app.models.models import ScanLog
        db.add(ScanLog(
            scan_job_id=int(item.scan_job_id),
            source="work-queue",
            level="WARNING",
            message=(
                f"stale_circuit_breaker item={item.id} kali_job={kali_job_id} "
                f"→ {item.status} (reidratações sem progresso; resultado recuperado direto do runner)"
            )[:400],
        ))
    except Exception:
        pass
    return True


def _rehydrate_stale_work_item_pollers(
    db: Session,
    scan_id: int,
    *,
    stale_after_seconds: int = 45,
    limit: int = 200,
    source: str = "dispatcher",
) -> dict[str, int]:
    """Recreate volatile poll Celery messages from durable submitted work items.

    The Kali/MCP job id lives in scan_work_items.result.  The follow-up Celery
    poll task is intentionally volatile; worker restarts or saturated one-thread
    queues can lose/delay that message while the runner job keeps progressing.
    Without this repair loop the scan can wait forever on submitted rows even
    after the runner job has reached a terminal state.
    """
    from datetime import datetime, timedelta
    from app.models.models import ScanLog, ScanWorkItem

    now = datetime.now()
    cutoff = now - timedelta(seconds=max(10, int(stale_after_seconds)))
    scheduled = 0
    missing_job_id = 0
    lease_extended = 0
    stale_items = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == int(scan_id),
            ScanWorkItem.status == "submitted",
            ScanWorkItem.updated_at < cutoff,
        )
        .order_by(ScanWorkItem.updated_at.asc(), ScanWorkItem.id.asc())
        .limit(max(1, int(limit)))
        .all()
    )
    for item in stale_items:
        result_state = dict(item.result or {})
        kali_job_id = str(result_state.get("kali_job_id") or result_state.get("dispatch_task_id") or "")
        # Circuit-breaker de terminalização: se o item já foi reidratado várias
        # vezes sem sair de 'submitted' (loop de falha determinística no
        # poll/postprocess — ex.: UniqueViolation no seed, scan #13: 18h preso),
        # o próprio reidratador busca o resultado no runner e terminaliza.
        # Sem isso, qualquer veneno repetido no caminho de conclusão = travamento
        # infinito, independente de quantos reidratações aconteçam.
        meta = dict(getattr(item, "item_metadata", None) or {})
        rh_count = int(meta.get("poll_rehydration_count") or 0) + 1
        meta["poll_rehydration_count"] = rh_count
        try:
            item.item_metadata = meta
        except Exception:
            pass
        if rh_count >= 8 and kali_job_id:
            _terminalize_from_runner(db, item, kali_job_id, now)
            continue
        if not kali_job_id:
            item.status = "retry" if int(item.attempts or 0) < int(item.max_attempts or 1) else "failed"
            item.last_error = "missing_kali_job_id_rehydration"
            item.lease_until = now + timedelta(seconds=120) if item.status == "retry" else None
            item.finished_at = now if item.status == "failed" else None
            missing_job_id += 1
            continue
        # Give the rehydrated poller a small grace window so the watchdog does
        # not fail a submitted item in the same cycle before the poll can fetch
        # the terminal runner result and persist evidence.
        grace_until = now + timedelta(seconds=180)
        if item.lease_until is None or item.lease_until < grace_until:
            item.lease_until = grace_until
            lease_extended += 1
        if _schedule_work_item_poll(int(item.id), countdown=1):
            scheduled += 1
    if scheduled or missing_job_id or lease_extended:
        db.add(ScanLog(
            scan_job_id=int(scan_id),
            source="work-queue",
            level="INFO",
            message=(
                f"poller_rehydration source={source} scheduled={scheduled} "
                f"lease_extended={lease_extended} missing_job_id={missing_job_id}"
            ),
        ))
    return {
        "scheduled": scheduled,
        "lease_extended": lease_extended,
        "missing_job_id": missing_job_id,
    }


def _work_item_execution_queue(item, mode: str = "unit") -> str:
    tool = str(getattr(item, "tool_name", "") or "").strip().lower()
    if tool == "api-skill-top20":
        return SCAN_PARALLEL_QUEUE
    from app.workers.worker_groups import phase_queue

    _phase_id = str(getattr(item, "phase_id", "") or "")
    # P21 (wires de validação/adjudicação) executam na fila paralela: a fila
    # de reporting teve o consumidor externo corrompido após o blip do Postgres
    # (scan #7: 8 itens dispatched fantasma; heartbeat publicado externamente
    # não executa, embora postprocessors do próprio worker rodem). scan.parallel
    # tem worker dedicado e está saudável (milhares de execuções neste scan).
    if _phase_id == "P21":
        return SCAN_PARALLEL_QUEUE
    return phase_queue(_phase_id, mode=mode) if _phase_id else SCAN_PARALLEL_QUEUE


def _rehydrate_orphaned_dispatched_work_items(
    db: Session,
    scan_id: int,
    *,
    stale_after_seconds: int = 90,
    limit: int = 50,
    source: str = "dispatcher",
) -> dict[str, int]:
    """Re-publish dispatched rows whose volatile Celery message disappeared.

    ``dispatched`` is durable DB state created before the Celery message reaches
    a worker.  A restart in that tiny window leaves no active/reserved task and
    no ``work_item_execute_lock`` because ``execute_scan_work_item`` never ran.
    Waiting for the long DB lease makes G1/G0 handoff look stalled.  Re-publish
    stale dispatched rows; the Redis execution lock in ``execute_scan_work_item``
    remains the single-flight guard if a delayed duplicate eventually appears.
    """
    from datetime import datetime, timedelta
    from app.models.models import ScanLog, ScanWorkItem
    from app.services.scan_work_queue import _redis_client

    now = datetime.now()
    cutoff = now - timedelta(seconds=max(30, int(stale_after_seconds)))
    redis_client = None
    try:
        redis_client = _redis_client()
    except Exception:
        redis_client = None

    candidates = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == int(scan_id),
            ScanWorkItem.status == "dispatched",
            ScanWorkItem.updated_at < cutoff,
        )
        .order_by(ScanWorkItem.updated_at.asc(), ScanWorkItem.id.asc())
        .limit(max(1, int(limit)))
        .all()
    )
    scheduled = 0
    lock_held = 0
    lease_extended = 0
    mode = "scheduled"
    try:
        from app.models.models import ScanJob

        job_mode = (
            db.query(ScanJob.mode)
            .filter(ScanJob.id == int(scan_id))
            .scalar()
        )
        mode = "scheduled" if str(job_mode or "").lower() == "scheduled" else "unit"
    except Exception:
        mode = "unit"

    for item in candidates:
        # Circuit-breaker: dispatched re-publicado N vezes sem o execute pegar
        # (fila de destino com consumidor morto, lock fantasma etc.) → não
        # re-publica mais; devolve para a fila como 'queued' (dispacher retenta
        # por outro caminho) ou failed após mais ciclos. Evita loop infinito de
        # republish (padrão que travou scans #6/#7 por horas).
        _meta = dict(getattr(item, "item_metadata", None) or {})
        _rd = int(_meta.get("dispatch_rehydration_count") or 0) + 1
        _meta["dispatch_rehydration_count"] = _rd
        try:
            item.item_metadata = _meta
        except Exception:
            pass
        if _rd >= 10:
            item.status = "failed"
            item.last_error = "dispatch_rehydration_exhausted:execute_never_picked_up"
            item.finished_at = now
            item.lease_until = None
            db.add(item)
            db.add(ScanLog(
                scan_job_id=int(scan_id),
                source="work-queue",
                level="WARNING",
                message=(
                    f"dispatch_circuit_breaker item={item.id} tool={item.tool_name} "
                    f"→ failed após {_rd} re-publicações sem execução"
                )[:400],
            ))
            continue
        if redis_client is not None:
            try:
                if redis_client.get(f"work_item_execute_lock:{int(item.id)}"):
                    lock_held += 1
                    continue
            except Exception:
                pass
        queue = _work_item_execution_queue(item, mode)
        execute_scan_work_item.apply_async(args=[int(item.id)], queue=queue)
        scheduled += 1
        grace_until = now + timedelta(seconds=max(300, int(stale_after_seconds) * 2))
        if item.lease_until is None or item.lease_until < grace_until:
            item.lease_until = grace_until
            lease_extended += 1
        item.updated_at = now

    if scheduled or lock_held or lease_extended:
        db.add(ScanLog(
            scan_job_id=int(scan_id),
            source="work-queue",
            level="INFO",
            message=(
                f"dispatched_rehydration source={source} scheduled={scheduled} "
                f"lease_extended={lease_extended} lock_held={lock_held}"
            ),
        ))
    return {"scheduled": scheduled, "lease_extended": lease_extended, "lock_held": lock_held}


def _schedule_pentest_inventory_refresh(
    scan_id: int,
    *,
    mode: str = "unit",
    countdown: int = 2,
) -> bool:
    from app.workers.worker_groups import phase_queue

    key = f"pentest_inventory_pending:{int(scan_id)}"
    cooldown_key = f"pentest_inventory_cooldown:{int(scan_id)}"
    try:
        from app.services.scan_work_queue import _redis_client

        if _redis_client().get(cooldown_key):
            return False
    except Exception:
        pass
    queue = phase_queue("P21", mode="scheduled" if mode == "scheduled" else "unit")
    return _singleflight_publish(
        key,
        countdown=countdown,
        ttl_seconds=900,
        publish=lambda token: refresh_pentest_inventory.apply_async(
            args=[int(scan_id)],
            kwargs={"_inventory_token": token},
            countdown=countdown,
            queue=queue,
        ),
    )


# ── FAIR pillar mapping (duplicated from risk_service to avoid circular import) ───
_TOOL_FAIR_PILLAR: dict[str, str] = {
    "naabu": "perimeter_resilience", "nmap": "perimeter_resilience",
    "nmap-vulscan": "patching_hygiene",
    "nikto": "patching_hygiene", "wapiti": "patching_hygiene",
    "wafw00f": "perimeter_resilience", "sslscan": "patching_hygiene",
    "shcheck": "patching_hygiene", "curl-headers": "patching_hygiene",
    "theharvester": "osint_exposure",
    "h8mail": "osint_exposure", "shodan-cli": "osint_exposure",
    "subjack": "osint_exposure", "whatweb": "perimeter_resilience",
    "trufflehog": "osint_exposure",
}

_SEV_CVSS_FALLBACK: dict[str, float] = {
    "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5,
}


def _get_or_create_asset(
    db: Session, owner_id: int, domain_or_ip: str, scan_job_id: int,
    port: int | None = None, protocol: str = "http",
) -> Asset:
    """Upsert an Asset row keyed on (owner_id, domain_or_ip, port)."""
    now = datetime.now()
    q = db.query(Asset).filter(
        Asset.owner_id == owner_id,
        Asset.domain_or_ip == domain_or_ip,
    )
    if port is not None:
        q = q.filter(Asset.port == port)
    else:
        q = q.filter(Asset.port.is_(None))
    asset = q.first()
    if asset:
        asset.last_seen = now
        asset.scan_count = (asset.scan_count or 0) + 1
        asset.last_scan_id = scan_job_id
        asset.status = "active"
    else:
        asset = Asset(
            owner_id=owner_id,
            domain_or_ip=domain_or_ip,
            port=port,
            protocol=protocol,
            first_seen=now,
            last_seen=now,
            scan_count=1,
            last_scan_id=scan_job_id,
        )
        db.add(asset)
        db.flush()
    return asset


def _upsert_vulnerability(
    db: Session, asset: Asset, finding: Finding,
    tool: str, cve_id: str | None, cvss: float | None,
    severity: str, title: str,
) -> None:
    """Create or update a Vulnerability row linked to the given asset/finding."""
    import math

    now = datetime.now()
    fair_pillar = _TOOL_FAIR_PILLAR.get(tool, "patching_hygiene")
    cvss_score = cvss or _SEV_CVSS_FALLBACK.get(severity, 5.0)

    existing = db.query(Vulnerability).filter(
        Vulnerability.asset_id == asset.id,
        Vulnerability.tool_source == tool,
        Vulnerability.title == title[:255],
    ).first()

    if existing:
        existing.last_detected = now
        existing.detection_count = (existing.detection_count or 1) + 1
        existing.finding_id = finding.id
        existing.remediated_at = None
        days_open = max(0, (now - existing.first_detected).days)
        existing.age_factor = round(1 + math.log10(days_open + 1), 3)
        existing.ra_score = round(cvss_score * existing.age_factor, 2)
        if cve_id:
            existing.cve_id = cve_id
        if cvss is not None:
            existing.cvss_score = cvss
    else:
        db.add(Vulnerability(
            asset_id=asset.id,
            finding_id=finding.id,
            tool_source=tool[:100],
            cve_id=cve_id,
            severity=severity,
            cvss_score=cvss_score,
            title=title[:255],
            first_detected=now,
            last_detected=now,
            fair_pillar=fair_pillar,
            age_factor=1.0,
            ra_score=round(cvss_score * 1.0, 2),
        ))

def _chunk_targets(targets: list[str], chunk_size: int) -> list[list[str]]:
    return [targets[i:i + chunk_size] for i in range(0, len(targets), chunk_size)]


def _get_scan_retry_policy(db: Session, owner_id: int) -> tuple[bool, int, int]:
    defaults = {
        "scan_retry_enabled": "true",
        "scan_retry_max_attempts": "3",
        "scan_retry_delay_seconds": "10",
    }

    rows = (
        db.query(AppSetting.key, AppSetting.value)
        .filter(
            AppSetting.owner_id == owner_id,
            AppSetting.key.in_(list(defaults.keys())),
        )
        .all()
    )
    values = {k: v for k, v in rows}

    def _as_int(raw: str, default: int, min_v: int, max_v: int) -> int:
        try:
            return max(min_v, min(max_v, int(raw)))
        except Exception:
            return default

    retry_enabled = str(values.get("scan_retry_enabled", defaults["scan_retry_enabled"]).strip()).lower() == "true"
    max_attempts = _as_int(str(values.get("scan_retry_max_attempts", defaults["scan_retry_max_attempts"])), 3, 1, 10)
    delay_seconds = _as_int(str(values.get("scan_retry_delay_seconds", defaults["scan_retry_delay_seconds"])), 10, 5, 3600)

    return retry_enabled, max_attempts, delay_seconds


def _progress_from_state(final_state: dict) -> tuple[int, dict]:
    mission_items = final_state.get("mission_items") or []
    total_steps = max(1, len(mission_items))
    metrics = final_state.get("mission_metrics") or {}
    steps_done = int(metrics.get("steps_done", 0) or 0)
    steps_success = int(metrics.get("steps_success", 0) or 0)
    tools_attempted = int(metrics.get("tools_attempted", 0) or 0)
    tools_success = int(metrics.get("tools_success", 0) or 0)

    step_ratio = min(1.0, steps_done / total_steps)
    quality_ratio = (tools_success / tools_attempted) if tools_attempted > 0 else 0.0
    progress = int(round((step_ratio * 0.85 + quality_ratio * 0.15) * 100))
    return progress, {
        "steps_done": steps_done,
        "steps_success": steps_success,
        "tools_attempted": tools_attempted,
        "tools_success": tools_success,
        "total_steps": total_steps,
    }


def _worker_group_label() -> str:
    """Grupo kill-chain do worker, extraído do node name do celery
    (`-n exploitation@host` → "exploitation"). Vazio se indisponível."""
    try:
        from celery import current_app
        node = ""
        try:
            from celery import current_task
            node = str(getattr(getattr(current_task, "request", None), "hostname", "") or "")
        except Exception:
            node = ""
        node = node or str(getattr(current_app, "oid", "") or "")
        if "@" in node:
            prefix = node.split("@", 1)[0].strip().lower()
            # ignora prefixos genéricos (celery, gen<pid>)
            if prefix and prefix not in {"celery"} and not prefix.startswith("gen"):
                return prefix
    except Exception:
        pass
    return ""


def _touch_worker_heartbeat(
    db: Session,
    *,
    scan_mode: ScanMode,
    status: str,
    scan_id: int | None = None,
    task_name: str | None = None,
) -> WorkerHeartbeat:
    worker_name = os.getenv("WORKER_NAME") or os.getenv("HOSTNAME") or "unknown-worker"
    hb = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.worker_name == worker_name).first()
    if hb is None:
        hb = WorkerHeartbeat(worker_name=worker_name)

    # Item 10: o campo `mode` passa a refletir o GRUPO kill-chain do worker
    # (exploitation/weaponization/delivery/…), derivado do node name do celery
    # (`-n exploitation@%h`), em vez do genérico "unit". Fallback ao scan_mode.
    _group = _worker_group_label() or str(scan_mode)
    hb.mode = _group[:20]
    hb.status = status
    hb.current_scan_id = scan_id
    hb.last_task_name = task_name
    hb.last_seen_at = datetime.now()
    db.add(hb)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        hb = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.worker_name == worker_name).first()
        if hb is None:
            raise
        hb.mode = scan_mode
        hb.status = status
        hb.current_scan_id = scan_id
        hb.last_task_name = task_name
        hb.last_seen_at = datetime.now()
        db.add(hb)
        db.flush()
    return hb


@celery.task(name="worker.heartbeat")
def worker_heartbeat() -> dict[str, Any]:
    """Heartbeat periódico de worker para health-check operacional.

    Backlog item 10: este heartbeat de LIVENESS não pode CLOBBERAR o contexto
    (mode/current_scan_id/status) que a task de scan grava — antes ele resetava
    todo mundo para unit/alive/scan_id=NULL a cada 30s, mascarando qual worker
    está em qual scan e o grupo real. Agora só bumpa o last_seen_at e, se o
    worker estiver de fato ocioso (sem scan), marca 'alive'."""
    db: Session = SessionLocal()
    try:
        worker_name = os.getenv("WORKER_NAME") or os.getenv("HOSTNAME") or "unknown-worker"
        hb = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.worker_name == worker_name).first()
        if hb is None:
            hb = _touch_worker_heartbeat(db, scan_mode="unit", status="alive")
        else:
            hb.last_seen_at = datetime.now()
            # Só rebaixa para 'alive' (idle) quando NÃO há scan em andamento;
            # preserva mode/current_scan_id/status de um worker ativo.
            if not hb.current_scan_id and str(hb.status or "").lower() not in {"running", "busy", "active"}:
                hb.status = "alive"
            db.add(hb)
        db.commit()
        return {
            "ok": True,
            "worker_name": hb.worker_name,
            "status": hb.status,
            "last_seen_at": hb.last_seen_at.isoformat() if hb.last_seen_at else None,
        }
    except Exception as exc:
        db.rollback()
        return {"ok": False, "error": str(exc)}
    finally:
        db.close()


# Executado a cada minuto pelo Celery Beat (já existente)
@celery.task(name="watchdog.tick", queue=PLATFORM_CONTROL_QUEUE)
def watchdog_tick():
    """Watchdog: prevê/auto-recupera 'Up mas travado' (kali wedge, stall de scan)."""
    db: Session = SessionLocal()
    try:
        from app.services.watchdog import run_watchdog
        return run_watchdog(db)
    except Exception as exc:
        import logging as _wlog
        _wlog.getLogger(__name__).error("watchdog_tick failed: %s", exc)
        return {"error": str(exc)}
    finally:
        db.close()


# Executado a cada minuto pelo Celery Beat (ver celery_app.py beat_schedule)
@celery.task(name="exploration.planner.tick", queue=PLATFORM_CONTROL_QUEUE)
def exploration_planner_tick_task():
    """Exploration Layer: agrupa gatilhos, roda o planner, garante o piso duro
    de cobertura, varre intents zumbis e drena a fronteira de execução."""
    db: Session = SessionLocal()
    try:
        from app.services.exploration.loop import exploration_planner_tick
        return exploration_planner_tick(db)
    except Exception as exc:
        import logging as _elog
        _elog.getLogger(__name__).error("exploration_planner_tick failed: %s", exc)
        return {"error": str(exc)}
    finally:
        db.close()


# Executado a cada 10 minutos pelo Celery Beat (ver celery_app.py beat_schedule)
@celery.task(name="auth_session.revalidate", queue=PLATFORM_CONTROL_QUEUE)
def auth_session_revalidate_tick():
    """Re-probes authenticated sessions past their soft TTL for scans still
    running, flipping status to 'expired' when the target now looks
    logged-out — see auth_session_manager.revalidate_expiring_sessions."""
    db: Session = SessionLocal()
    try:
        from app.services.auth_session_manager import revalidate_expiring_sessions
        return revalidate_expiring_sessions(db)
    except Exception as exc:
        import logging as _alog
        _alog.getLogger(__name__).error("auth_session_revalidate_tick failed: %s", exc)
        return {"error": str(exc)}
    finally:
        db.close()


@celery.task(name="hackerone_learning.tick", queue="worker.unit.reporting")
def hackerone_learning_tick():
    """Dispara semanalmente o crawler de aprendizado HackerOne/GitHub.

    Antes, `create_github_hackerone_learning_task` só rodava sob demanda via
    POST /api/management/learning/vulnerabilities/github-crawler. O consumo
    em runtime (supervisor/scan_work_queue/tech_vuln_correlator) já é vivo;
    faltava só agendar a ingestão.

    purge_source=False aqui: o default da task é True (apaga e recria TODAS
    as linhas dessa fonte a cada chamada), o que faria uma rodada semanal
    sem supervisão apagar decisões de accept/reject que um admin já tomou
    na semana anterior. Purga completa continua disponível via o endpoint
    manual — só não é o comportamento automático.
    """
    from app.models.models import User

    db: Session = SessionLocal()
    try:
        admin = db.query(User).filter(User.email == settings.admin_email).first()
        if not admin:
            admin = db.query(User).filter(User.is_admin.is_(True)).order_by(User.id).first()
        if not admin:
            return {"error": "no admin user found to own scheduled learning ingest"}
        return create_github_hackerone_learning_task(admin.id, purge_source=False)
    except Exception as exc:
        import logging as _hlog
        _hlog.getLogger(__name__).error("hackerone_learning_tick failed: %s", exc)
        return {"error": str(exc)}
    finally:
        db.close()


@celery.task(name="tool_health.refresh", queue=PLATFORM_CONTROL_QUEUE)
def refresh_tool_health_snapshot():
    """Keeps tool_health_snapshots fresh so ENFORCE_TOOL_HEALTH_PRECHECK never
    fails-open due to a missing snapshot (see routes_scans.create_scan)."""
    db: Session = SessionLocal()
    try:
        from app.services.tool_health_service import persist_tool_health_snapshot
        matrix = persist_tool_health_snapshot(db, force=True)
        db.commit()
        return {"ready": matrix.get("ready"), "broken_required": matrix.get("broken_required")}
    except Exception as exc:
        db.rollback()
        import logging as _tlog
        _tlog.getLogger(__name__).error("refresh_tool_health_snapshot failed: %s", exc)
        return {"error": str(exc)}
    finally:
        db.close()


@celery.task(name="scheduler.tick", queue=PLATFORM_CONTROL_QUEUE)

def scheduler_tick():
    from zoneinfo import ZoneInfo

    tz = ZoneInfo("America/Sao_Paulo")
    now = datetime.now(tz)

    current_hhmm = now.strftime("%H:%M")
    current_dow = now.strftime("%A").lower()
    current_dom = now.day
    current_hour = now.hour
    current_minute = now.minute

    db: Session = SessionLocal()
    try:
        schedules = db.query(ScheduledScan).filter(ScheduledScan.enabled.is_(True)).all()
        fired = 0

        for sched in schedules:
            run_time = str(sched.run_time or "00:00").strip()
            try:
                run_hour_str, run_minute_str = run_time.split(":", 1)
                run_hour = int(run_hour_str)
                run_minute = int(run_minute_str)
                if not (0 <= run_hour <= 23 and 0 <= run_minute <= 59):
                    continue
            except Exception:
                continue

            # frequência
            freq = (sched.frequency or "daily").lower()

            # horário para frequências diárias/semanais/mensais
            if freq in {"daily", "weekly", "monthly"} and run_time != current_hhmm:
                continue

            # horário para frequências de intervalo (3h/6h/12h)
            if freq in {"every_3_hours", "every_6_hours", "every_12_hours"}:
                interval = {
                    "every_3_hours": 3,
                    "every_6_hours": 6,
                    "every_12_hours": 12,
                }.get(freq, 0)
                if interval <= 0:
                    continue
                # Usa run_time como âncora do minuto e da fase de hora
                if current_minute != run_minute:
                    continue
                if ((current_hour - run_hour) % interval) != 0:
                    continue

            if freq == "weekly" and (sched.day_of_week or "").lower() != current_dow:
                continue

            if freq == "monthly" and sched.day_of_month != current_dom:
                continue

            # idempotência (não rodar 2x no mesmo minuto)
            if sched.last_run_at:
                from zoneinfo import ZoneInfo as _ZI
                slot_start = now.replace(second=0, microsecond=0)
                last_run_local = sched.last_run_at.replace(tzinfo=_ZI("UTC")).astimezone(tz)
                if last_run_local >= slot_start:
                    continue

            # targets
            raw_targets = [
                t.strip()
                for t in sched.targets_text.replace(",", ";").split(";")
                if t.strip()
            ]

            if not raw_targets:
                continue

            target_query = "; ".join(raw_targets)
            authorization_gate = evaluate_scan_authorization(
                db,
                owner_id=sched.owner_id,
                target_query=target_query,
                authorization_code=getattr(sched, "authorization_code", None),
                enforce_public_targets=bool(settings.enforce_scan_authorization_for_public_targets),
            )
            compliance_status = "approved" if authorization_gate.get("approved") else "authorization_required"
            scan_level = normalize_scan_level(getattr(sched, "scan_type", None) or "full")
            profile = scan_profile(scan_level)

            job = ScanJob(
                    owner_id=sched.owner_id,
                    access_group_id=sched.access_group_id,
                    target_query=target_query,
                    authorization_code=authorization_gate.get("authorization_code"),
                    authorization_id=authorization_gate.get("authorization_id"),
                    status="pending" if compliance_status == "approved" else "blocked",
                    mode="scheduled",
                    compliance_status=compliance_status,
                    current_step="Aguardando worker",
                    state_data={
                        "scan_level": scan_level,
                        "scan_profile": profile,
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

            db.add(
                ScanLog(
                    scan_job_id=job.id,
                    source="scheduler",
                    level="INFO",
                    message=(
                        f"Scan agendado disparado automaticamente | "
                        f"schedule_id={sched.id} | freq={freq} | "
                        f"targets={len(raw_targets)} | celery_batch_size={SCHEDULE_TARGETS_PER_SCAN}"
                    ),
                )
            )

            # marca execução
            sched.last_run_at = datetime.now()
            db.add(sched)
            db.commit()

            if compliance_status == "approved":
                # A1 — admissão: agendado NUNCA preempta. Se há vaga dispara; senão
                # fica em espera (queued) e o promotor do watchdog o sobe depois.
                admit_or_defer_scan(job.id, mode="scheduled")

            fired += 1

        return {
            "ok": True,
            "checked": len(schedules),
            "fired": fired,
            "slot": current_hhmm,
        }

    finally:
        db.close()


@celery.task(name="bas_scheduler.tick", queue=PLATFORM_CONTROL_QUEUE)
def bas_scheduler_tick_task():
    from app.services.bas_scheduler import bas_scheduler_tick

    db: Session = SessionLocal()
    try:
        return bas_scheduler_tick(db)
    finally:
        db.close()


@celery.task(name="bas_watchdog.tick", queue=PLATFORM_CONTROL_QUEUE)
def bas_watchdog_tick_task():
    from app.services.bas_scheduler import bas_watchdog_tick

    db: Session = SessionLocal()
    try:
        return bas_watchdog_tick(db)
    finally:
        db.close()


@celery.task(name="bas_scheduler.run_now", queue=PLATFORM_CONTROL_QUEUE)
def bas_scheduler_run_now_task(schedule_id: int, scan_job_id: int, targets: list, target_was_defaulted: bool, skipped: list):
    """Runs the dispatch loop a run-now click started (routes_bas.py already
    created scan_job_id and returned it to the caller) off the request
    thread -- real Kali tools over the BAS tunnel, one technique at a time,
    can take minutes, far past any HTTP timeout. On an unhandled exception,
    marks the shadow ScanJob failed instead of leaving it stuck at "running"
    forever with no explanation (the same silent-stuck-scan failure mode
    already fixed for regular pentest scans)."""
    from app.models.models import BasSchedule, ScanJob
    from app.services.bas_scheduler import execute_schedule_run

    db: Session = SessionLocal()
    try:
        schedule = db.query(BasSchedule).filter(BasSchedule.id == schedule_id).first()
        if not schedule:
            return {"error": "schedule_not_found"}
        try:
            return execute_schedule_run(db, schedule, scan_job_id, targets, target_was_defaulted, skipped)
        except Exception as exc:
            db.rollback()
            shadow = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
            if shadow:
                shadow.status = "failed"
                shadow.current_step = "Erro durante a execução"
                shadow.last_error = str(exc)[:2000]
                db.commit()
            logger.exception("bas_scheduler_run_now_task: schedule=%s scan_job=%s failed", schedule_id, scan_job_id)
            raise
    finally:
        db.close()


# Scheduler separado
# O heartbeat periódico em leque (um por fila de worker) é definido de forma
# ESTÁTICA em celery_app.beat_schedule (_HEARTBEAT_SCHEDULE). on_after_configure
# não era confiável para beat, então não agendamos heartbeat aqui.


def _format_mission_progress(state_data: dict, current_step: str) -> str:
    """
    Formata um resumo visual das missões mostrando quais foram completadas,
    qual está rodando e quais faltam.
    
    Retorna string formatada tipo:
      ✅ 1. Reconhecimento (2m 30s)
      ▶️ 2. Analise de Vulnerabilidade (1m 15s em andamento)
      ⏳ 3. OSINT
    """
    mission_items = state_data.get("mission_items", [
        "1. Reconhecimento",
        "2. OSINT",
        "3. Analise de Vulnerabilidade"
    ])
    mission_index = state_data.get("mission_index", 0)
    node_history = state_data.get("node_history", [])
    activity_metrics = state_data.get("activity_metrics", [])
    
    # Rastreia tempo de início de cada missão pelos logs de atividade
    mission_start_times = {}
    for metric in activity_metrics:
        if isinstance(metric, dict):
            node = metric.get("node", "")
            timestamp = metric.get("timestamp")
            # Identifica qual missão o nó pertence
            for idx, mission_name in enumerate(mission_items):
                mission_base = mission_name.split(". ")[1].lower() if ". " in mission_name else ""
                if mission_base and mission_base in node.lower():
                    if idx not in mission_start_times and timestamp:
                        mission_start_times[idx] = timestamp
                    break
    
    lines = []
    current_time = datetime.now()
    
    for idx, mission_name in enumerate(mission_items):
        if idx < mission_index:
            # Missão já completada
            start_time = mission_start_times.get(idx)
            end_time = mission_start_times.get(idx + 1, current_time)
            
            if start_time and isinstance(start_time, (int, float)):
                duration_sec = int((end_time if isinstance(end_time, (int, float)) else time.time()) - start_time)
                duration_str = f"{duration_sec // 60}m {duration_sec % 60}s"
                lines.append(f"  ✅ {mission_name} ({duration_str})")
            else:
                lines.append(f"  ✅ {mission_name}")
                
        elif idx == mission_index:
            # Missão em execução
            start_time = mission_start_times.get(idx)
            if start_time and isinstance(start_time, (int, float)):
                elapsed_sec = int(time.time() - start_time)
                elapsed_str = f"{elapsed_sec // 60}m {elapsed_sec % 60}s"
                lines.append(f"  ▶️  {mission_name} ({elapsed_str} em andamento)")
            else:
                lines.append(f"  ▶️  {mission_name} (iniciando...)")
            lines.append(f"     └─ Etapa: {current_step}")
            
        else:
            # Missão ainda não iniciada
            lines.append(f"  ⏳ {mission_name}")
    
    return "\n".join(lines)


def _start_scan_progress_pulse(scan_id: int, scan_mode: ScanMode, interval_seconds: int = 20):
    """
    Emite logs periódicos durante execução longa para evitar sensação de travamento.
    Mostra progresso detalhado das missões (concluidas, em execução, pendentes).
    """
    stop_event = threading.Event()
    started_at = time.time()

    def _pulse_loop():
        last_state_data = {}
        
        while not stop_event.wait(interval_seconds):
            pulse_db: Session = SessionLocal()
            try:
                job = pulse_db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    break

                status = str(job.status or "").lower()
                if status in {"completed", "failed", "blocked", "stopped", "paused"}:
                    break

                elapsed = int(max(0, time.time() - started_at))
                current_step = str(job.current_step or "em execucao")
                state_data = job.state_data or {}

                # ── Propaga mission_index / current_step do state para o job ──
                mi = state_data.get("mission_index")
                mission_items = state_data.get("mission_items") or []
                if mi is not None and isinstance(mi, int) and mission_items:
                    step_label = mission_items[mi] if mi < len(mission_items) else mission_items[-1]
                    if job.current_step != step_label:
                        job.current_step = step_label
                        current_step = step_label
                    total = max(1, len(mission_items))
                    phase_pct = int(round(min(mi, total) / total * 100))

                    # Subdomain-coverage progress from snapshot
                    cov = state_data.get("subdomain_coverage") or {}
                    active_total = max(1, int(cov.get("active_total") or 1))
                    scanned_count = int(cov.get("scanned") or 0)
                    total_disc = int(cov.get("total_discovered") or 0)
                    if total_disc > 0:
                        subdomain_pct = int(round(min(scanned_count, active_total) / active_total * 100))
                        raw_pct = max(phase_pct, subdomain_pct)
                    else:
                        raw_pct = phase_pct
                    job.mission_progress = min(99, raw_pct)
                
                # Emite log simples de progresso a cada pulse
                pulse_db.add(
                    ScanLog(
                        scan_job_id=scan_id,
                        source="worker.progress",
                        level="INFO",
                        message=(
                            f"Execucao [{scan_mode}] em andamento ({elapsed}s) | "
                            f"etapa atual: {current_step}"
                        ),
                    )
                )
                
                # A cada 60s (3 pulses), emite um resumo detalhado das missões
                if elapsed % 60 == 0 and elapsed > 0:
                    mission_summary = _format_mission_progress(state_data, current_step)
                    pulse_db.add(
                        ScanLog(
                            scan_job_id=scan_id,
                            source="worker.progress_detail",
                            level="INFO",
                            message=f"PROGRESSO DAS MISSOES (tempo total: {elapsed}s):\n{mission_summary}",
                        )
                    )
                
                pulse_db.commit()
                last_state_data = state_data
            except Exception as e:
                pulse_db.rollback()
            finally:
                pulse_db.close()

    thread = threading.Thread(target=_pulse_loop, name=f"scan-progress-{scan_id}", daemon=True)
    thread.start()

    def _stop():
        stop_event.set()
        thread.join(timeout=1.0)

    return _stop


# ──────────────────────────────────────────────────────────────────────────────
# Tasks de ferramentas — UNITARIOS (scan.unit / worker.unit.*)
# ──────────────────────────────────────────────────────────────────────────────

def _worker_result(
    worker_group: str,
    tool: str,
    target: str,
    scan_mode: ScanMode,
    params: dict | None = None,
) -> dict[str, Any]:
    """Executa ferramenta preservando contrato legado de worker com identidade de agente."""
    mode: ScanMode = "scheduled" if str(scan_mode).strip().lower() == "scheduled" else "unit"
    agent = get_worker_agent_profile(worker_group, mode=mode)
    knowledge_context: dict[str, Any] = {}
    try:
        from app.services.agent_context_service import build_worker_knowledge_context

        knowledge_bundle = build_worker_knowledge_context(
            worker_group=worker_group,
            skill=str(agent.get("agent_id") or worker_group),
            phase=",".join(list(agent.get("phases") or [])[:3]),
            target=target,
            candidate_tools=[tool],
            mode=mode,
            top_k=3,
        )
        knowledge_context = dict(knowledge_bundle.get("prompt_context") or {})
    except Exception:
        knowledge_context = {}

    result = run_tool_execution(
        tool_name=tool,
        target=target,
        scan_mode=mode,
        scan_id=(params or {}).get("scan_id") if isinstance(params, dict) else None,
    )
    normalized = dict(result) if isinstance(result, dict) else {}

    normalized.setdefault("tool", tool)
    normalized.setdefault("target", target)
    normalized.setdefault("scan_mode", mode)
    normalized.setdefault("worker_group", worker_group)
    normalized.setdefault("worker_role", "operational_agent")
    normalized.setdefault("source_worker", worker_group)
    normalized.setdefault("source_agent_id", agent.get("agent_id"))
    normalized.setdefault("source_agent_name", agent.get("agent_name"))
    normalized.setdefault("worker_mission", agent.get("mission"))
    normalized.setdefault("worker_techniques", list(agent.get("techniques") or []))
    normalized.setdefault("agent_profile", {
        "agent_id": agent.get("agent_id"),
        "agent_name": agent.get("agent_name"),
        "purpose": agent.get("purpose"),
        "mission": agent.get("mission"),
        "techniques": list(agent.get("techniques") or []),
        "phases": list(agent.get("phases") or []),
        "evidence_focus": list(agent.get("evidence_focus") or []),
        "decision_rules": list(agent.get("decision_rules") or []),
        "tools": list(agent.get("tools") or []),
        "skill_context": dict(agent.get("skill_context") or {}),
        "operational_sequence": list(agent.get("operational_sequence") or []),
    })
    if knowledge_context:
        normalized.setdefault("skill_memory", knowledge_context)
    if params:
        normalized.setdefault("runtime_params", dict(params))

    return normalized


@celery.task(name="worker.unit.scope_validation.execute", queue="worker.unit.scope_validation")
def unit_scope_validation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("scope_validation", tool, target, "unit", params)


@celery.task(name="worker.unit.reconnaissance.execute", queue="worker.unit.reconnaissance")
def unit_reconnaissance_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reconnaissance", tool, target, "unit", params)


@celery.task(name="worker.unit.weaponization.execute", queue="worker.unit.weaponization")
def unit_weaponization_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("weaponization", tool, target, "unit", params)


@celery.task(name="worker.unit.delivery.execute", queue="worker.unit.delivery")
def unit_delivery_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("delivery", tool, target, "unit", params)


@celery.task(name="worker.unit.exploitation.execute", queue="worker.unit.exploitation")
def unit_exploitation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("exploitation", tool, target, "unit", params)


@celery.task(name="worker.unit.installation.execute", queue="worker.unit.installation")
def unit_installation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("installation", tool, target, "unit", params)


@celery.task(name="worker.unit.command_control.execute", queue="worker.unit.command_control")
def unit_command_control_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("command_control", tool, target, "unit", params)


@celery.task(name="worker.unit.actions_on_objectives.execute", queue="worker.unit.actions_on_objectives")
def unit_actions_on_objectives_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("actions_on_objectives", tool, target, "unit", params)


@celery.task(name="worker.unit.reporting.execute", queue="worker.unit.reporting")
def unit_reporting_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reporting", tool, target, "unit", params)


@celery.task(name="worker.unit.reconhecimento.execute", queue="worker.unit.reconhecimento")
def unit_reconhecimento_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reconhecimento", tool, target, "unit", params)


@celery.task(name="worker.unit.analise_vulnerabilidade.execute", queue="worker.unit.analise_vulnerabilidade")
def unit_analise_vulnerabilidade_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("analise_vulnerabilidade", tool, target, "unit", params)


@celery.task(name="worker.unit.osint.execute", queue="worker.unit.osint")
def unit_osint_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("osint", tool, target, "unit", params)


@celery.task(name="worker.unit.dispatch", queue=SCAN_UNIT_QUEUE)
def unit_dispatch_tool(tool: str, target: str, params: dict | None = None):
    group = find_group_by_tool(tool, mode="unit")
    task_name = f"worker.unit.{group}.execute"
    return celery.send_task(task_name, kwargs={"tool": tool, "target": target, "params": params or {}}).id


# ──────────────────────────────────────────────────────────────────────────────
# Tasks de ferramentas — AGENDADOS (scan.scheduled / worker.scheduled.*)
# ──────────────────────────────────────────────────────────────────────────────

@celery.task(name="worker.scheduled.scope_validation.execute", queue="worker.scheduled.scope_validation")
def scheduled_scope_validation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("scope_validation", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.reconnaissance.execute", queue="worker.scheduled.reconnaissance")
def scheduled_reconnaissance_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reconnaissance", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.weaponization.execute", queue="worker.scheduled.weaponization")
def scheduled_weaponization_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("weaponization", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.delivery.execute", queue="worker.scheduled.delivery")
def scheduled_delivery_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("delivery", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.exploitation.execute", queue="worker.scheduled.exploitation")
def scheduled_exploitation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("exploitation", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.installation.execute", queue="worker.scheduled.installation")
def scheduled_installation_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("installation", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.command_control.execute", queue="worker.scheduled.command_control")
def scheduled_command_control_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("command_control", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.actions_on_objectives.execute", queue="worker.scheduled.actions_on_objectives")
def scheduled_actions_on_objectives_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("actions_on_objectives", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.reporting.execute", queue="worker.scheduled.reporting")
def scheduled_reporting_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reporting", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.reconhecimento.execute", queue="worker.scheduled.reconhecimento")
def scheduled_reconhecimento_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("reconhecimento", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.analise_vulnerabilidade.execute", queue="worker.scheduled.analise_vulnerabilidade")
def scheduled_analise_vulnerabilidade_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("analise_vulnerabilidade", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.osint.execute", queue="worker.scheduled.osint")
def scheduled_osint_execute(tool: str, target: str, params: dict | None = None):
    return _worker_result("osint", tool, target, "scheduled", params)


@celery.task(name="worker.scheduled.dispatch", queue=SCAN_SCHEDULED_QUEUE)
def scheduled_dispatch_tool(tool: str, target: str, params: dict | None = None):
    group = find_group_by_tool(tool, mode="scheduled")
    task_name = f"worker.scheduled.{group}.execute"
    return celery.send_task(task_name, kwargs={"tool": tool, "target": target, "params": params or {}}).id


# ──────────────────────────────────────────────────────────────────────────────
# Introspeccao
# ──────────────────────────────────────────────────────────────────────────────

@celery.task(name="worker.unit.groups")
def list_unit_worker_groups():
    return UNIT_WORKER_GROUPS


@celery.task(name="worker.scheduled.groups")
def list_scheduled_worker_groups():
    return SCHEDULED_WORKER_GROUPS


# ──────────────────────────────────────────────────────────────────────────────
# Nucleo de execucao — compartilhado pelos dois modos
# ──────────────────────────────────────────────────────────────────────────────

def _resolve_scan_engine(job: "ScanJob") -> str:
    """Motor de decisão do scan. O pipeline faseado P01–P22 foi removido:
    scans web rodam SEMPRE no motor "exploration" (grafo dirige). "operator"
    só permanece para o fluxo BAS interno (internal_then_external), que
    executa work items do agente — não fases P.
    """
    state_data = job.state_data if isinstance(job.state_data, dict) else {}
    if str(state_data.get("execution_plan") or "") == "internal_then_external":
        return "operator"
    return "exploration"


def _execute_scan(scan_id: int, scan_mode: ScanMode) -> dict:
    """Logica central de execucao do scan, usada por ambas as tasks."""
    db: Session = SessionLocal()
    stop_pulse = None
    try:
        _touch_worker_heartbeat(db, scan_mode=scan_mode, status="alive")
        db.commit()

        job = (
            db.query(ScanJob)
            .filter(ScanJob.id == scan_id)
            .with_for_update()
            .first()
        )
        if not job:
            return {"ok": False, "error": "scan not found", "retryable": False}

        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            return _halted_scan_result(job.status)

        # Se já terminou (ex.: via work_queue_dispatcher), não re-inicia.
        if _scan_is_terminal(job.status):
            return {"ok": job.status in {"completed", "completed_with_gaps"}, "error": f"scan_already_{job.status}", "retryable": False}

        previous_status = str(job.status or "").lower()
        previous_step = str(job.current_step or "").strip()
        job.status = "running"
        # Do not overwrite a more specific step written by the phase queue or
        # work-queue dispatcher when this task is re-entered by watchdog/retry.
        # The old unconditional reset made active scans appear to jump back to
        # "Iniciando grafo", hiding the real P02-P06/P15 state.
        if previous_status in {"queued", "pending", ""} or not previous_step:
            job.current_step = "Iniciando grafo"
        _touch_worker_heartbeat(
            db,
            scan_mode=scan_mode,
            status="busy",
            scan_id=job.id,
            task_name=f"run_scan_job_{scan_mode}",
        )
        db.add(ScanLog(
            scan_job_id=job.id,
            source="worker",
            level="INFO",
            message=f"Execucao [{scan_mode}] iniciada",
        ))
        db.add(ScanLog(
            scan_job_id=job.id,
            source="worker",
            level="INFO",
            message="Execucao em andamento: ferramentas de varredura podem levar varios minutos por alvo.",
        ))
        db.add(ScanLog(
            scan_job_id=job.id,
            source="worker.plan",
            level="INFO",
            message=(
                "PLANO DE EXECUCAO:\n"
                "  1️⃣  Strategic Planning - Definicao de hipoteses e contrato de evidencia\n"
                "  2️⃣  Attack Surface Mapping - Descoberta de ativos, exposicoes e contexto\n"
                "  3️⃣  Adversarial Validation - Testes orientados por hipotese e prioridade\n"
                "  4️⃣  Evidence Adjudication - Separacao de hipotese vs achado comprovado\n"
                "  5️⃣  Governance + Executive - FAIR/AGE e narrativa executiva\n"
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                "Acompanhe o progresso nos logs abaixo com source=worker.progress_detail"
            ),
        ))
        log_audit(
            db,
            event_type="scan.execution_started",
            message=f"Execucao do scan [{scan_mode}] iniciada",
            scan_job_id=job.id,
            metadata={"scan_mode": scan_mode},
        )
        db.commit()

        scan_engine = _resolve_scan_engine(job)
        db.add(ScanLog(
            scan_job_id=job.id,
            source="worker",
            level="INFO",
            message=f"scan_engine={scan_engine} (motor de decisão do scan)",
        ))
        log_audit(
            db,
            event_type="scan.engine_selected",
            message=f"Motor de decisão selecionado: {scan_engine}",
            scan_job_id=job.id,
            metadata={"scan_engine": scan_engine, "scan_mode": scan_mode},
        )
        db.commit()

        if scan_engine == "exploration":
            # O pipeline faseado não existe mais: scans exploration são
            # dirigidos pelo tick do grafo (exploration.planner.tick) e nunca
            # deveriam chegar a este dispatcher. Se chegou, é misdispatch —
            # não roda fase nenhuma e devolve o scan ao grafo.
            db.add(ScanLog(
                scan_job_id=job.id,
                source="worker",
                level="WARNING",
                message="misdispatch: scan exploration chegou ao dispatcher faseado removido — ignorado (o grafo dirige o scan)",
            ))
            db.commit()
            return {"ok": True, "skipped": "exploration_owned_by_graph", "retryable": False}

        if scan_engine == "operator":
            from app.services.offensive_operator_runner import run_offensive_operator_scan

            result = run_offensive_operator_scan(
                db,
                job,
                scan_mode=scan_mode,
                phase_queue_enabled=bool(settings.offensive_operator_phase_queue_enabled),
                phase_task_budget=int(settings.offensive_operator_phase_task_budget or 1),
            )
            _touch_worker_heartbeat(db, scan_mode=scan_mode, status="idle", scan_id=None, task_name=None)
            # NOT db.refresh(job): run_offensive_operator_scan releases/recreates
            # the DB session around every external tool wait (see
            # _release_db_session_before_external_wait), which clears this
            # session's identity map. `job` still points at the instance loaded
            # before that call -- refreshing IT raises SQLAlchemy's "Instance
            # '<ScanJob at 0x...>' is not persistent within this Session" the
            # moment a wait happened to straddle the call, which fails the
            # whole task (burning all 3 retries) instead of just re-reading the
            # row. Confirmed live on scan #42 (Juice Shop aggressive): failed
            # at the P11->P12 phase-budget handoff this way. Re-fetch by id
            # instead, mirroring the same resilient pattern the inner runner
            # already uses in _refresh_scan_job_after_wait for the identical
            # class of staleness.
            try:
                job = db.get(ScanJob, scan_id) or job
            except Exception:
                try:
                    db.rollback()
                except Exception:
                    pass
                job = db.get(ScanJob, scan_id) or job
            if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
                db.commit()
                return _halted_scan_result(job.status)
            if isinstance(result, dict) and result.get("checkpointed"):
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="worker",
                    level="INFO",
                    message=f"Execucao offensive_operator checkpointed: {result}",
                ))
                db.commit()
                return {"ok": True, "scan_id": job.id, "offensive_operator": True, "checkpointed": True, "result": result}
            db.add(ScanLog(scan_job_id=job.id, source="worker", level="INFO", message="Execucao offensive_operator finalizada"))
            db.commit()
            return {"ok": job.status in {"completed", "completed_with_gaps"}, "scan_id": job.id, "offensive_operator": True, "result": result}

        stop_pulse = _start_scan_progress_pulse(scan_id=job.id, scan_mode=scan_mode, interval_seconds=20)


        shodan_api_key = str(
            (
                db.query(AppSetting.value)
                .filter(AppSetting.owner_id == job.owner_id, AppSetting.key == "shodan_api_key")
                .scalar()
            ) or ""
        ).strip()
        if shodan_api_key:
            os.environ["SHODAN_API_KEY"] = shodan_api_key
        else:
            os.environ.pop("SHODAN_API_KEY", None)

        app = build_graph(mode=scan_mode)
        known_patterns = [
            row[0]
            for row in db.query(Finding.title).filter(Finding.title.isnot(None)).distinct().limit(500).all()
            if row and row[0]
        ]
        # ── Divide alvos em lotes de SCHEDULE_TARGETS_PER_SCAN para o Celery ─────
        all_targets = [t.strip() for t in job.target_query.replace(",", ";").split(";") if t.strip()]
        target_batches = _chunk_targets(all_targets, SCHEDULE_TARGETS_PER_SCAN) if len(all_targets) > 1 else [[job.target_query]]

        # Estado acumulado entre lotes (será o final_state ao fim do último lote)
        final_state: dict = {}
        trace_id = f"scan-{job.id}"

        for batch_index, batch in enumerate(target_batches, start=1):
            batch_target = "; ".join(batch)
            if len(target_batches) > 1:
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="worker.batch",
                    level="INFO",
                    message=f"Processando lote {batch_index}/{len(target_batches)} | {len(batch)} alvos",
                ))
                db.commit()

            existing_state = dict(job.state_data or {})
            state = initial_state(
                scan_id=job.id,
                owner_id=job.owner_id,
                target=batch_target,
                scan_mode=scan_mode,
                known_vulnerability_patterns=known_patterns,
                scan_level=str(existing_state.get("scan_level") or "full"),
            )
            for _runtime_key in (
                "authorization_gate",
                "llm_risk",
                "scan_level",
                "scan_profile",
                "auth_config",
                "parallelize",
                "parallel_target_batch_size",
                "parallel_wait_seconds",
                # Fase 1 — checkpoint incremental: o progresso do grafo SOBREVIVE
                # a retry/re-enfileiramento. Sem isso, cada resume reiniciava o
                # walk em P01 com dedup vazio → re-dispatch infinito das mesmas
                # ferramentas (scan 1/www.example.com: 414 jobs, 2 fases, 2026-11-05).
                "executed_tool_runs",
                "phase_ledger",
                "pentest_phase_index",
                "current_pentest_phase_id",
                "tool_runtime",
                "mission_metrics",
                "kill_chain_stage",
                "envelope_findings",
                "pentest_tactics_completed",
                "detected_tech_stack",
                "tech_stack_signature",
                "lista_ativos",
                "discovered_ports",
                "vulnerabilidades_encontradas",
                "recon_graph",
                "recon_skill_recommendations",
                "agent_report",
            ):
                if _runtime_key in existing_state:
                    state[_runtime_key] = existing_state[_runtime_key]
            state["strategy_runtime_timeline"] = (
                list(existing_state.get("strategy_runtime_timeline") or [])
                + list(state.get("strategy_runtime_timeline") or [])
            )[-240:]
            if batch_index == 1:
                trace_id = str(state.get("trace_id") or trace_id)
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="worker.trace",
                    level="INFO",
                    message=f"trace_id={trace_id}",
                ))
                db.commit()

            # Propaga descobertas acumuladas de lotes anteriores
            if final_state:
                state["vulnerabilidades_encontradas"] = list(final_state.get("vulnerabilidades_encontradas", []))
                state["lista_ativos"] = list(final_state.get("lista_ativos", []))
                state["discovered_ports"] = list(final_state.get("discovered_ports", []))

            # O orçamento de recursão deve cobrir o PIOR caso do orçamento de
            # iterações do supervisor: cada iteração gasta ~6-7 nós (supervisor
            # + pipeline de 5 + governance/executive). Com max_iterations=48
            # (perfil aggressive/Normal), 180 estourava no meio da EXPLORAÇÃO
            # (scan 1, www.example.com, 2026-11-05) antes do kill switch.
            max_iters = int(state.get("max_iterations") or 12)
            recursion_limit = max(200, (max_iters + 6) * 8, len(state.get("mission_items", [])) * 20)
            batch_result = app.invoke(
                state,
                config={
                    "configurable": {"thread_id": f"scan-{job.id}-b{batch_index}"},
                    "recursion_limit": recursion_limit,
                },
            )

            # Mescla resultados acumulativos
            if final_state:
                merged_vulns = list(final_state.get("vulnerabilidades_encontradas", []))
                for v in batch_result.get("vulnerabilidades_encontradas", []):
                    if v not in merged_vulns:
                        merged_vulns.append(v)
                batch_result["vulnerabilidades_encontradas"] = merged_vulns

                merged_assets = list(final_state.get("lista_ativos", []))
                for a in batch_result.get("lista_ativos", []):
                    if a not in merged_assets:
                        merged_assets.append(a)
                batch_result["lista_ativos"] = merged_assets

                merged_ports = list(final_state.get("discovered_ports", []))
                for p in batch_result.get("discovered_ports", []):
                    if p not in merged_ports:
                        merged_ports.append(p)
                batch_result["discovered_ports"] = merged_ports

                merged_logs = list(final_state.get("logs_terminais", [])) + batch_result.get("logs_terminais", [])
                batch_result["logs_terminais"] = merged_logs

            final_state = batch_result

        final_state["trace_id"] = trace_id

        # Persiste dados de autonomy em ScanAuditLog
        _persist_autonomy_audit_log(db, job.id, final_state)

        llm_risk_cfg = parse_scan_llm_risk_config(job.state_data or {})
        if llm_risk_cfg.enabled:
            db.add(
                ScanLog(
                    scan_job_id=job.id,
                    source="llm-risk",
                    level="INFO",
                    message=(
                        "LLM Risk Assessment iniciado "
                        f"(profile={llm_risk_cfg.strategy_profile}, strategies={','.join(llm_risk_cfg.strategies)})"
                    ),
                )
            )

        agent_validation = evaluate_execution_quality(final_state)
        final_state["agent_validation"] = agent_validation
        db.add(
            ScanLog(
                scan_job_id=job.id,
                source="validation",
                level="INFO",
                message=(
                    "VALIDACAO CYBER AUTOAGENT: "
                    f"overall={agent_validation.get('scores', {}).get('overall', 0)} "
                    f"methodology={agent_validation.get('scores', {}).get('methodology', 0)} "
                    f"tooling={agent_validation.get('scores', {}).get('tooling', 0)} "
                    f"evidence={agent_validation.get('scores', {}).get('evidence', 0)} "
                    f"outcome={agent_validation.get('scores', {}).get('outcome', 0)}"
                ),
            )
        )
        if llm_risk_cfg.enabled:
            db.commit()
            llm_risk_report = run_llm_risk_assessment(llm_risk_cfg)
            final_state["llm_risk_report"] = llm_risk_report
            db.add(
                ScanLog(
                    scan_job_id=job.id,
                    source="llm-risk",
                    level="INFO",
                    message=(
                        "LLM Risk Assessment concluido "
                        f"(failed={llm_risk_report.get('failed_tests', 0)}/{llm_risk_report.get('total_tests', 0)}, "
                        f"risk={llm_risk_report.get('risk_level', '-')})"
                    ),
                )
            )

        db.refresh(job)
        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            db.add(ScanLog(scan_job_id=job.id, source="worker", level="WARNING", message=f"Execucao interrompida apos solicitacao de {job.status}"))
            _touch_worker_heartbeat(db, scan_mode=scan_mode, status="idle", scan_id=None, task_name=None)
            db.commit()
            return _halted_scan_result(job.status)

        for line in final_state.get("logs_terminais", []):
            db.add(ScanLog(scan_job_id=job.id, source="graph", level="INFO", message=line))

        findings_to_persist = list(final_state.get("vulnerabilidades_encontradas", []))
        try:
            from app.services.vulnerability_learning_service import enrich_findings_with_accepted_learning

            findings_to_persist = enrich_findings_with_accepted_learning(findings_to_persist)
            final_state["vulnerabilidades_encontradas"] = findings_to_persist
        except Exception:
            pass

        seen_findings: set[tuple[str, str, str, str]] = set()
        for vuln in findings_to_persist:
            source_worker = vuln.get("source_worker", "vuln")
            details = dict(vuln)
            nested_details = details.get("details") if isinstance(details.get("details"), dict) else {}

            asset_hint = str(
                vuln.get("asset")
                or details.get("asset")
                or nested_details.get("asset")
                or nested_details.get("target")
                or ""
            ).strip().lower()
            port_hint = str(
                vuln.get("port")
                or details.get("port")
                or nested_details.get("port")
                or ""
            ).strip().lower()
            step_hint = str(
                vuln.get("step")
                or details.get("step")
                or nested_details.get("step")
                or ""
            ).strip().lower()
            tool_hint = str(
                vuln.get("tool")
                or details.get("tool")
                or nested_details.get("tool")
                or ""
            ).strip().lower()

            dedupe_key = (
                str(vuln.get("title") or "").strip().lower(),
                str(vuln.get("severity") or "low").strip().lower(),
                str(source_worker).strip().lower(),
                "|".join([asset_hint, port_hint, step_hint, tool_hint]),
            )
            if dedupe_key in seen_findings:
                continue
            seen_findings.add(dedupe_key)

            try:
                recommendations = generate_portuguese_recommendations(vuln, known_patterns=known_patterns)
            except Exception as rec_exc:
                db.add(
                    ScanLog(
                        scan_job_id=job.id,
                        source="ia",
                        level="WARNING",
                        message=f"Falha ao gerar recomendacao IA: {rec_exc}",
                    )
                )
                recommendations = {
                    "qwen_recomendacao_pt": "{\"resumo\":\"Recomendacao indisponivel temporariamente\",\"impacto\":\"Servico de IA indisponivel\",\"mitigacoes\":[\"Aplicar hardening baseline\",\"Executar reteste\"],\"prioridade\":\"media\",\"validacoes\":[\"Reexecutar analise\"]}",
                    "cloudcode_recomendacao_pt": "{\"resumo\":\"Recomendacao indisponivel temporariamente\",\"impacto\":\"Servico de IA indisponivel\",\"mitigacoes\":[\"Aplicar hardening baseline\",\"Executar reteste\"],\"prioridade\":\"media\",\"validacoes\":[\"Reexecutar analise\"]}",
                }
            details.update(recommendations)

            # Normaliza campos tecnicos no nivel raiz para facilitar consultas,
            # dashboard e geração de relatorio sem depender de parsing profundo.
            nested = details.get("details") if isinstance(details.get("details"), dict) else {}
            flattened_details = {**nested, **details}
            if "details" in flattened_details:
                flattened_details.pop("details", None)
            flattened_details["source_worker"] = source_worker
            flattened_details["scan_mode"] = scan_mode

            cve_id = enrichment_service.extract_cve(details, title=vuln.get("title"))
            if cve_id:
                details.update(enrichment_service.enrich(cve_id))
                flattened_details.update(enrichment_service.enrich(cve_id))

            # ── Extrai campos estruturados para colunas dedicadas ─────────────
            _cvss_raw = flattened_details.get("cvss") or details.get("cvss")
            _cvss = None
            if _cvss_raw is not None:
                try:
                    _cvss = float(_cvss_raw)
                except (TypeError, ValueError):
                    _cvss = None

            _tool_col = str(
                tool_hint
                or flattened_details.get("tool")
                or details.get("tool")
                or ""
            ).strip()[:100] or None

            _domain_col = str(
                asset_hint
                or flattened_details.get("asset")
                or flattened_details.get("target")
                or job.target_query
                or ""
            ).strip()[:255] or None

            from app.services.scan_scope import (
                authorized_scope_from_target_query as _legacy_scope_roots,
                host_from_scope_reference as _legacy_scope_host,
                is_host_in_scope as _legacy_host_in_scope,
            )
            _legacy_scope = _legacy_scope_roots(str(job.target_query or ""))
            _legacy_host = _legacy_scope_host(_domain_col)
            if not _legacy_scope or not _legacy_host_in_scope(_legacy_host, _legacy_scope):
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="scope-guard",
                    level="WARNING",
                    message=f"legacy_finding_scope_blocked host={_legacy_host or _domain_col} scope={_legacy_scope}",
                ))
                continue

            _recommendation = str(
                flattened_details.get("qwen_recomendacao_pt")
                or flattened_details.get("cloudcode_recomendacao_pt")
                or ""
            ).strip() or None

            finding_obj = Finding(
                    scan_job_id=job.id,
                    title=vuln.get("title", "Potential issue"),
                    severity=vuln.get("severity", "low"),
                    cve=cve_id,
                    cvss=_cvss,
                    domain=_domain_col,
                    tool=_tool_col,
                    recommendation=_recommendation,
                    confidence_score=int(vuln.get("confidence_score", 50) or 50),
                    risk_score=vuln.get("risk_score", 1),
                    details=flattened_details,
                )
            db.add(finding_obj)

            # ── Persist Vulnerability + Asset ────────────────────────────────
            if _domain_col:
                try:
                    _port_int = None
                    if port_hint:
                        try:
                            _port_int = int(port_hint)
                        except (TypeError, ValueError):
                            pass
                    _proto = "https" if "443" in str(port_hint) else "http"
                    asset_obj = _get_or_create_asset(
                        db, job.owner_id, _domain_col, job.id,
                        port=_port_int, protocol=_proto,
                    )
                    db.flush()
                    _upsert_vulnerability(
                        db, asset_obj, finding_obj,
                        tool=_tool_col or "unknown",
                        cve_id=cve_id, cvss=_cvss,
                        severity=vuln.get("severity", "low"),
                        title=vuln.get("title", "Potential issue"),
                    )
                except Exception:
                    pass

        progress, progress_ctx = _progress_from_state(final_state)
        final_state["mission_progress_context"] = progress_ctx

        # Propaga campos de governança dos agentes 4 e 5 para report_v2.
        existing_report_v2 = (job.state_data or {}).get("report_v2") or {}
        existing_report_v2.update({
            "easm_rating":        final_state.get("easm_rating") or {},
            "fair_decomposition": final_state.get("fair_decomposition") or {},
            "executive_summary":  final_state.get("executive_summary") or "",
            "agent_validation":   final_state.get("agent_validation") or {},
            "confidence_state":   final_state.get("confidence_state") or {},
            "evidence_contract":  final_state.get("evidence_contract") or {},
        })
        final_state["report_v2"] = existing_report_v2
        # ───────────────────────────────────────────────────────────────────────

        # Persiste histórico de ratings por ativo.
        from app.models.models import Asset, AssetRatingHistory
        easm_rating = final_state.get("easm_rating") or {}
        fair_decomp = final_state.get("fair_decomposition") or {}
        discovered_assets = final_state.get("lista_ativos", [])
        
        for asset_addr in discovered_assets:
            # Encontra ou cria o asset
            asset = db.query(Asset).filter(
                Asset.owner_id == job.owner_id,
                Asset.domain_or_ip == asset_addr,
            ).first()
            
            if asset:
                # Calcula contagem de vulnerabilidades por severidade
                asset_vulns = db.query(Vulnerability).filter(
                    Vulnerability.asset_id == asset.id
                ).all()
                
                open_counts = {
                    "critical": sum(1 for v in asset_vulns if v.severity == "critical" and not v.remediated_at),
                    "high": sum(1 for v in asset_vulns if v.severity == "high" and not v.remediated_at),
                    "medium": sum(1 for v in asset_vulns if v.severity == "medium" and not v.remediated_at),
                }
                remediated_count = sum(1 for v in asset_vulns if v.remediated_at)
                
                # Extrai scores dos pillares
                pillar_scores = {}
                if isinstance(fair_decomp, dict) and "pillars" in fair_decomp:
                    for pillar in fair_decomp.get("pillars", []):
                        pillar_scores[pillar.get("name", "unknown")] = pillar.get("score", 0)
                
                # Grava histórico
                history = AssetRatingHistory(
                    asset_id=asset.id,
                    scan_id=job.id,
                    easm_rating=float(easm_rating.get("score", 0)),
                    easm_grade=easm_rating.get("grade", "F"),
                    open_critical_count=open_counts.get("critical", 0),
                    open_high_count=open_counts.get("high", 0),
                    open_medium_count=open_counts.get("medium", 0),
                    remediated_this_period=remediated_count,
                    pillar_scores=pillar_scores,
                    recorded_at=datetime.now(),
                )
                db.add(history)
        
        db.flush()
        # ───────────────────────────────────────────────────────────────────────

        # ── Guard: only mark completed when the work queue is truly done ─────────
        # The LangGraph engine reaches this point when the graph finishes, but the
        # capacity_work_queue engine may still have active or blocked items running
        # asynchronously. Marking 'completed' here while blocked items exist causes
        # the scan to appear done while P08-P22 phases are still queued.
        _wq_engine_active = str(final_state.get("parallel_engine") or "") == "capacity_work_queue"
        if _wq_engine_active:
            try:
                from app.services.scan_work_queue import has_pending_work as _hpw
                if _hpw(db, job.id):
                    # Work queue still has items — checkpoint and let the dispatcher
                    # mark completion when everything truly finishes.
                    import logging as _wq_guard_log
                    _wq_guard_log.getLogger(__name__).info(
                        "langgraph_completion_guard: scan=%d work_queue not empty — "
                        "deferring completion to dispatcher", job.id
                    )
                    job.current_step = "5. ExecutiveAnalysis"
                    final_state = _assign_scan_state(db, job, final_state)
                    db.commit()
                    return {"checkpointed": True, "reason": "work_queue_still_active"}
            except Exception as _guard_exc:
                import logging as _wq_guard_log2
                _wq_guard_log2.getLogger(__name__).debug(
                    "langgraph_completion_guard failed: %s", _guard_exc
                )

        progress_ctx["computed_progress"] = progress
        progress_ctx["ui_progress"] = 100
        final_state["mission_progress_context"] = progress_ctx
        final_state["mission_progress"] = 100
        final_state = _assign_scan_state(db, job, final_state)
        job.mission_progress = 100
        job.current_step = "5. ExecutiveAnalysis"
        job.status = "completed"
        job.last_error = None
        job.next_retry_at = None

        # Feature 5 — diff contínuo de superfície vs scan anterior do alvo.
        try:
            from app.services.surface_diff import detect_and_alert_surface_changes
            detect_and_alert_surface_changes(db, job)
        except Exception:
            pass
        # P2/P7 — síntese de PENTEST: cadeias de ataque + prova de impacto.
        try:
            from app.services.pentest_synthesis import synthesize_pentest
            synthesize_pentest(db, job)
        except Exception:
            pass

        # Log resumo final
        mission_summary = _format_mission_progress(final_state, job.current_step)
        easm_rating = final_state.get("easm_rating") or {}
        db.add(ScanLog(
            scan_job_id=job.id,
            source="worker.summary",
            level="INFO",
            message=(
                f"EXECUCAO SCRIPTKIDD.O CONCLUIDA COM SUCESSO!\n"
                f"\n"
                f"FRAMEWORK SUPERVISOR-CENTRIC:\n"
                f"{mission_summary}\n"
                f"\n"
                f"RESUMO:\n"
                f"  • Vulnerabilidades encontradas: {len(final_state.get('vulnerabilidades_encontradas', []))}\n"
                f"  • Portas descobertas: {len(final_state.get('discovered_ports', []))}\n"
                f"  • Ativos mapeados: {len(final_state.get('lista_ativos', []))}\n"
                f"  • Rating ScriptKidd.o: {easm_rating.get('score', 'N/A')}/100 (Grau {easm_rating.get('grade', 'N/A')})\n"
                f"  • Validation Score: {final_state.get('agent_validation', {}).get('scores', {}).get('overall', 'N/A')}\n"
                f"  • Taxa de sucesso: {progress_ctx.get('tools_success', 0)}/{progress_ctx.get('tools_attempted', 0)} ferramentas"
            )
        ))
        
        # ── Post-processing intelligence (correlação + consolidação) ──────────
        try:
            from app.services.finding_intelligence import run_all_intelligence as _intel
            _intel_result = _intel(db, job.id)
            db.add(ScanLog(
                scan_job_id=job.id, source="intelligence", level="INFO",
                message=f"Post-processing intelligence: {_intel_result}",
            ))
        except Exception as _ie:
            import logging as _ilog
            _ilog.getLogger(__name__).warning("finding_intelligence failed: %s", _ie)

        # ── CVE enrichment (descrição + reprodução + payload) ─────────────────
        try:
            from app.services.cve_enricher import enrich_scan_cves as _enrich_cves
            _enriched_cve_count = _enrich_cves(db, job.id, limit=200)
            if _enriched_cve_count:
                db.add(ScanLog(
                    scan_job_id=job.id, source="cve_enricher", level="INFO",
                    message=f"CVE enrichment: {_enriched_cve_count} findings enriquecidos com descrição e reprodução",
                ))
        except Exception as _ce:
            import logging as _clog
            _clog.getLogger(__name__).warning("cve_enricher failed: %s", _ce)

        # ── L6: Attack narrative generation ─────────────────────────────────────
        try:
            from app.services.attack_narrative import run_attack_narrative as _run_narrative
            _narrative_result = _run_narrative(db, job)
            if _narrative_result.get("narrative"):
                db.add(ScanLog(
                    scan_job_id=job.id, source="attack-narrative", level="INFO",
                    message=f"attack_narrative generated: method={_narrative_result.get('method')} findings={_narrative_result.get('findings_used')}",
                ))
        except Exception as _ne:
            import logging as _nlog
            _nlog.getLogger(__name__).warning("attack_narrative failed: %s", _ne)

        db.add(ScanLog(scan_job_id=job.id, source="worker", level="INFO", message=f"Execucao [{scan_mode}] finalizada"))
        log_audit(
            db,
            event_type="scan.execution_completed",
            message=f"Execucao [{scan_mode}] concluida com sucesso",
            scan_job_id=job.id,
            metadata={
                "scan_mode": scan_mode,
                "discovered_ports": final_state.get("discovered_ports", []),
                "pending_port_tests": final_state.get("pending_port_tests", []),
            },
        )
        _touch_worker_heartbeat(db, scan_mode=scan_mode, status="idle", scan_id=None, task_name=None)
        db.commit()
        return {"ok": True, "scan_id": scan_id, "scan_mode": scan_mode, "retryable": False}
    except Exception as exc:
        db.rollback()
        job = (
            db.query(ScanJob)
            .filter(ScanJob.id == scan_id)
            .with_for_update()
            .first()
        )
        if job:
            if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
                _touch_worker_heartbeat(db, scan_mode=scan_mode, status="idle", scan_id=None, task_name=None)
                db.commit()
                return _halted_scan_result(job.status)
            if str(job.status or "").lower() in SUCCESS_TERMINAL_SCAN_STATUSES:
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="worker",
                    level="WARNING",
                    message=(
                        f"post_completion_error_ignored status={job.status} error={exc!s} — scan already "
                        "finished successfully; not overwriting to failed"
                    )[:2000],
                ))
                _touch_worker_heartbeat(db, scan_mode=scan_mode, status="idle", scan_id=None, task_name=None)
                db.commit()
                return {"ok": True, "scan_id": scan_id, "scan_mode": scan_mode, "retryable": False, "post_completion_anomaly": str(exc)[:500]}
            job.status = "failed"
            job.last_error = str(exc)
            db.add(ScanLog(scan_job_id=job.id, source="worker", level="ERROR", message=str(exc)))
            log_audit(
                db,
                event_type="scan.execution_failed",
                message=f"Execucao [{scan_mode}] falhou",
                scan_job_id=job.id,
                level="ERROR",
                metadata={"error": str(exc), "scan_mode": scan_mode},
            )
            _touch_worker_heartbeat(db, scan_mode=scan_mode, status="error", scan_id=scan_id, task_name=f"run_scan_job_{scan_mode}")
            db.commit()
        return {"ok": False, "error": str(exc), "retryable": True}
    finally:
        if stop_pulse:
            try:
                stop_pulse()
            except Exception:
                pass
        db.close()


# ──────────────────────────────────────────────────────────────────────────────
# Singleton chain-lock — at most ONE run_scan_job_* task may execute a given scan
# at a time. The offensive-operator phase chain re-enqueues itself per phase-unit;
# without this, watchdog re-dispatches and broker redeliveries spawn PARALLEL chains
# that each advance the phase queue independently, doubling kali load and corrupting
# state_data (last-writer-wins). TTL must exceed one phase-unit's wall-clock
# (bounded by checkpoint_seconds≈50min and the per-phase deadline); on crash the
# lock self-expires and the watchdog recovers.
# ──────────────────────────────────────────────────────────────────────────────
# B1 — lock com RENOVAÇÃO (heartbeat). Antes: TTL fixo de 20min que era MENOR que
# uma phase-unit em scan grande (>20min) → o lock expirava no meio e uma duplicata
# era disparada (chains paralelas corrompendo state_data). Agora o TTL é CURTO
# (180s) mas uma thread renova enquanto a unit roda → nunca expira durante trabalho
# legítimo, e some rápido (≤TTL) quando o worker morre → recuperação por ausência
# de lock é veloz (resolve também A3: cadeia morta com pollers vivos).
_SCAN_CHAIN_LOCK_TTL = max(120, int(os.getenv("SCAN_CHAIN_LOCK_TTL", "180")))
_SCAN_CHAIN_LOCK_RENEW = max(30, int(os.getenv("SCAN_CHAIN_LOCK_RENEW", "60")))
# A1 — admissão: máximo de scans executando concorrentemente. Excedente fica em
# espera (status preservado + flag admission_deferred) e é promovido pelo watchdog
# quando abre vaga. Agendado NUNCA preempta — entra na fila.
_MAX_CONCURRENT_SCANS = max(1, int(os.getenv("SCAN_MAX_CONCURRENT", "3")))
_SCAN_CHAIN_MAX_WAITS = max(1, int(os.getenv("SCAN_CHAIN_MAX_WAITS", "40")))
# Quantas vezes a recuperação automática re-dispara um scan órfão antes de
# desistir e marcá-lo como failed (evita loop infinito em scan genuinamente
# quebrado, mas tolera janelas de restart/redelivery).
_SCAN_REDRIVE_MAX = max(1, int(os.getenv("SCAN_REDRIVE_MAX", "6")))
# Estados não-terminais em que um scan DEVERIA estar executando. failed/stopped/
# paused/completed ficam de fora: terminais ou controlados pelo usuário.
_RECOVERABLE_SCAN_STATUSES = {"queued", "running", "retrying"}


def _chain_lock_key(scan_id: int) -> str:
    return f"scan_chain_lock:{scan_id}"


# ── A1 — Admissão / limite de scans concorrentes ────────────────────────────────
def _count_running_scans(db: Session, exclude_id: int | None = None) -> int:
    """Quantos scans estão de fato EXECUTANDO (status running e não diferidos)."""
    q = db.query(func.count(ScanJob.id)).filter(ScanJob.status == "running")
    if exclude_id is not None:
        q = q.filter(ScanJob.id != exclude_id)
    return int(q.scalar() or 0)


def _can_admit_scan(db: Session, scan_id: int) -> bool:
    """True se há vaga para ESTE scan começar (abaixo de _MAX_CONCURRENT_SCANS).
    Conta o próprio scan como vaga se ele já estiver running."""
    return _count_running_scans(db, exclude_id=scan_id) < _MAX_CONCURRENT_SCANS


def _defer_scan_admission(db: Session, job: "ScanJob", reason: str = "admission_limit") -> None:
    """Marca o scan como aguardando vaga: status 'queued' + flag em state_data.
    O promotor (watchdog) o re-dispara quando abrir vaga. NÃO preempta ninguém."""
    state = dict(job.state_data or {})
    state["admission_deferred"] = True
    job.state_data = state
    job.status = "queued"
    job.current_step = "Aguardando vaga (limite de scans concorrentes)"
    db.add(ScanLog(
        scan_job_id=job.id, source="admission", level="INFO",
        message=(f"scan em espera ({reason}): {_count_running_scans(db)} rodando / "
                 f"limite {_MAX_CONCURRENT_SCANS} — sera promovido quando abrir vaga"),
    ))


def admit_or_defer_scan(scan_id: int, mode: str = "unit") -> dict:
    """Ponto único de entrada que RESPEITA o limite de concorrência. Em vez de
    chamar ensure_scan_chain_running direto, manual e agendado passam por aqui:
    se há vaga → dispara; senão → defere (fica queued, sem preemptar)."""
    db: Session = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job or str(job.status or "").lower() in {"completed", "completed_with_gaps", "failed", "stopped", "paused"}:
            return {"scan_id": scan_id, "admitted": False, "reason": "not_admissible"}
        if _can_admit_scan(db, scan_id):
            # limpa flag de espera, se houver, e dispara
            state = dict(job.state_data or {})
            if state.pop("admission_deferred", None) is not None:
                job.state_data = state
            db.commit()
            return {"scan_id": scan_id, "admitted": True, **ensure_scan_chain_running(scan_id, mode=mode)}
        _defer_scan_admission(db, job)
        db.commit()
        return {"scan_id": scan_id, "admitted": False, "reason": "deferred"}
    finally:
        db.close()


def promote_deferred_scans() -> dict:
    """Promove scans que estavam aguardando vaga, até encher o limite. Chamado
    periodicamente pelo watchdog. Ordem FIFO (created_at)."""
    db: Session = SessionLocal()
    promoted: list[int] = []
    try:
        free = _MAX_CONCURRENT_SCANS - _count_running_scans(db)
        if free <= 0:
            return {"promoted": [], "free": 0}
        waiting = (
            db.query(ScanJob)
            .filter(ScanJob.status.in_(["queued", "pending"]))
            .order_by(ScanJob.created_at.asc())
            .all()
        )
        for job in waiting:
            if free <= 0:
                break
            state = dict(job.state_data or {})
            # só promove os que foram explicitamente diferidos OU agendados pendentes
            if not state.get("admission_deferred") and str(job.status) != "pending":
                continue
            mode = "scheduled" if str(job.mode or "").lower() == "scheduled" else "unit"
            res = ensure_scan_chain_running(int(job.id), mode=mode)
            if res.get("enqueued"):
                promoted.append(int(job.id))
                free -= 1
        return {"promoted": promoted, "free": max(0, free)}
    finally:
        db.close()


def _acquire_scan_chain_lock(scan_id: int, token: str):
    """Try to claim the scan's chain lock. Returns the redis client if held,
    None if redis is unavailable (fail-open), or False if another task holds it."""
    try:
        from app.services.scan_work_queue import _redis_client
        r = _redis_client()
    except Exception:
        return None  # fail-open: redis down → behave as before (no lock)
    try:
        if r.set(_chain_lock_key(scan_id), token, nx=True, ex=_SCAN_CHAIN_LOCK_TTL):
            return r
        return False
    except Exception:
        return None  # fail-open on redis error


def _release_scan_chain_lock(r, scan_id: int, token: str) -> None:
    if r is None:
        return
    try:
        if _redis_value_text(r.get(_chain_lock_key(scan_id)) or "") == str(token):
            r.delete(_chain_lock_key(scan_id))
    except Exception:
        pass


def ensure_scan_chain_running(scan_id: int, mode: str = "unit") -> dict:
    """Canonical, idempotent entry point to (re)start a scan's phase chain.

    The offensive-operator chain re-enqueues itself per phase-unit. Historically
    FOUR call sites (start, continue, watchdog, orphan-reconciler) each spawned a
    chain via a raw ``.delay()`` with no coordination, which is how scan #8 ended
    up with parallel duplicate chains. This is the ONE place that decides whether
    a (re)dispatch is warranted: if the chain lock is alive, a task is already
    executing this scan → do nothing. Otherwise enqueue exactly one driver task.

    The chain lock (set in ``_run_scan_with_retry``) is the source of truth; the
    enqueued task still re-checks it, so this is a fast-path that avoids spawning
    tasks that would only defer-and-die.
    """
    try:
        from app.services.scan_work_queue import _redis_client
        if _redis_client().get(_chain_lock_key(scan_id)):
            return {"scan_id": scan_id, "enqueued": False, "reason": "chain_alive"}
    except Exception:
        pass  # redis down → fail-open and enqueue (lock will arbitrate)
    db: Session | None = None
    try:
        db = SessionLocal()
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return {"scan_id": scan_id, "enqueued": False, "reason": "scan_missing"}
        if _scan_is_terminal(job.status) or str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            return {"scan_id": scan_id, "enqueued": False, "reason": f"scan_{job.status}"}
    except Exception:
        pass
    finally:
        try:
            if db is not None:
                db.close()
        except Exception:
            pass
    if _scan_driver_pending_in_broker(scan_id, mode=mode):
        return {"scan_id": scan_id, "enqueued": False, "reason": "driver_pending"}
    task = run_scan_job_scheduled if str(mode).lower() == "scheduled" else run_scan_job_unit
    async_result = task.delay(scan_id)
    return {"scan_id": scan_id, "enqueued": True, "task_id": getattr(async_result, "id", None)}


def _decode_celery_message_body(message: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
    """Decode a Redis broker message enough to identify scan driver args.

    Celery stores queue entries as JSON envelopes with a base64 body; this app
    also enables zlib compression.  The broker scan is best-effort and purely
    defensive: if decoding fails, callers fail open and let the normal chain
    lock arbitrate execution.
    """
    raw_body = message.get("body")
    if not raw_body:
        return [], {}
    data = base64.b64decode(raw_body)
    if (message.get("headers") or {}).get("compression"):
        try:
            data = zlib.decompress(data)
        except Exception:
            data = gzip.decompress(data)
    payload = json.loads(data)
    if not isinstance(payload, list):
        return [], {}
    args = payload[0] if payload and isinstance(payload[0], list) else []
    kwargs = payload[1] if len(payload) > 1 and isinstance(payload[1], dict) else {}
    return args, kwargs


def _scan_driver_pending_in_broker(scan_id: int, mode: str = "unit") -> bool:
    """Return True when the scan driver is already waiting in the broker queue.

    ``ensure_scan_chain_running`` used to check only the live chain lock. During
    scan #31, worker_scope was alive but backed up by old heartbeat/watchdog
    tasks; every watchdog pass saw "no lock" and enqueued another
    ``run_scan_job_unit(31)``. This makes the entry point idempotent across the
    pre-start window too: lock alive OR driver pending means do not enqueue.
    """
    queue = SCAN_SCHEDULED_QUEUE if str(mode).lower() == "scheduled" else SCAN_UNIT_QUEUE
    expected_task = "run_scan_job_scheduled" if str(mode).lower() == "scheduled" else "run_scan_job_unit"
    try:
        import redis

        broker = redis.from_url(settings.celery_broker_url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
        for raw in broker.lrange(queue, 0, -1):
            try:
                message = json.loads(raw)
                if (message.get("headers") or {}).get("task") != expected_task:
                    continue
                args, kwargs = _decode_celery_message_body(message)
                pending_scan_id = args[0] if args else kwargs.get("scan_id")
                if int(pending_scan_id) == int(scan_id):
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def _chain_lock_alive(scan_id: int) -> bool:
    """True se a chain do scan está realmente em execução (lock vivo no redis).

    Fonte de verdade mais confiável que ``celery inspect`` (que é lento/instável):
    o driver mantém ``scan_chain_lock:{id}`` enquanto trabalha. Fail-open para
    False (redis indisponível) → a recuperação tenta re-disparar e o próprio lock
    arbitra eventual corrida.
    """
    try:
        from app.services.scan_work_queue import _redis_client
        return bool(_redis_client().get(_chain_lock_key(scan_id)))
    except Exception:
        return False


def _force_release_chain_lock(scan_id: int) -> bool:
    """Remove um chain lock ÓRFÃO (worker morto sem rodar o finally → lock sobrevive
    até o TTL de 90min e bloquearia a recuperação). Só chame após confirmar que NÃO
    há task ativa para o scan."""
    try:
        from app.services.scan_work_queue import _redis_client
        r = _redis_client()
        key = _chain_lock_key(scan_id)
        observed = _redis_value_text(r.get(key) or "")
        if not observed:
            return False
        released = r.eval(
            """
            if redis.call('get', KEYS[1]) == ARGV[1] then
              return redis.call('del', KEYS[1])
            end
            return 0
            """,
            1,
            key,
            observed,
        )
        return bool(released)
    except Exception:
        return False


def active_scan_task_ids(timeout: float = 3.0) -> tuple[set[int], bool]:
    """Conjunto de scan_ids com task driver (run_scan_job_*) ATIVA no celery.

    Retorna (ids, inspect_ok). inspect_ok=False quando o inspect falhou/voltou
    vazio — nesse caso o chamador deve ser conservador (não roubar locks)."""
    ids: set[int] = set()
    try:
        active = celery.control.inspect(timeout=timeout).active()
    except Exception:
        return ids, False
    if not active:
        return ids, False
    for _, tasks in active.items():
        for task in tasks or []:
            if str(task.get("name") or "") not in {"run_scan_job_unit", "run_scan_job_scheduled"}:
                continue
            kw = task.get("kwargs") if isinstance(task.get("kwargs"), dict) else {}
            sid = kw.get("scan_id")
            if sid is None:
                args = task.get("args")
                if isinstance(args, (list, tuple)) and args:
                    sid = args[0]
            try:
                if sid is not None:
                    ids.add(int(sid))
            except (TypeError, ValueError):
                continue
    return ids, True


def _kali_scan_has_active_jobs(scan_id: int) -> bool | None:
    """Corroborate chain liveness with runner jobs for this exact scan.

    Celery inspect does not reliably expose long phase drivers while they wait
    on Kali. Stealing a chain lock solely because inspect returned no task
    duplicated P01/P02 in scan #12. Runner rows in volatile states are an
    independent, scan-scoped proof of life.
    """
    import requests

    base = str(os.getenv("KALI_RUNNER_URL", "http://kali_runner:8088")).rstrip("/")
    try:
        for job_status in ("running", "queued"):
            response = requests.get(
                f"{base}/jobs",
                params={"status": job_status, "limit": 1000},
                timeout=(3, 6),
            )
            response.raise_for_status()
            for item in (response.json().get("items") or []):
                if int(item.get("scan_id") or -1) == int(scan_id):
                    return True
        return False
    except Exception:
        return None


def recover_scan_if_orphaned(scan_id: int, mode: str = "unit", source: str = "watchdog",
                             active_ids: set[int] | None = None, inspect_ok: bool | None = None) -> dict:
    """Recupera, de forma idempotente e limitada, um scan não-terminal que parou.

    Causa real (verificada): um restart do worker/backend durante a janela de boot
    faz a mensagem ``.delay()`` do scan ser perdida — o scan fica ``queued`` (ou
    ``running``) para sempre, sem chain lock e sem task. Nada o recuperava porque o
    watchdog só olhava ``status='running'`` e o reconciliador o matava como failed.

    Regras:
      • Se o status for terminal/halted → não mexe.
      • Se a chain lock está viva → o scan está realmente executando; zera o contador
        de re-disparos e não faz nada.
      • Senão (órfão real) → re-dispara via ``ensure_scan_chain_running`` (o lock
        arbitra duplicatas), contabilizando em ``state_data.recovery.redrive_count``.
      • Esgotado o orçamento de re-disparos → marca failed com motivo claro, para não
        repetir indefinidamente em scan genuinamente quebrado.
    """
    db: Session = SessionLocal()
    try:
        job_query = db.query(ScanJob).filter(ScanJob.id == scan_id)
        if hasattr(job_query, "with_for_update"):
            job_query = job_query.with_for_update()
        job = job_query.first()
        if not job:
            return {"scan_id": scan_id, "action": "missing"}

        status = str(job.status or "").lower()
        if status not in _RECOVERABLE_SCAN_STATUSES:
            return {"scan_id": scan_id, "action": "skip", "status": status}

        # A quality-gate hard-block auto-retry (see dispatch_scan_work_items
        # and run_offensive_operator_scan) deliberately sets status="running"
        # and schedules a follow-up dispatch minutes in the future via
        # _schedule_scan_work_dispatch(countdown=...) -- during that wait the
        # scan has no active celery task and no chain lock BY DESIGN, which
        # this function's own orphan heuristic can't tell apart from a
        # genuinely abandoned scan. Confirmed live: this fired every ~1min
        # watchdog tick during the wait and burned through the entire
        # redrive budget in minutes, permanently failing a scan whose own
        # quality-gate retry hadn't even had a chance to run yet. Only the
        # capacity_work_queue engine had an equivalent protection (the
        # pending-work-queue check below); this covers both engines.
        _qg_wait_until = str((job.state_data or {}).get("quality_gate_retry_scheduled_until") or "")
        if _qg_wait_until:
            try:
                if datetime.fromisoformat(_qg_wait_until) > datetime.now():
                    return {"scan_id": scan_id, "action": "quality_gate_retry_pending"}
            except ValueError:
                pass

        if active_ids is None:
            active_ids, inspect_ok = active_scan_task_ids()

        if scan_id not in active_ids:
            runner_active = _kali_scan_has_active_jobs(scan_id)
            if runner_active is True:
                state = dict(job.state_data or {})
                rec = dict(state.get("recovery") or {})
                if rec.get("redrive_count"):
                    rec["redrive_count"] = 0
                    state["recovery"] = rec
                    job.state_data = state
                    db.commit()
                return {
                    "scan_id": scan_id,
                    "action": "runner_active",
                    "reason": "kali_job_active_without_celery_inspect_visibility",
                }

        # Chain lock vivo NÃO basta como prova de vida: se o worker é morto (ex.:
        # restart) o finally que solta o lock não roda e o lock sobrevive até o TTL
        # de 90min — um lock ÓRFÃO que travaria a recuperação. Cruzamos com as tasks
        # ativas do celery: lock vivo COM task ativa = saudável; lock vivo SEM task
        # ativa = órfão → roubar o lock e re-disparar.
        if _chain_lock_alive(scan_id):
            if scan_id in active_ids:
                state = dict(job.state_data or {})
                rec = dict(state.get("recovery") or {})
                if rec.get("redrive_count"):
                    rec["redrive_count"] = 0
                    state["recovery"] = rec
                    job.state_data = state
                    db.commit()
                return {"scan_id": scan_id, "action": "chain_alive"}
            if inspect_ok is False:
                # Não conseguimos confirmar as tasks ativas → conservador: não rouba.
                return {"scan_id": scan_id, "action": "chain_alive", "reason": "inspect_unavailable"}
            # Lock órfão (sem task ativa) → libera para permitir o re-disparo.
            _force_release_chain_lock(scan_id)
            db.add(ScanLog(
                scan_job_id=scan_id, source=source, level="WARNING",
                message="Chain lock orfao detectado (lock vivo sem task ativa) → liberado para recuperacao",
            ))
            db.commit()

        elif scan_id in active_ids:
            state = dict(job.state_data or {})
            rec = dict(state.get("recovery") or {})
            if rec.get("redrive_count"):
                rec["redrive_count"] = 0
                state["recovery"] = rec
                job.state_data = state
                db.commit()
            return {"scan_id": scan_id, "action": "task_active", "reason": "active_without_chain_lock"}

        # Órfão real: decide entre re-disparar (dentro do orçamento) ou falhar.
        state = dict(job.state_data or {})
        if state.get("parallel_engine") == "capacity_work_queue":
            from app.models.models import ScanWorkItem
            from app.services.scan_work_queue import has_pending_work

            total_items = db.query(ScanWorkItem.id).filter(ScanWorkItem.scan_job_id == scan_id).count()
            if total_items:
                active_leased_item = (
                    db.query(ScanWorkItem.id)
                    .filter(
                        ScanWorkItem.scan_job_id == scan_id,
                        ScanWorkItem.status.in_(["running", "submitted"]),
                        ScanWorkItem.lease_until.isnot(None),
                        ScanWorkItem.lease_until > datetime.now(),
                    )
                    .first()
                )
                if active_leased_item:
                    return {
                        "scan_id": scan_id,
                        "action": "work_queue_active",
                        "work_items": int(total_items),
                        "active_work_item_id": int(active_leased_item[0]),
                    }
                try:
                    _schedule_scan_work_dispatch(scan_id)
                except Exception:
                    pass
                if not has_pending_work(db, scan_id):
                    recovery = dict(state.get("recovery") or {})
                    recovery["work_queue_finalization_requested_at"] = datetime.now().isoformat()
                    state["recovery"] = recovery
                    job.state_data = state
                    job.current_step = _step_with_phase(
                        state,
                        "Finalizacao automatica: fila terminal enviada ao Quality Gate",
                    )
                    job.next_retry_at = None
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source=source,
                        level="INFO",
                        message=(
                            "Scan orfao com fila totalmente terminal; "
                            "dispatcher acionado apenas para finalizacao/Quality Gate"
                        ),
                    ))
                    db.commit()
                    return {
                        "scan_id": scan_id,
                        "action": "work_queue_finalization_queued",
                        "work_items": int(total_items),
                    }
                job.status = "running"
                job.current_step = _step_with_phase(state, "Recuperacao automatica: retomando fila persistida")
                job.next_retry_at = None
                db.add(ScanLog(
                    scan_job_id=scan_id,
                    source=source,
                    level="WARNING",
                    message=(
                        "Scan orfao com capacity_work_queue detectado; "
                        "retomando dispatcher persistido em vez de re-disparar operador"
                    ),
                ))
                db.commit()
                return {
                    "scan_id": scan_id,
                    "action": "work_queue_resumed",
                    "work_items": int(total_items),
                }

        rec = dict(state.get("recovery") or {})
        count = int(rec.get("redrive_count") or 0)

        if count >= _SCAN_REDRIVE_MAX:
            job.status = "failed"
            job.current_step = _step_with_phase(state, "Falha definitiva: scan orfao apos multiplos re-disparos")
            job.next_retry_at = None
            job.last_error = (
                f"Recuperacao automatica esgotada apos {count} re-disparos sem progresso "
                f"(origem={source})"
            )
            db.add(ScanLog(
                scan_job_id=scan_id, source=source, level="ERROR",
                message=f"Re-disparo automatico esgotado em {count} tentativas; scan marcado como failed",
            ))
            db.commit()
            return {"scan_id": scan_id, "action": "failed_budget", "redrive_count": count}

        res = ensure_scan_chain_running(scan_id, mode=mode)
        if not res.get("enqueued"):
            # Corrida: o lock surgiu entre a checagem e o dispatch → já há execução.
            return {"scan_id": scan_id, "action": "chain_alive", "reason": res.get("reason")}

        rec["redrive_count"] = count + 1
        rec["last_redrive_source"] = source
        state["recovery"] = rec
        job.state_data = state
        job.status = "queued"
        job.current_step = _step_with_phase(state, "Recuperacao automatica: re-disparando execucao")
        job.next_retry_at = None
        db.add(ScanLog(
            scan_job_id=scan_id, source=source, level="WARNING",
            message=(
                f"Scan orfao re-disparado automaticamente "
                f"(recuperacao {count + 1}/{_SCAN_REDRIVE_MAX}, origem={source})"
            ),
        ))
        db.commit()
        return {"scan_id": scan_id, "action": "redriven", "redrive_count": count + 1,
                "task_id": res.get("task_id")}
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        return {"scan_id": scan_id, "action": "error", "error": str(exc)}
    finally:
        db.close()


def _run_scan_with_retry(
    task_ctx,
    scan_id: int,
    scan_mode: ScanMode,
    lock_wait: int = 0,
    *,
    phase_queue_task: bool = False,
) -> dict:
    _preflight = _scan_execution_preflight(scan_id)
    if _preflight is not None:
        return _preflight

    # ── Acquire the per-scan chain lock before doing any work ──────────────────
    _lock_token = uuid.uuid4().hex
    # Continuation tasks must participate in the same lock as entry/recovery
    # tasks.  Bypassing the lock for `_phase_queue_task=True` allowed several P01
    # continuations for one scan to execute concurrently and overwrite target_set
    # with whichever DNS snapshot committed last (scan #8/#9).
    _lock_r = _acquire_scan_chain_lock(scan_id, _lock_token)
    if _lock_r is False:
        _preflight = _scan_execution_preflight(scan_id)
        if _preflight is not None:
            return _preflight
        # Another task is actively executing this scan. This is either a legit
        # hand-off still tearing down, or a duplicate (watchdog/redelivery). Defer
        # briefly and retry; give up after N waits so duplicates die instead of
        # spinning forever.
        if int(lock_wait or 0) == 0:
            try:
                from app.services.recon_observability import emit_recon_event_standalone

                emit_recon_event_standalone(
                    scan_id,
                    "chain_lock_contended",
                    level="INFO",
                    phase_queue_task=bool(phase_queue_task),
                    action="defer_duplicate_or_handoff",
                    retry_in_seconds=8,
                )
            except Exception:
                pass
        if int(lock_wait or 0) < _SCAN_CHAIN_MAX_WAITS:
            try:
                task_ctx.apply_async(args=[scan_id], kwargs={"_lock_wait": int(lock_wait or 0) + 1}, countdown=8)
            except Exception:
                pass
            return {"ok": True, "skipped": True, "reason": "scan_chain_lock_held",
                    "scan_id": scan_id, "lock_wait": int(lock_wait or 0)}
        try:
            from app.services.recon_observability import emit_recon_event_standalone

            emit_recon_event_standalone(
                scan_id,
                "chain_lock_giveup",
                level="WARNING",
                phase_queue_task=bool(phase_queue_task),
                waits=int(lock_wait or 0),
                interpretation="duplicate task discarded after lock remained owned",
            )
        except Exception:
            pass
        return {"ok": True, "skipped": True, "reason": "scan_chain_lock_giveup", "scan_id": scan_id}

    # B1 — heartbeat de renovação: mantém o lock vivo enquanto a unit roda. Se o
    # worker morre, a thread morre junto → o lock expira em ≤TTL e a recuperação
    # re-dispara. _lock_r é o cliente redis (truthy) quando o lock foi de fato
    # adquirido; None = redis down (sem lock, nada a renovar).
    if _lock_r is None:
        try:
            from app.services.recon_observability import emit_recon_event_standalone

            emit_recon_event_standalone(
                scan_id,
                "chain_lock_fail_open",
                level="WARNING",
                phase_queue_task=bool(phase_queue_task),
                interpretation="Redis unavailable; chain continued without mutual exclusion",
            )
        except Exception:
            pass
    elif int(lock_wait or 0) > 0 or not phase_queue_task:
        try:
            from app.services.recon_observability import emit_recon_event_standalone

            emit_recon_event_standalone(
                scan_id,
                "chain_lock_acquired",
                level="INFO",
                phase_queue_task=bool(phase_queue_task),
                waits=int(lock_wait or 0),
                ttl_seconds=_SCAN_CHAIN_LOCK_TTL,
            )
        except Exception:
            pass
    _stop_renew = threading.Event()
    _renew_thread = None
    if _lock_r not in (None, False):
        def _renew_chain_lock():
            from app.services.scan_work_queue import _redis_client
            while not _stop_renew.wait(_SCAN_CHAIN_LOCK_RENEW):
                try:
                    r = _redis_client()
                    if _redis_value_text(r.get(_chain_lock_key(scan_id)) or "") == str(_lock_token):
                        r.expire(_chain_lock_key(scan_id), _SCAN_CHAIN_LOCK_TTL)
                    else:
                        break  # perdemos o lock (expirou/roubado) → para de renovar
                except Exception:
                    pass
        _renew_thread = threading.Thread(target=_renew_chain_lock, name=f"chainlock-{scan_id}", daemon=True)
        _renew_thread.start()

    try:
        return _run_scan_with_retry_locked(task_ctx, scan_id, scan_mode)
    finally:
        _stop_renew.set()
        _release_scan_chain_lock(_lock_r, scan_id, _lock_token)


def _recover_capacity_work_queue_after_scan_error(
    db: Session,
    job: ScanJob,
    error: str,
) -> dict[str, Any]:
    from app.models.models import ScanWorkItem

    state = dict(job.state_data or {})
    if state.get("parallel_engine") != "capacity_work_queue":
        return {"handled": False}
    counts = dict(
        db.query(ScanWorkItem.status, func.count(ScanWorkItem.id))
        .filter(ScanWorkItem.scan_job_id == int(job.id))
        .group_by(ScanWorkItem.status)
        .all()
    )
    total = sum(int(value or 0) for value in counts.values())
    if total <= 0:
        return {"handled": False}
    active = sum(
        int(value or 0)
        for status, value in counts.items()
        if str(status or "") in {"queued", "retry", "dispatched", "running", "submitted", "blocked"}
    )
    state["work_queue_counts"] = counts
    recovery = dict(state.get("recovery") or {})
    recovery["last_scan_task_error_recovered_at"] = datetime.now().isoformat()
    recovery["last_scan_task_error"] = str(error or "")[:500]
    recovery["last_scan_task_error_work_queue_counts"] = counts
    state["recovery"] = recovery
    job.status = "running"
    job.last_error = None
    job.next_retry_at = None
    job.current_step = (
        "Finalizacao automatica: fila terminal enviada ao Quality Gate"
        if active == 0
        else "Recuperacao automatica: retomando fila persistida"
    )
    job.state_data = state
    db.add(ScanLog(
        scan_job_id=job.id,
        source="worker.retry",
        level="WARNING",
        message=(
            "scan_task_error_recovered_by_capacity_work_queue "
            f"active={active} total={total} error={str(error or '')[:300]}"
        )[:2000],
    ))
    return {"handled": True, "capacity_work_queue_recovered": True, "counts": counts}


def _run_scan_with_retry_locked(task_ctx, scan_id: int, scan_mode: ScanMode) -> dict:
    db: Session = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return {"ok": False, "error": "scan not found", "retryable": False}

        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            return _halted_scan_result(job.status)
        if str(job.status or "").lower() in {"completed", "completed_with_gaps"}:
            db.add(
                ScanLog(
                    scan_job_id=scan_id,
                    source="worker.retry",
                    level="WARNING",
                    message="tarefa_tardia_ignorada status=completed",
                )
            )
            job.last_error = None
            job.next_retry_at = None
            db.commit()
            return {"ok": True, "scan_id": scan_id, "status": "completed", "late_error_ignored": True}

        retry_enabled, max_attempts, delay_seconds = _get_scan_retry_policy(db, job.owner_id)
        if not retry_enabled:
            max_attempts = 1

        attempt = int(getattr(task_ctx.request, "retries", 0)) + 1
        attempt = max(1, attempt)

        previous_status = str(job.status or "").lower()
        previous_step = str(job.current_step or "").strip()
        job.retry_attempt = attempt
        job.retry_max = max_attempts
        if (
            previous_status not in {"running"}
            or not previous_step
            or previous_step.startswith("Iniciando grafo")
            or previous_step.startswith("Execucao tentativa")
        ):
            job.current_step = f"Execucao tentativa {attempt}/{max_attempts}"
        db.add(
            ScanLog(
                scan_job_id=scan_id,
                source="worker.retry",
                level="INFO",
                message=f"Tentativa {attempt}/{max_attempts} iniciada (modo={scan_mode})",
            )
        )
        db.commit()
    finally:
        db.close()

    result = _execute_scan(scan_id, scan_mode)
    if result.get("ok"):
        return result

    if not result.get("retryable"):
        return result

    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return result

        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            return _halted_scan_result(job.status)

        capacity_recovery = _recover_capacity_work_queue_after_scan_error(
            db,
            job,
            str(result.get("error") or ""),
        )
        if capacity_recovery.get("handled"):
            db.commit()
            _schedule_scan_work_dispatch(scan_id, countdown=1)
            return {
                "ok": True,
                "scan_id": scan_id,
                "scan_mode": scan_mode,
                "retryable": False,
                **capacity_recovery,
            }

        retry_enabled, max_attempts, delay_seconds = _get_scan_retry_policy(db, job.owner_id)
        if not retry_enabled:
            max_attempts = 1
        attempt = int(getattr(task_ctx.request, "retries", 0)) + 1

        if attempt < max_attempts:
            max_delay = int(delay_seconds * 8)
            exponential_delay = int(min(max_delay, delay_seconds * (2 ** max(0, attempt - 1))))
            jitter = random.randint(0, max(1, min(15, delay_seconds // 2)))
            countdown = exponential_delay + jitter
            next_retry_at = datetime.now() + timedelta(seconds=countdown)
            job.status = "retrying"
            job.next_retry_at = next_retry_at
            job.current_step = f"Retry agendado ({attempt + 1}/{max_attempts})"
            job.last_error = result.get("error", "falha desconhecida")
            db.add(
                ScanLog(
                    scan_job_id=scan_id,
                    source="worker.retry",
                    level="WARNING",
                    message=(
                        f"Falha na tentativa {attempt}/{max_attempts}: {result.get('error', 'erro')} | "
                        f"novo retry em {countdown}s"
                    ),
                )
            )
            db.commit()
            raise task_ctx.retry(exc=Exception(result.get("error", "scan failed")), countdown=countdown)

        if str(job.status or "").lower() in SUCCESS_TERMINAL_SCAN_STATUSES:
            # Defense in depth alongside the same check in _execute_scan's
            # exception handler: whatever reached retry-exhaustion here, the
            # scan itself is already recorded as successfully finished --
            # never let a doomed retry loop clobber that back to "failed".
            db.add(
                ScanLog(
                    scan_job_id=scan_id,
                    source="worker.retry",
                    level="WARNING",
                    message=(
                        f"retry_exhaustion_ignored status={job.status} attempts={attempt}/{max_attempts} — "
                        "scan already finished successfully; not overwriting to failed"
                    ),
                )
            )
            db.commit()
            return {"ok": True, "scan_id": scan_id, "scan_mode": scan_mode, "retryable": False}

        job.status = "failed"
        job.next_retry_at = None
        job.current_step = f"Falha definitiva apos {attempt}/{max_attempts} tentativas"
        db.add(
            ScanLog(
                scan_job_id=scan_id,
                source="worker.retry",
                level="ERROR",
                message=f"Retry esgotado em {attempt}/{max_attempts} tentativas",
            )
        )
        db.commit()
        return result
    finally:
        db.close()


# ──────────────────────────────────────────────────────────────────────────────
# Tasks orquestradoras publicas — uma por modo de execucao
# ──────────────────────────────────────────────────────────────────────────────

def _persist_autonomy_audit_log(db: Session, scan_id: int, final_state: dict[str, Any]) -> None:
    """Persiste dados de autonomy (notes, todos, actions, observations, errors) em ScanAuditLog"""
    try:
        autonomy_notes = final_state.get("autonomy_notes", [])
        autonomy_todos = final_state.get("autonomy_todos", [])
        autonomy_actions = final_state.get("autonomy_actions", [])
        autonomy_observations = final_state.get("autonomy_observations", [])
        autonomy_errors = final_state.get("autonomy_errors", [])
        
        iteration = int(final_state.get("loop_iteration", 0))
        
        # Persiste notes
        for note in autonomy_notes:
            db.add(ScanAuditLog(
                scan_job_id=scan_id,
                iteration=note.get("iteration", iteration),
                node_name=note.get("phase", "supervisor"),
                entry_type="note",
                content=f"{note.get('text', '')} | ts: {note.get('ts', '')}",
            ))
        
        # Persiste todos
        for todo in autonomy_todos:
            db.add(ScanAuditLog(
                scan_job_id=scan_id,
                iteration=todo.get("iteration", iteration),
                node_name="supervisor",
                entry_type="todo",
                content=f"[{todo.get('priority', 'medium')}] {todo.get('title', '')} | status: {todo.get('status', 'open')}",
            ))
        
        # Persiste actions
        for action in autonomy_actions:
            db.add(ScanAuditLog(
                scan_job_id=scan_id,
                iteration=action.get("iteration", iteration),
                node_name="supervisor",
                entry_type="action",
                content=f"{action.get('action', '')} | data: {json.dumps(action.get('data', {}))}",
            ))
        
        # Persiste observations
        for obs in autonomy_observations:
            db.add(ScanAuditLog(
                scan_job_id=scan_id,
                iteration=obs.get("iteration", iteration),
                node_name=obs.get("source", "unknown"),
                entry_type="observation",
                content=obs.get("text", ""),
            ))
        
        # Persiste errors
        for error in autonomy_errors:
            db.add(ScanAuditLog(
                scan_job_id=scan_id,
                iteration=error.get("iteration", iteration),
                node_name=error.get("source", "unknown"),
                entry_type="error",
                content=error.get("text", ""),
            ))
        
        db.commit()
    except Exception as e:
        print(f"Erro ao persistir autonomy audit log: {e}")


@celery.task(bind=True, name="run_scan_job_unit", queue=SCAN_UNIT_QUEUE)
def run_scan_job_unit(self, scan_id: int, _lock_wait: int = 0, _phase_queue_task: bool = False):
    """
    Task para scans UNITARIOS (execucao manual/pontual).
    Consumida exclusivamente pelos workers 'worker_unit' no docker-compose.
    Prioridade alta | concurrency=1 | escopo focado.
    """
    return _run_scan_with_retry(self, scan_id, "unit", lock_wait=_lock_wait, phase_queue_task=bool(_phase_queue_task))


@celery.task(bind=True, name="run_scan_target_subset", queue=SCAN_PARALLEL_QUEUE, ignore_result=True)
def run_scan_target_subset(self, scan_id: int, target: str):
    """Parallel fan-out: process P02-P22 for ONE target inside an ongoing scan.

    Dispatched by the main scan when state.parallelize is True, after P01 has
    built the target_set. Each subtask processes its target's phases and
    persists findings/ledgers idempotently to the same scan_job row.
    """
    from app.db.session import SessionLocal
    from app.models.models import ScanJob, ScanLog
    from app.services.offensive_operator_runner import _run_target_phases_subset
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return {"error": f"scan {scan_id} not found"}
        db.add(ScanLog(scan_job_id=scan_id, source="offensive-operator", level="INFO",
                       message=f"parallel_subtask started target={target}"))
        db.commit()
        return _run_target_phases_subset(db, job, target)
    finally:
        db.close()


@celery.task(name="correlate_tech_vulns", queue=SCAN_PARALLEL_QUEUE, ignore_result=True)
def correlate_tech_vulns(scan_id: int, target: str, tool_name: str, work_item_id: int):
    """Correlate detected technologies with CVEs and queue targeted nuclei scans."""
    from app.db.session import SessionLocal
    from app.services.tech_vuln_correlator import correlate_tech_vulns as _correlate

    db = SessionLocal()
    try:
        return _correlate(db, scan_id, target, tool_name, work_item_id)
    except Exception as exc:  # noqa: BLE001
        import logging
        logging.getLogger(__name__).warning("correlate_tech_vulns error scan=%s: %s", scan_id, exc)
        return {"error": str(exc)}
    finally:
        db.close()


@celery.task(name="refresh_pentest_inventory", ignore_result=True)
def refresh_pentest_inventory(scan_id: int, _inventory_token: str | None = None):
    """Run scan-wide hypothesis/coverage analysis outside the poll consumer."""
    pending_key = f"pentest_inventory_pending:{int(scan_id)}"
    if _inventory_token and not _singleflight_claim(pending_key, _inventory_token):
        return {"scan_id": scan_id, "skipped": "stale_inventory_token"}
    try:
        from app.services.scan_work_queue import _redis_client

        _redis_client().set(
            f"pentest_inventory_cooldown:{int(scan_id)}",
            datetime.now().isoformat(),
            ex=max(30, int(os.getenv("PENTEST_INVENTORY_REFRESH_COOLDOWN_SECONDS", "120"))),
        )
    except Exception:
        pass

    from app.db.session import SessionLocal
    from app.models.models import ScanJob, ScanLog

    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == int(scan_id)).first()
        if not job or _scan_is_terminal(job.status):
            return {"scan_id": scan_id, "skipped": "scan_missing_or_terminal"}

        from app.services.surface_reanalysis_orchestrator import run_surface_reanalysis

        reanalysis = run_surface_reanalysis(
            db,
            job,
            trigger="inventory_refresh",
            execution_context=str((job.state_data or {}).get("current_surface") or "external"),
            drain_batch_size=80,
        )
        drain = dict(reanalysis.get("drain") or {})
        db.add(ScanLog(
            scan_job_id=job.id,
            source="pentest-inventory",
            level="INFO",
            message=(
                f"inventory_refresh hypotheses={reanalysis.get('hypotheses_created_or_seen', 0)} "
                f"coverage={(reanalysis.get('coverage') or {}).get('coverage_percent')} drain={drain}"
            )[:2000],
        ))
        db.commit()
        if int(drain.get("scheduled") or 0) > 0:
            _schedule_scan_work_dispatch(job.id, countdown=1)
        return {
            "scan_id": job.id,
            "reanalysis": reanalysis,
            "hypotheses": {"hypotheses_created_or_seen": reanalysis.get("hypotheses_created_or_seen", 0)},
            "coverage": reanalysis.get("coverage") or {},
            "drain": drain,
        }
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        try:
            db.add(ScanLog(
                scan_job_id=int(scan_id),
                source="pentest-inventory",
                level="WARNING",
                message=f"inventory_refresh_failed error={exc!s}"[:2000],
            ))
            db.commit()
        except Exception:
            db.rollback()
        return {"scan_id": scan_id, "error": str(exc)[:500]}
    finally:
        db.close()


@celery.task(name="run_business_logic_analysis_postprocess", ignore_result=True)
def run_business_logic_analysis_postprocess(
    scan_id: int,
    item_id: int,
    target: str,
    _postprocess_token: str | None = None,
):
    """Run per-target active business-logic analysis outside the poll queue."""
    import hashlib
    from app.db.session import SessionLocal
    from app.models.models import ScanJob, ScanLog

    target_key = hashlib.sha256(str(target).encode()).hexdigest()[:20]
    pending_key = f"business_logic_pending:{int(scan_id)}:{target_key}"
    if _postprocess_token and not _singleflight_claim(pending_key, _postprocess_token):
        return {"scan_id": scan_id, "item_id": item_id, "skipped": "stale_postprocess_token"}

    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == int(scan_id)).first()
        if not job or _scan_is_terminal(job.status):
            return {"scan_id": scan_id, "item_id": item_id, "skipped": "scan_missing_or_terminal"}
        done_key = f"bla_done_{target}"
        if dict(job.state_data or {}).get(done_key):
            return {"scan_id": scan_id, "item_id": item_id, "skipped": "already_completed"}

        from app.services.business_logic_analyzer import run_business_logic_scan

        db.add(ScanLog(
            scan_job_id=job.id,
            source="business-logic",
            level="INFO",
            message=f"business_logic_started item={item_id} target={target}",
        ))
        db.commit()
        result = run_business_logic_scan(db, job.id, target_domains=[target], max_domains=1)
        job = _patch_scan_state(db, job.id, {done_key: True}) or job
        db.add(ScanLog(
            scan_job_id=job.id,
            source="business-logic",
            level="INFO",
            message=(
                f"business_logic_finished item={item_id} target={target} "
                f"findings={result.get('total_findings', 0)}"
            )[:2000],
        ))
        db.commit()
        return {"scan_id": job.id, "item_id": item_id, "target": target, "result": result}
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        try:
            db.add(ScanLog(
                scan_job_id=int(scan_id),
                source="business-logic",
                level="WARNING",
                message=f"business_logic_failed item={item_id} target={target} error={exc!s}"[:2000],
            ))
            db.commit()
        except Exception:
            db.rollback()
        return {"scan_id": scan_id, "item_id": item_id, "error": str(exc)[:500]}
    finally:
        db.close()


def _schedule_business_logic_analysis(
    scan_id: int,
    item_id: int,
    target: str,
    *,
    countdown: int = 3,
    queue: str = "worker.unit.reporting",
) -> bool:
    """Schedule one on-demand business-logic analysis per scan/target.

    This remains available for explicit/manual workflows, but it is not used as
    an automatic duplicate trigger from the poll path.
    """
    import hashlib

    target_key = hashlib.sha256(str(target).encode()).hexdigest()[:20]
    key = f"business_logic_pending:{int(scan_id)}:{target_key}"
    return _singleflight_publish(
        key,
        countdown=countdown,
        ttl_seconds=3600,
        publish=lambda token: run_business_logic_analysis_postprocess.apply_async(
            args=[int(scan_id), int(item_id), str(target)],
            kwargs={"_postprocess_token": token},
            queue=queue,
            countdown=countdown,
        ),
    )


@celery.task(name="run_scan_postprocessor", queue="worker.unit.reporting", ignore_result=True)
def run_scan_postprocessor(
    scan_id: int,
    item_id: int,
    kind: str,
    target: str,
    _postprocess_token: str | None = None,
):
    """Run heavy optional hooks outside the work-item poll critical path."""
    pending_key = f"scan_postprocessor_pending:{int(scan_id)}:{kind}:{target}"
    if not _singleflight_claim(pending_key, _postprocess_token):
        return {"skipped": True, "reason": "stale_postprocessor_token"}
    running_key = f"scan_postprocessor_running:{int(scan_id)}:{kind}:{target}"
    redis_client = None
    try:
        from app.services.scan_work_queue import _redis_client

        redis_client = _redis_client()
        if not redis_client.set(running_key, str(item_id), nx=True, ex=3600):
            return {"skipped": True, "reason": "postprocessor_already_running"}
    except Exception:
        redis_client = None

    db = SessionLocal()
    result: dict[str, Any] = {}
    try:
        from app.models.models import ScanWorkItem

        job = db.query(ScanJob).filter(ScanJob.id == int(scan_id)).first()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == int(item_id)).first()
        if not job or not item:
            return {"skipped": True, "reason": "scan_or_item_missing"}
        _set_scan_postprocessor_status(
            db, scan_id, kind, target, "running", item_id=item_id
        )
        db.add(ScanLog(
            scan_job_id=job.id,
            source="postprocessor",
            level="INFO",
            message=f"postprocessor_started kind={kind} item={item_id} target={target}"[:2000],
        ))
        db.commit()

        if kind == "identity_provisioning":
            from app.services.offensive_operator_runner import (
                _ensure_autonomous_self_registration_once,
            )

            result = _ensure_autonomous_self_registration_once(db, job, target)
        elif kind == "multi_identity":
            from app.services.multi_identity_tester import run_multi_identity_test

            result = run_multi_identity_test(db, job, target)
        elif kind == "llm_operator":
            from app.services.llm_operator import run_llm_operator

            result = run_llm_operator(db, job)
        elif kind == "js_pollution":
            from app.services.js_pollution_analyzer import run_js_pollution_scan

            result = run_js_pollution_scan(db, job.id, target_domains=[target], max_domains=1)
        elif kind == "exploit_chain":
            try:
                from app.services.attack_graph import build_attack_graph

                graph = build_attack_graph(db, job.id)
            except Exception:
                graph = {}
            from app.services.exploit_chain import correlate_chains

            chains = correlate_chains(db, job.id)
            result = {"graph": graph, "chains": chains}
        elif kind == "surface_expansion":
            result = _run_surface_expansion_postprocessor(db, job, item)
        elif kind == "zap":
            from app.services.zap_scanner import (
                is_zap_available,
                run_zap_active_scan,
                run_zap_ajax_spider,
                run_zap_api_scan,
                run_zap_baseline,
            )

            if not is_zap_available():
                result = {"status": "skipped", "reason": "zap_unavailable"}
            else:
                state = dict(job.state_data or {})
                url = target if str(target).startswith("http") else f"https://{target}"
                target_l = str(target).lower()
                crown_hosts = {
                    str(c.get("host") if isinstance(c, dict) else c).lower()
                    for c in state.get("crown_jewels") or []
                }
                high_value = target_l in crown_hosts or any(
                    token in target_l
                    for token in ("bank", "invoice", "pay", "auth", "sso", "login", "admin", "token", "api", "account")
                )
                active_count = int(state.get("zap_active_count") or 0)
                execution_context = str(getattr(item, "execution_context", "external") or "external").lower()
                auth_headers: dict[str, str] = {}
                if execution_context == "internal":
                    try:
                        from app.services.zap_scanner import resolve_zap_auth_headers

                        auth_headers = resolve_zap_auth_headers(db, job, state) or {}
                    except Exception:
                        pass
                # ZAP calls are slow network operations. Accessing job.state_data
                # after the start commit opens a new SQLAlchemy transaction; close
                # it before talking to ZAP so scan_jobs is not locked while the
                # scanner runs.
                try:
                    db.commit()
                except Exception:
                    db.rollback()
                item_meta = dict(getattr(item, "item_metadata", None) or {})
                if str(item.tool_name or "").strip().lower() == "zap-api":
                    result = run_zap_api_scan(
                        url,
                        openapi_url=str(item_meta.get("openapi_url") or item_meta.get("swagger_url") or ""),
                        auth_headers=auth_headers or None,
                        scan_id=job.id,
                        openapi_file=str(item_meta.get("openapi_file") or ""),
                    )
                    patch = {}
                elif high_value and active_count < 8:
                    result = run_zap_active_scan(url, auth_headers=auth_headers or None, scan_id=job.id)
                    patch = {"zap_active_count": active_count + 1}
                else:
                    result = run_zap_baseline(url, auth_headers=auth_headers or None, scan_id=job.id)
                    patch = {}
                # G1 always receives a browser-backed spider so authenticated
                # SPA routes are not limited to links visible in static HTML.
                tech_text = " ".join(str(value) for value in list(job.tech_stack or [])).lower()
                if execution_context == "internal" or any(token in tech_text for token in ("react", "vue", "angular", "next", "nuxt")):
                    ajax_result = run_zap_ajax_spider(url, auth_headers=auth_headers or None, scan_id=job.id)
                    result["ajax_spider"] = ajax_result
                    result["discovered_urls"] = sorted(set(
                        list(result.get("discovered_urls") or [])
                        + list(ajax_result.get("discovered_urls") or [])
                    ))[:1000]
                    result["findings"] = list(result.get("findings") or []) + list(ajax_result.get("findings") or [])
                try:
                    from app.services.crawler_result_normalizer import normalize_crawler_result

                    normalize_crawler_result(
                        db,
                        job,
                        target=url,
                        tool_name="zap-ajax" if result.get("ajax_spider") else str(result.get("scan_type") or "zap-baseline"),
                        result={
                            "parsed_result": {"urls": list(result.get("discovered_urls") or [])},
                            "stdout": "\n".join(str(value) for value in list(result.get("discovered_urls") or [])),
                        },
                        auth_context="authenticated" if execution_context == "internal" else "anonymous",
                        execution_context=execution_context,
                    )
                except Exception as exc:
                    db.add(ScanLog(
                        scan_job_id=job.id,
                        source="zap",
                        level="WARNING",
                        message=f"zap_inventory_normalization_failed context={execution_context} error={exc!s}"[:2000],
                    ))
                findings = [
                    finding for finding in list(result.get("findings") or [])
                    if str(finding.get("title") or "").strip().lower() not in {"", "zap finding", "[zap]", "zap"}
                    or bool((finding.get("details") or {}).get("cwe_id"))
                ]
                if findings:
                    from app.services.findings_extractor import persist_finding_dicts

                    result["findings_created"] = persist_finding_dicts(
                        db,
                        job,
                        findings,
                        default_tool=str(result.get("scan_type") or "zap-baseline"),
                        default_target=target,
                        source_item=None,
                    )
                patch.update({
                    f"zap_done_{target}": True,
                    "zap_run_count": int(state.get("zap_run_count") or 0) + 1,
                })
                _patch_scan_state(db, job.id, patch)
        else:
            _set_scan_postprocessor_status(
                db, scan_id, kind, target, "skipped", item_id=item_id,
                error=f"unknown_postprocessor:{kind}",
            )
            db.commit()
            return {"skipped": True, "reason": f"unknown_postprocessor:{kind}"}

        outcome, outcome_reason = _postprocessor_outcome_from_result(result)
        _finish_scan_postprocessor_state(
            db, scan_id, kind, target, outcome, item_id=item_id,
            error=outcome_reason if outcome == "skipped" else "",
            done=True,
        )
        db.add(ScanLog(
            scan_job_id=job.id,
            source="postprocessor",
            level="INFO",
            message=f"postprocessor_finished kind={kind} item={item_id} target={target}"[:2000],
        ))
        db.commit()
        return {"scan_id": scan_id, "item_id": item_id, "kind": kind, "result": result}
    except Exception as exc:  # noqa: BLE001
        try:
            db.rollback()
            _set_scan_postprocessor_status(
                db, scan_id, kind, target, "failed", item_id=item_id, error=str(exc)
            )
            db.add(ScanLog(
                scan_job_id=int(scan_id),
                source="postprocessor",
                level="WARNING",
                message=f"postprocessor_failed kind={kind} item={item_id} target={target} error={exc!s}"[:2000],
            ))
            db.commit()
        except Exception as write_exc:  # noqa: BLE001
            # The original session may be unusable (e.g. the DB connection
            # itself dropped mid-flight) -- a bare swallow here left the
            # ledger permanently stuck "pending" with no failure recorded
            # anywhere, since the log-based self-heal in
            # _reconcile_postprocessor_ledger_from_logs has nothing to read.
            # Retry the status write on a fresh session so the ledger always
            # gets a terminal entry, and always log the write failure itself.
            logger.warning(
                "postprocessor_failure_write_failed kind=%s item=%s target=%s "
                "scan_id=%s original_error=%s write_error=%s",
                kind, item_id, target, scan_id, exc, write_exc,
            )
            try:
                db.rollback()
            except Exception:
                pass
            fresh_db = SessionLocal()
            try:
                _set_scan_postprocessor_status(
                    fresh_db, scan_id, kind, target, "failed", item_id=item_id, error=str(exc)
                )
                fresh_db.add(ScanLog(
                    scan_job_id=int(scan_id),
                    source="postprocessor",
                    level="WARNING",
                    message=f"postprocessor_failed kind={kind} item={item_id} target={target} error={exc!s}"[:2000],
                ))
                fresh_db.commit()
            except Exception as retry_exc:  # noqa: BLE001
                fresh_db.rollback()
                logger.error(
                    "postprocessor_failure_write_retry_failed kind=%s item=%s target=%s "
                    "scan_id=%s error=%s",
                    kind, item_id, target, scan_id, retry_exc,
                )
            finally:
                fresh_db.close()
        return {"scan_id": scan_id, "item_id": item_id, "kind": kind, "error": str(exc)[:500]}
    finally:
        db.close()
        if redis_client is not None:
            try:
                redis_client.delete(running_key)
            except Exception:
                pass
        try:
            _schedule_scan_work_dispatch(int(scan_id), countdown=1)
        except Exception:
            pass


def _p09_gate_release_targets(qualified_targets: list[str]) -> list[str]:
    """Keep P09 findings as a priority signal, not an authorization gate."""
    return list(qualified_targets)


@celery.task(name="dispatch_scan_work_items", queue=SCAN_PARALLEL_QUEUE, ignore_result=True)
def dispatch_scan_work_items(
    scan_id: int,
    limit: int | None = None,
    _dispatch_token: str | None = None,
):
    """Capacity-aware dispatcher for persistent scan_work_items."""
    from app.db.session import SessionLocal
    from app.models.models import ExecutedToolRun, ScanJob, ScanLog, ScanWorkItem
    from app.services.scan_work_queue import (
        claim_work_items,
        finalize_orphaned_blocked_work_items,
        finalize_superseded_work_items,
        work_queue_counts,
    )

    _pending_key = f"dispatch_pending:{int(scan_id)}"
    if _dispatch_token:
        if not _singleflight_claim(_pending_key, _dispatch_token):
            return {"skipped": True, "reason": "stale_dispatch_token", "scan_id": scan_id}
    elif not _legacy_delivery_allowed(f"dispatch_legacy_guard:{int(scan_id)}", ttl=5):
        return {"skipped": True, "reason": "duplicate_legacy_dispatch", "scan_id": scan_id}

    # ── Distributed lock: prevent concurrent dispatchers for the same scan ──
    # Multiple dispatch chains accumulate after worker restarts, starving poll/execute
    # tasks of thread-pool slots.  A simple Redis SETNX lock ensures at most one
    # dispatch task is processing a given scan_id at any moment.
    _lock_key = f"dispatch_lock:{scan_id}"
    _lock_ttl = 45  # seconds — longer than the task itself (~6-8s) but short enough
    _r_lock = None
    try:
        from app.services.scan_work_queue import _redis_client as _rl_fn
        _r_lock = _rl_fn()
        _acquired = _r_lock.set(_lock_key, "1", nx=True, ex=_lock_ttl)
        if not _acquired:
            # This message may have consumed the canonical pending token. Keep
            # exactly one continuation alive after lock contention.
            _schedule_scan_work_dispatch(scan_id, limit, countdown=5)
            return {"skipped": True, "reason": "dispatch_lock_held", "scan_id": scan_id}
    except Exception:
        pass  # Redis unavailable — proceed without the lock (fail-open)

    db = SessionLocal()
    _release_external_after_commit = False
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return {"error": f"scan {scan_id} not found"}
        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            return {"scan_id": scan_id, "status": job.status, "paused": job.status == "paused"}
        if str(job.status or "").lower() == "blocked":
            from app.services.scan_work_queue import requeue_evidence_ready_work_items

            if requeue_evidence_ready_work_items(db, job):
                db.commit()
                db.refresh(job)
        if _scan_is_terminal(job.status):
            return {"scan_id": scan_id, "status": job.status, "terminal": True}

        # ── Gate reconciler (self-healing) ───────────────────────────────────────
        # The per-item gate-unblock hook lives in poll_scan_work_item, but items
        # marked terminal at SUBMIT time (e.g. MCP returns 'skipped' for a missing
        # tool) never get polled → the hook never fires → the gate stays closed →
        # downstream phases stall forever. This periodic reconciler is idempotent
        # and catches ALL cases: for each gate phase that is fully terminal, unblock
        # its dependents. Runs every dispatch cycle (~30s) so the flow self-heals.
        try:
            from app.services.scan_work_queue import (
                unblock_phase_items as _gr_unblock,
                _GATE_UNLOCKS as _gr_unlocks,
                triage_post_p09_injection as _gr_triage,
                qualified_targets_for_gate as _gr_qualified,
                repair_authenticated_deep_test_work_items as _gr_repair_g1_deep,
            )
            from app.models.models import ScanWorkItem as _GR_SWI
            from sqlalchemy import func as _gr_func
            _GR_TERM = ["completed", "done", "failed", "timeout", "skipped"]
            _gr_targets_set = {
                str(r[0])
                for r in db.query(_GR_SWI.target)
                .filter(_GR_SWI.scan_job_id == scan_id, ~_GR_SWI.target.like("__batch__%"))
                .distinct().all()
                if str(r[0] or "")
            }
            # Fully-batched scans may have no individual work-item row for a
            # target.  Reconciliation must use the durable batch membership too,
            # otherwise a completed P02/P06 batch cannot release those targets
            # after a worker restart between result persistence and gate opening.
            for (_gr_meta,) in (
                db.query(_GR_SWI.item_metadata)
                .filter(_GR_SWI.scan_job_id == scan_id, _GR_SWI.target.like("__batch__%"))
                .all()
            ):
                for _gr_target in dict(_gr_meta or {}).get("batch_targets") or []:
                    if str(_gr_target or ""):
                        _gr_targets_set.add(str(_gr_target))
            _gr_targets = sorted(_gr_targets_set)
            for _gate_pid in ("P02", "P06", "P09"):
                # Is this gate phase fully terminal (and has items)?
                _gp_query = db.query(_GR_SWI.target, _GR_SWI.status, _GR_SWI.item_metadata, _GR_SWI.last_error).filter(
                    _GR_SWI.scan_job_id == scan_id,
                    _GR_SWI.phase_id == _gate_pid,
                )
                if _gate_pid == "P02":
                    _gp_query = _gp_query.filter(_GR_SWI.tool_name.in_(["naabu", "nmap"]))
                elif _gate_pid == "P06":
                    _gp_query = _gp_query.filter(_GR_SWI.tool_name == "httpx")
                _gp_rows = _gp_query.all()
                if not _gp_rows:
                    continue
                # Terminalidade POR ALVO: uma onda degradada/morta de um alvo
                # não pode segurar o gate dos demais (scan #22: 10 itens P09 da
                # onda sem porta ficaram 'blocked' e, como o teste de gate era
                # global ao scan, P10-P20 do alvo qualificado ficaram presos até
                # o drain na finalização). Chaves canônicas sem scheme: o mesmo
                # alvo aparece como 'host:porta' e 'http://host:porta' em itens
                # de produtores diferentes (scan #24). Itens 'blocked' por
                # supervisor_broken_glass estão mortos (nunca rodam) — contam
                # como terminais para não segurar o gate para sempre.
                def _gate_terminal(_status: str, _err: str) -> bool:
                    if _status in _GR_TERM:
                        return True
                    return _status == "blocked" and str(_err or "").startswith("supervisor_broken_glass")

                def _canon_t(_t: str) -> str:
                    return str(_t or "").split("://", 1)[-1].rstrip("/").lower()

                _coverage: dict[str, list[bool]] = {}
                for _row_target, _row_status, _row_meta, _row_err in _gp_rows:
                    _row_targets = (
                        [str(t) for t in (dict(_row_meta or {}).get("batch_targets") or []) if str(t or "")]
                        if str(_row_target or "").startswith("__batch__")
                        else [str(_row_target or "")]
                    )
                    for _rt in _row_targets:
                        if _rt:
                            _coverage.setdefault(_canon_t(_rt), []).append(
                                _gate_terminal(str(_row_status or ""), str(_row_err or ""))
                            )
                _done_targets = [
                    t for t in _gr_targets
                    if _coverage.get(_canon_t(t)) and all(_coverage[_canon_t(t)])
                ]
                if not _done_targets:
                    continue  # nenhum alvo com gate totalmente terminal ainda
                # Are dependents still blocked? (avoid redundant work)
                _deps = _gr_unlocks.get(_gate_pid, [])
                if not _deps:
                    continue
                _blocked_deps = (
                    db.query(_gr_func.count(_GR_SWI.id))
                    .filter(
                        _GR_SWI.scan_job_id == scan_id,
                        _GR_SWI.phase_id.in_(_deps),
                        _GR_SWI.status == "blocked",
                    ).scalar() or 0
                )
                if _blocked_deps == 0:
                    continue
                # P09 is a positive priority signal, never a negative gate.
                # triage_post_p09_injection records the signal and preserves
                # independent methodologies even when Nuclei found nothing.
                # A former compatibility branch still used
                # `targets_with_findings` to release P10/P12/P13, contradicting
                # that policy and silently stranding business-logic, IDOR and
                # injection tests. Applicability/evidence contracts make the
                # per-tool decision after every qualified P09 target is released.
                _unb_targets = _gr_qualified(job.state_data, _gate_pid, _done_targets)
                if not _unb_targets and _gate_pid in {"P02", "P06"}:
                    continue
                if _gate_pid == "P09":
                    try:
                        _gr_triage(db, scan_id)
                    except Exception:
                        pass
                    try:
                        _gr_repair_g1_deep(db, job)
                    except Exception:
                        pass
                    _unb_targets = _p09_gate_release_targets(_unb_targets)
                _n = _gr_unblock(db, scan_id, _unb_targets, _gate_pid)
                if _n:
                    db.commit()
                    import logging as _grlog
                    _grlog.getLogger(__name__).info(
                        "gate_reconciler: scan=%d gate=%s fully-terminal → unblocked %d deps",
                        scan_id, _gate_pid, _n,
                    )
        except Exception as _gr_err:
            import logging as _grlog2
            _grlog2.getLogger(__name__).debug("gate_reconciler failed: %s", _gr_err)

        from app.services.work_item_contract import normalize_scan_work_item_contracts

        _contract_reconciliation = normalize_scan_work_item_contracts(db, scan_id)
        if _contract_reconciliation["normalized"]:
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="work-queue",
                level="INFO",
                message=(
                    f"work_item_contracts_reconciled normalized={_contract_reconciliation['normalized']} "
                    f"invalidated={_contract_reconciliation['invalidated']}"
                ),
            ))
            db.commit()

        from app.services.skill_activity_materializer import reconcile_completed_skill_activity_requeues

        if reconcile_completed_skill_activity_requeues(db, job):
            db.commit()
        from app.services.work_item_attempts import reconcile_terminal_attempt_states

        _terminal_attempts_reconciled = reconcile_terminal_attempt_states(db, scan_id)
        if _terminal_attempts_reconciled:
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="work-queue",
                level="INFO",
                message=f"terminal_attempts_reconciled count={_terminal_attempts_reconciled}",
            ))
            db.commit()
        item_ids = claim_work_items(db, scan_id, limit=limit)

        # ── Target priority scoring: exploitation phases first for targets with findings ──
        # Inspired by Pentest-Swarm-AI pheromone model + LuaN1aoAgent DAG parallelism.
        # Targets that already have HIGH/CRITICAL findings get their exploitation
        # items dispatched first — focuses worker slots on targets that matter most.
        if item_ids:
            try:
                from app.models.models import Finding as _FindingDisp, ScanWorkItem as _SWIDisp
                from sqlalchemy import func as _sfunc_disp

                # Count HIGH/CRITICAL findings per target in this scan
                _target_scores = dict(
                    db.query(
                        _FindingDisp.domain,
                        _sfunc_disp.count(_FindingDisp.id),
                    )
                    .filter(
                        _FindingDisp.scan_job_id == scan_id,
                        _FindingDisp.severity.in_(["critical", "high"]),
                        _FindingDisp.is_false_positive.is_(False),
                    )
                    .group_by(_FindingDisp.domain)
                    .all()
                )

                if _target_scores:
                    # Re-order item_ids: exploitation phases for high-score targets first
                    _EXPLOIT_PHASES = {"P10", "P11", "P12", "P13", "P14", "P17", "P19", "P20"}
                    _items_info = (
                        db.query(_SWIDisp.id, _SWIDisp.target, _SWIDisp.phase_id)
                        .filter(_SWIDisp.id.in_(item_ids))
                        .all()
                    )

                    _claimed_order = {int(item_id): idx for idx, item_id in enumerate(item_ids)}

                    def _item_priority(info: tuple) -> tuple[int, int, int]:
                        item_id, target, phase_id = info
                        target_score = _target_scores.get(str(target), 0)
                        phase_bonus = 100 if phase_id in _EXPLOIT_PHASES else 0
                        # Higher score = higher priority (sort ascending = lower first so negate)
                        return (-(target_score * 10 + phase_bonus), _claimed_order.get(int(item_id), 10**9), int(item_id))

                    _items_info_sorted = sorted(_items_info, key=_item_priority)
                    item_ids = [info[0] for info in _items_info_sorted]
            except Exception:
                pass  # Priority scoring failure is non-fatal

        _scan_mode = "scheduled" if str(getattr(job, "mode", "") or "").lower() == "scheduled" else "unit"
        _items_by_id = {
            int(row.id): row
            for row in db.query(ScanWorkItem)
            .filter(ScanWorkItem.id.in_(item_ids))
            .all()
        } if item_ids else {}
        _dispatch_queues: dict[str, int] = {}
        for item_id in item_ids:
            _queue = _work_item_execution_queue(_items_by_id.get(int(item_id)), _scan_mode)
            _dispatch_queues[_queue] = _dispatch_queues.get(_queue, 0) + 1
            execute_scan_work_item.apply_async(args=[item_id], queue=_queue)
        if _dispatch_queues:
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="work-queue",
                level="INFO",
                message=f"work_item_dispatch_queues {dict(sorted(_dispatch_queues.items()))}",
            ))
            db.commit()

        # ``dispatched`` rows depend on a volatile Celery message that is
        # published immediately after the durable DB claim.  If workers restart
        # in that gap, the row keeps a long lease but no task exists to execute
        # it.  Re-publish stale dispatched rows instead of waiting for lease
        # expiry; execute_scan_work_item's Redis lock prevents duplicate work.
        try:
            _rehydrate_orphaned_dispatched_work_items(db, scan_id, source="dispatcher")
            db.commit()
        except Exception as _dispatch_rehydrate_exc:
            import logging as _dispatch_rehydrate_log
            _dispatch_rehydrate_log.getLogger(__name__).debug(
                "dispatched_rehydration failed: %s", _dispatch_rehydrate_exc
            )

        # ── Auto-retry recoverable terminal items ───────────────────────────────
        # Runner timeouts, DB disconnects while persisting backend-local evidence
        # and stale-runner watchdog kills are infrastructure/transport failures,
        # not negative pentest evidence.  Leaving them terminal strands G1 before
        # the G0 handoff and makes the UI look "running" forever.
        try:
            from app.models.models import ScanWorkItem as _SWI_retry
            from datetime import datetime as _dt_retry

            _retried = 0
            _terminal_items = (
                db.query(_SWI_retry)
                .filter(
                    _SWI_retry.scan_job_id == scan_id,
                    _SWI_retry.status.in_(["timeout", "failed"]),
                )
                .order_by(_SWI_retry.priority.asc(), _SWI_retry.updated_at.asc(), _SWI_retry.id.asc())
                .limit(200)
                .all()
            )
            for _ti in _terminal_items:
                _err = str(_ti.last_error or "")
                _recoverable = (
                    str(_ti.status or "") == "timeout"
                    or _is_recoverable_runner_infra_error(_err)
                    or _is_transient_worker_error(_err)
                    or "watchdog marked stale running job" in _err
                    or "lease_expired_max_attempts" in _err and str(_ti.tool_name or "").startswith("skill-probe")
                )
                if not _recoverable:
                    continue
                _attempts = int(_ti.attempts or 0)
                _max_attempts = int(_ti.max_attempts or 1)
                if _attempts >= _max_attempts and _max_attempts < 3:
                    _ti.max_attempts = _attempts + 1
                    _max_attempts = int(_ti.max_attempts or _max_attempts)
                if _attempts >= _max_attempts:
                    continue
                _ti.status = "queued"
                _ti.lease_until = None
                _ti.finished_at = None
                _ti.last_error = f"[auto-retry recoverable terminal attempt {_ti.attempts}: {_err[:180]}]"
                _ti.updated_at = _dt_retry.utcnow()
                _retried += 1
            if _retried:
                import logging as _retry_log
                _retry_log.getLogger(__name__).info(
                    "auto_retry_recoverable_terminals: scan=%d requeued=%d items", scan_id, _retried
                )
        except Exception as _retry_exc:
            import logging as _retry_log2
            _retry_log2.getLogger(__name__).debug("auto_retry_timeouts failed: %s", _retry_exc)
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "error": "scan_missing_after_auto_retry_rollback"}

        # ── Poller rehydration ────────────────────────────────────────────────
        # A submitted item is durable DB state, but its poll task is just a
        # volatile Celery message. If a worker restarts after submitting to Kali
        # and before the next poll is acknowledged, the item can stay submitted
        # forever even though the dispatcher is alive. Recreate stale pollers
        # from the DB source of truth every dispatch cycle.
        try:
            _rehydrate_stale_work_item_pollers(db, scan_id, source="dispatcher")
        except Exception as _poll_rehydrate_exc:
            import logging as _poll_rehydrate_log
            _poll_rehydrate_log.getLogger(__name__).debug(
                "poller_rehydration failed: %s", _poll_rehydrate_exc
            )
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "error": "scan_missing_after_poller_rehydration_rollback"}

        # If the executable queue has drained and only gate-blocked items remain,
        # those items can no longer be unblocked by a future phase completion.
        # Finalize them here so scans do not loop forever at 98-99%.
        #
        # Deliberately NOT gated on _scan_work_producers_sealed: a blocked item's
        # gate depends only on its OWN target's earlier-phase result, never on
        # whether other explicit-inventory batches have been seeded yet. Gating
        # on "sealed" deadlocked multi-batch explicit-target-inventory scans —
        # batch 2 only seeds once has_pending_work()/​_has_active sees zero
        # blocked items, but this finalizer (the only thing that clears them)
        # never ran because producers weren't sealed, which itself required
        # batch 2 to have already seeded. finalize_orphaned_blocked_work_items
        # already no-ops safely whenever any active work remains scan-wide, so
        # it's always safe to call here regardless of seal state.
        _superseded = finalize_superseded_work_items(db, scan_id)
        _orphaned_blocked = finalize_orphaned_blocked_work_items(db, scan_id)
        if _superseded or _orphaned_blocked:
            db.commit()

        executable_left = db.query(func.count(ScanWorkItem.id)).filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status.in_(["queued", "retry", "dispatched", "running", "submitted"]),
        ).scalar() or 0
        supervisor_blocked = db.query(func.count(ScanWorkItem.id)).filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status == "blocked",
            ~ScanWorkItem.last_error.like("waiting_for:%"),
            ~ScanWorkItem.last_error.like("superseded_by_replan:%"),
        ).scalar() or 0
        if int(executable_left) == 0 and int(supervisor_blocked) > 0:
            # These blocked items are TERMINAL and unactionable: the runtime
            # supervisor already spent its recovery budget (supervisor_broken_glass:*
            # — attempts exhausted, no alternate capability, impossible_state).
            # Dead-ending the whole scan in status="blocked" with nothing
            # scheduled to ever look at it again stranded scans at ~98% needing a
            # manual POST /scans/{id}/finalize (confirmed live: scans #2/#4/#6).
            # Record them as gaps and auto-complete with gaps instead — the same
            # outcome the operator finalize gives, every collected finding kept.
            # (Matches the quality-gate hard-block's own auto-finalize policy.)
            state = dict(job.state_data or {})
            state["broken_glass"] = {"status": "auto_finalized", "blocked_work_items": int(supervisor_blocked), "at": datetime.now().isoformat()}
            state["completion_source"] = "broken_glass_autofinalized"
            state["quality_gate_active"] = False
            state["quality_gate_blocked"] = False
            job.state_data = state
            job.status = "completed_with_gaps"
            job.mission_progress = 100
            job.current_step = f"Concluído com gaps · {int(supervisor_blocked)} item(ns) sem ação automática (broken glass)"
            job.last_error = None
            job.next_retry_at = None
            job.updated_at = datetime.now()
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="supervisor",
                level="WARNING",
                message=(
                    f"Broken glass auto-finalizado: {int(supervisor_blocked)} item(ns) terminais sem "
                    "ação automática registrados como gaps; scan concluído como completed_with_gaps, "
                    "achados preservados."
                )[:2000],
            ))
            db.commit()
            # O caminho broken-glass também finaliza o scan: sem o sweep, todos
            # os candidates/hypothesis órfãos ficam sem adjudicação (scan #18:
            # 61 findings candidate nunca processados por causa desta falha).
            try:
                from app.workers.tasks import sweep_orphan_candidates
                sweep_orphan_candidates.apply_async(args=[int(scan_id)], countdown=30)
            except Exception:
                pass
            return {"claimed": len(item_ids), "status": "completed_with_gaps", "broken_glass_gaps": int(supervisor_blocked)}

        counts = work_queue_counts(db, scan_id)
        state = dict(job.state_data or {})
        try:
            if (
                str(state.get("execution_plan") or "") == "internal_then_external"
                and not bool(state.get("external_released_after_internal"))
                and bool(state.get("external_release_pending"))
            ):
                _internal_counts = dict(
                    db.query(ScanWorkItem.status, func.count(ScanWorkItem.id))
                    .filter(
                        ScanWorkItem.scan_job_id == scan_id,
                        ScanWorkItem.execution_context == "internal",
                    )
                    .group_by(ScanWorkItem.status)
                    .all()
                )
                _internal_active_statuses = {"queued", "retry", "dispatched", "running", "submitted", "blocked"}
                _internal_total = sum(int(v or 0) for v in _internal_counts.values())
                _internal_active = sum(
                    int(v or 0)
                    for status_key, v in _internal_counts.items()
                    if str(status_key or "") in _internal_active_statuses
                )
                if _internal_total > 0 and _internal_active == 0:
                    try:
                        from app.services.execution_context_service import get_context as _get_execution_context
                        _external_context = _get_execution_context(db, scan_id, "external")
                        if _external_context is not None:
                            _external_context.status = "running"
                            db.add(_external_context)
                    except Exception:
                        pass
                    state["execution_plan_stage"] = "external_releasing"
                    state["external_released_after_internal"] = True
                    state["external_released_after_internal_at"] = datetime.now().isoformat()
                    state["internal_then_external_internal_counts"] = _internal_counts
                    job.status = "queued"
                    job.current_step = "G1 interno concluído; liberando G0 externo"
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source="execution-plan",
                        level="INFO",
                        message=f"internal_then_external_release scan={scan_id} internal_counts={_internal_counts}",
                    ))
                    _release_external_after_commit = True
        except Exception as _release_err:
            import logging as _release_log
            _release_log.getLogger(__name__).debug("internal_then_external release check failed: %s", _release_err)
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "counts": counts, "error": "scan_missing_after_release_rollback"}
                state = dict(job.state_data or {})
        try:
            from app.services.scan_work_queue import enrich_phase_ledgers_from_work_items
            enrich_phase_ledgers_from_work_items(db, job)
            state = dict(job.state_data or {})
        except Exception:
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "counts": counts, "error": "scan_missing_after_phase_ledger_rollback"}
                state = dict(job.state_data or {})
        try:
            from app.services.execution_context_service import reconcile_execution_plan_state
            state = reconcile_execution_plan_state(db, job)
            db.flush()
        except Exception as _exec_plan_reconcile_exc:
            import logging as _exec_plan_reconcile_log
            _exec_plan_reconcile_log.getLogger(__name__).debug(
                "execution_plan_reconcile failed: %s", _exec_plan_reconcile_exc
            )
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "counts": counts, "error": "scan_missing_after_reconcile_rollback"}
                state = dict(job.state_data or {})
        _prev_dispatch = dict(state.get("work_queue_last_dispatch") or {})
        _prev_counts = dict(_prev_dispatch.get("counts") or {})
        _should_log_dispatch = bool(item_ids) or counts != _prev_counts or int(_prev_dispatch.get("claimed") or 0) != len(item_ids)
        try:
            _reconciled_postprocessors = _reconcile_postprocessor_ledger_from_logs(db, scan_id)
            if _reconciled_postprocessors:
                db.flush()
                db.refresh(job)
                state = dict(job.state_data or {})
        except Exception as _pp_reconcile_exc:
            import logging as _pp_reconcile_log
            _pp_reconcile_log.getLogger(__name__).debug(
                "postprocessor_ledger_reconcile failed: %s", _pp_reconcile_exc
            )
            if not db.is_active:
                db.rollback()
                job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if not job:
                    return {"claimed": len(item_ids), "counts": counts, "error": "scan_missing_after_postprocessor_reconcile_rollback"}
                state = dict(job.state_data or {})
        # Once the queue has active work again, completion is no longer waiting
        # on a producer/postprocessor barrier.  Leaving this marker stale made
        # the UI claim "waiting for next batch" while the next explicit
        # inventory window was already executing.
        state.pop("completion_waiting_for", None)
        state.pop("completion_waiting_since", None)
        state["work_queue_counts"] = counts
        state["work_queue_last_dispatch"] = {
            "claimed": len(item_ids),
            "limit": limit,
            "engine": "capacity_work_queue",
            "counts": counts,
            "updated_at": datetime.now().isoformat(),
        }
        _frontier_phase = _first_active_work_queue_phase_for_scan(db, scan_id)
        # API scans execute their P16 work items independently from the
        # generic discovery/parameter queues.  The old progress path counted
        # all gate-blocked P03/P04/P08 items and, more importantly, never
        # projected the live queue into mission_progress here.  That left a
        # running API scan displayed as 0% while API Top 20 items were already
        # completing.  Use the API queue as the progress source when present;
        # blocked generic items are intentionally excluded from this display.
        _api_mode = str(getattr(job, "mode", "") or "").lower() == "api" or bool(
            (state.get("api_scan_config") or {}).get("enabled")
        )
        if _api_mode:
            _api_items = (
                db.query(ScanWorkItem)
                .filter(
                    ScanWorkItem.scan_job_id == scan_id,
                    ScanWorkItem.tool_name.in_(("api-skill-top20", "zap-api")),
                )
                .all()
            )
            _api_active = [
                _api_item
                for _api_item in _api_items
                if str(_api_item.status or "") not in {"blocked", "cancelled", "canceled"}
            ]
            _api_terminal = {"completed", "done", "failed", "timeout", "skipped"}
            if _api_active:
                _api_done = sum(
                    1 for _api_item in _api_active if str(_api_item.status or "") in _api_terminal
                )
                _api_pct = min(99, int((_api_done / max(1, len(_api_active))) * 99))
                if str(job.status or "").lower() == "running":
                    job.mission_progress = _api_pct
                if any(
                    str(_api_item.status or "")
                    in {"queued", "retry", "dispatched", "running", "submitted"}
                    for _api_item in _api_active
                ):
                    _frontier_phase = "P16"
        if _frontier_phase:
            state["current_pentest_phase_id"] = _frontier_phase
        if str(job.status or "").lower() == "running":
            job.current_step = _format_work_queue_current_step(
                state,
                counts,
                phase_id=_frontier_phase or str(state.get("current_pentest_phase_id") or ""),
            )
        if not db.is_active:
            db.rollback()
            job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
            if not job:
                return {"claimed": len(item_ids), "counts": counts, "error": "scan_missing_after_dispatch_state_rollback"}
            state = dict(job.state_data or {})
            state["work_queue_counts"] = counts
            state["work_queue_last_dispatch"] = {
                "claimed": len(item_ids),
                "limit": limit,
                "engine": "capacity_work_queue",
                "counts": counts,
                "updated_at": datetime.now().isoformat(),
            }
        state = _assign_scan_state(db, job, state)
        if _should_log_dispatch:
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="work-queue",
                level="INFO",
                message=f"work_queue_dispatch claimed={len(item_ids)} counts={counts}",
            ))
        db.commit()
        if _release_external_after_commit:
            try:
                admit_or_defer_scan(scan_id, mode="unit")
            except Exception as _release_exc:
                import logging as _release_log2
                _release_log2.getLogger(__name__).warning(
                    "internal_then_external external release failed scan=%s: %s",
                    scan_id,
                    _release_exc,
                )
            return {"claimed": len(item_ids), "counts": counts, "external_released": True}
        _active_statuses = ("queued", "retry", "dispatched", "running", "submitted")
        # "blocked" items are pending (waiting for their gate to open) — keep polling
        _has_active = item_ids or any(counts.get(st, 0) for st in _active_statuses) or counts.get("blocked", 0) > 0
        if _has_active:
            _schedule_scan_work_dispatch(scan_id, limit, countdown=30)
        else:
            if not _scan_work_producers_sealed(job.state_data):
                # The current queue generation drained before P01/P02/P06 sealed
                # target production.  Poll, but never publish a terminal scan.
                _barrier_state = dict(job.state_data or {})
                if _explicit_inventory_producer_pending(_barrier_state):
                    # Explicit inventories are windowed for capacity, but the
                    # full inventory is the producer contract.  When one window
                    # drains, the completion barrier must drive the producer to
                    # seed the next window; merely polling the empty work queue
                    # strands the scan at "98%" after the first batch.
                    _total_targets = int(_barrier_state.get("explicit_inventory_total_targets") or 0)
                    _cursor = int(_barrier_state.get("explicit_inventory_seed_cursor") or 0)
                    _batch_size = max(1, int(_barrier_state.get("explicit_inventory_execution_batch_size") or 10))
                    _batches_total = int(_barrier_state.get("explicit_inventory_batches_total") or 0)
                    if not _batches_total and _total_targets:
                        _batches_total = max(1, ((_total_targets + _batch_size - 1) // _batch_size))
                    _next_batch = max(1, int(_barrier_state.get("explicit_inventory_batch_index") or 0) + 1)
                    _barrier_state["completion_waiting_for"] = "explicit_inventory_next_batch"
                    _barrier_state["completion_waiting_since"] = datetime.now().isoformat()
                    _barrier_state["work_producers_sealed"] = False
                    _barrier_state["work_producer_stage"] = "explicit_inventory_window"
                    _barrier_state["current_pentest_phase_id"] = "P02"
                    _barrier_state = _assign_scan_state(db, job, _barrier_state)
                    job.status = "running"
                    job.mission_progress = min(99, int(job.mission_progress or 0))
                    job.current_step = (
                        f"P02 · preparando lote {_next_batch}/{max(1, _batches_total)} "
                        f"({_cursor}/{_total_targets} alvos semeados)"
                    )
                    from app.services.offensive_operator_runner import _enqueue_operator_continuation

                    queued = _enqueue_operator_continuation(
                        db,
                        job,
                        str(job.mode or "unit"),
                        "P02",
                        countdown=1,
                        reason="explicit_inventory_next_batch_after_queue_drain",
                    )
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source="work-queue",
                        level="INFO",
                        message=(
                            "explicit_inventory_next_batch_rearmed "
                            f"cursor={_cursor}/{_total_targets} next_batch={_next_batch}/{max(1, _batches_total)} "
                            f"task_id={queued.get('task_id')}"
                        ),
                    ))
                    db.commit()
                    _schedule_scan_work_dispatch(scan_id, limit, countdown=30)
                    return {
                        "claimed": len(item_ids),
                        "counts": counts,
                        "completion_waiting_for": "explicit_inventory_next_batch",
                        "cursor": _cursor,
                        "total": _total_targets,
                        **queued,
                    }
                _barrier_state["completion_waiting_for"] = "work_producers"
                _barrier_state["completion_waiting_since"] = (
                    _barrier_state.get("completion_waiting_since")
                    or datetime.now().isoformat()
                )
                _barrier_state = _assign_scan_state(db, job, _barrier_state)
                job.status = "running"
                job.mission_progress = min(99, int(job.mission_progress or 0))
                job.current_step = _step_with_phase(
                    _barrier_state,
                    "Aguardando fechamento de descoberta e qualificação de alvos",
                )
                db.add(ScanLog(
                    scan_job_id=scan_id,
                    source="work-queue",
                    level="INFO",
                    message=(
                        "completion_barrier_wait producer=offensive_operator "
                        f"counts={counts}"
                    ),
                ))
                db.commit()
                _schedule_scan_work_dispatch(scan_id, limit, countdown=30)
                return {
                    "claimed": len(item_ids),
                    "counts": counts,
                    "completion_waiting_for": "work_producers",
                }
            try:
                _reconciled_postprocessors = _reconcile_postprocessor_ledger_from_logs(db, scan_id)
                if _reconciled_postprocessors:
                    db.flush()
                    db.refresh(job)
            except Exception:
                pass
            try:
                _orphaned_postprocessors = 0
                _postprocessor_state, _orphaned_postprocessors = _reconcile_orphaned_postprocessors(
                    db,
                    scan_id,
                    dict(job.state_data or {}),
                )
                if _orphaned_postprocessors:
                    db.flush()
                    db.refresh(job)
            except Exception:
                pass
            if _scan_postprocessors_pending(scan_id, dict(job.state_data or {}), db=db):
                # Optional analyzers can persist findings, hypotheses and even
                # new work after the executable queue drains. Their durable
                # ledger is therefore part of the same completion barrier.
                _barrier_state = dict(job.state_data or {})
                _barrier_state["completion_waiting_for"] = "postprocessors"
                _barrier_state["completion_waiting_since"] = (
                    _barrier_state.get("completion_waiting_since")
                    or datetime.now().isoformat()
                )
                _barrier_state = _assign_scan_state(db, job, _barrier_state)
                job.status = "running"
                job.mission_progress = min(99, int(job.mission_progress or 0))
                job.current_step = _step_with_phase(
                    _barrier_state,
                    "Aguardando analisadores e correlações pós-execução",
                )
                db.add(ScanLog(
                    scan_job_id=scan_id,
                    source="work-queue",
                    level="INFO",
                    message=f"completion_barrier_wait producer=postprocessors counts={counts}",
                ))
                db.commit()
                _schedule_scan_work_dispatch(scan_id, limit, countdown=15)
                return {
                    "claimed": len(item_ids),
                    "counts": counts,
                    "completion_waiting_for": "postprocessors",
                }
            # ── Scan completion: all work items reached a terminal state ─────
            # "blocked" is NOT terminal — if we land here, any residual blocked items
            # are orphaned (their gate phase never ran). Treat them as skipped for
            # completion accounting.
            _terminal_statuses = {"completed", "done", "failed", "timeout", "skipped"}
            _total = sum(counts.values())
            _done = sum(counts.get(s, 0) for s in _terminal_statuses)
            _nonterminal_count = (
                db.query(func.count(ScanWorkItem.id))
                .filter(
                    ScanWorkItem.scan_job_id == scan_id,
                    ScanWorkItem.status.in_(["queued", "retry", "dispatched", "running", "submitted"]),
                )
                .scalar() or 0
            )
            if _nonterminal_count:
                _barrier_state = dict(job.state_data or {})
                _barrier_state["completion_waiting_for"] = "active_work_items"
                _barrier_state["completion_waiting_since"] = (
                    _barrier_state.get("completion_waiting_since")
                    or datetime.now().isoformat()
                )
                _barrier_state = _assign_scan_state(db, job, _barrier_state)
                job.status = "running"
                job.mission_progress = min(99, int(job.mission_progress or 0))
                job.current_step = _step_with_phase(
                    _barrier_state,
                    f"Aguardando {int(_nonterminal_count)} atividade(s) ativa(s)",
                )
                db.add(ScanLog(
                    scan_job_id=scan_id,
                    source="work-queue",
                    level="INFO",
                    message=f"completion_barrier_wait producer=active_work_items active={int(_nonterminal_count)} counts={counts}",
                ))
                db.commit()
                _schedule_scan_work_dispatch(scan_id, limit, countdown=30)
                return {
                    "claimed": len(item_ids),
                    "counts": counts,
                    "completion_waiting_for": "active_work_items",
                }
            if _total > 0 and _done >= _total and job.status == "running":
                import logging as _clog
                _clog.getLogger(__name__).info(
                    "scan_complete: scan_id=%d total_items=%d terminal=%d — marking completed",
                    scan_id, _total, _done,
                )
                # Safety net: run_app_pentest_for_scan (weak-credential probe,
                # SQLi-auth-bypass, business logic, IDOR, ...) is normally triggered
                # per-work-item-completion, gated on a P09/P10/P16/P19 item reaching
                # status=completed. This is a SECOND, duplicate finalize/quality-gate
                # call site (see the matching block in
                # offensive_operator_runner.py's campaign finalize) -- scan #51
                # confirmed live that THIS path, not that one, runs when the active
                # dispatch loop finalizes here, so the same safety net is needed in
                # both places or an authorized aggressive-mode scan can reach the
                # quality gate having never attempted active exploitation at all.
                try:
                    _state_ae = dict(job.state_data or {})
                    if _state_ae.get("active_exploit_authorized"):
                        from app.services.execution_context_service import (
                            complete_processor_checkpoint,
                            processor_should_run,
                        )

                        _run_ae, _checkpoint_ae, _ = processor_should_run(
                            db, job, execution_context="external",
                            processor_name="active-app-pentest", processor_version="v2-context-auth",
                        )
                        if _run_ae:
                            from app.services.app_pentest import run_app_pentest_for_scan

                            _app_result = run_app_pentest_for_scan(db, job, execution_context="external")
                            complete_processor_checkpoint(db, _checkpoint_ae, _app_result)
                            db.add(ScanLog(
                                scan_job_id=scan_id, source="app-pentest", level="INFO",
                                message=(
                                    "active_app_pentest_finalization_safety_net_ran "
                                    f"findings_created={_app_result.get('findings_created')}"
                                )[:2000],
                            ))
                            db.commit()
                except Exception as exc:  # noqa: BLE001
                    db.add(ScanLog(
                        scan_job_id=scan_id, source="app-pentest", level="WARNING",
                        message=f"active_app_pentest_finalization_safety_net_failed error={exc!s}"[:2000],
                    ))
                    db.commit()

                try:
                    from app.services.scan_execution_metrics import reconcile_tool_run_ledger
                    from app.services.scan_quality import (
                        QUALITY_GATE_HARD_BLOCK_MAX_RETRIES,
                        quality_gate_blocker_fingerprint,
                        quality_gate_hard_block_is_futile,
                        run_scan_quality_gate,
                    )
                    from app.services.finding_deduplicator import run_p21_finding_deduplication

                    _dedup_result = run_p21_finding_deduplication(db, job)
                    if int(_dedup_result.get("removed") or 0):
                        db.add(ScanLog(
                            scan_job_id=scan_id,
                            source="p21-dedup",
                            level="INFO",
                            message=(
                                f"p21_finding_dedup removed={_dedup_result.get('removed')} "
                                f"merged_groups={_dedup_result.get('merged_groups')}"
                            )[:2000],
                        ))
                        db.flush()
                    reconcile_tool_run_ledger(db, job)
                    _quality_gate = run_scan_quality_gate(db, job)
                except Exception as exc:  # noqa: BLE001
                    _quality_gate = {
                        "passed": False,
                        "completion_allowed": False,
                        "requires_remediation": False,
                        "requires_operator_action": True,
                        "completion_status": "blocked",
                        "status": "error",
                        "actions": [],
                        "error": str(exc)[:500],
                    }
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source="quality-gate",
                        level="WARNING",
                        message=f"quality_gate_failed_open error={exc!s}"[:2000],
                    ))

                if _quality_gate.get("requires_remediation"):
                    _actions = list(_quality_gate.get("actions") or [])
                    _final_state = dict(job.state_data or {})
                    _final_state["completion_source"] = "quality_gate"
                    _final_state["quality_gate_active"] = True
                    _final_state = _assign_scan_state(db, job, _final_state)
                    job.status = "running"
                    job.mission_progress = 99
                    job.current_step = "P21 Quality Gate · validação e retry automático"
                    # A quality-gate-driven transition sets its own,
                    # up-to-date reason on current_step -- don't let an
                    # unrelated stale error from an earlier attempt keep
                    # showing next to it (confirmed live: a P21-blocked scan
                    # displaying a leftover SQLAlchemy session error from a
                    # completely different failure hours earlier).
                    job.last_error = None
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source="quality-gate",
                        level="WARNING",
                        message=(
                            "QUALITY GATE acionado — conclusão adiada para melhorar evidência/cobertura "
                            f"actions={_actions}"
                        )[:2000],
                    ))
                    db.commit()
                    _schedule_scan_work_dispatch(scan_id, limit, countdown=5)
                    return {"claimed": len(item_ids), "counts": counts, "quality_gate": _quality_gate}

                if not _quality_gate.get("completion_allowed"):
                    _final_state = dict(job.state_data or {})
                    _final_state["completion_source"] = "quality_gate"
                    _final_state["quality_gate_active"] = False
                    _final_state["quality_gate_blocked"] = True
                    _final_state["current_pentest_phase_id"] = "P21"
                    # Separate, dedicated counter -- NOT ScanJob.retry_attempt/
                    # retry_max, which belong to the generic celery-task retry
                    # wrapper (tasks.py's _run_scan_with_retry_locked) and are
                    # only ever touched while that task instance is alive. A
                    # hard quality-gate block previously set status="blocked"
                    # and returned with NOTHING scheduled to look at it again —
                    # a scan could sit blocked indefinitely with zero further
                    # activity (confirmed live: scan #1, 40+ hours, no retry
                    # log entries after the initial block). Give it a few
                    # bounded, backed-off automatic re-dispatches first — the
                    # same recovery mechanism the softer requires_remediation
                    # branch above already uses — before settling into a
                    # genuinely final, human-intervention-required state.
                    hard_retry_count = int(_final_state.get("quality_gate_hard_retry_count") or 0)
                    _blockers = _quality_gate.get("blockers")
                    _score = _quality_gate.get("quality", {}).get("score")
                    _gap_count = _quality_gate.get("gap_count")
                    _futile = quality_gate_hard_block_is_futile(_final_state, _quality_gate)
                    _operator_action_only = bool(_quality_gate.get("requires_operator_action")) and not list(
                        _quality_gate.get("actions") or []
                    )
                    if (
                        hard_retry_count < QUALITY_GATE_HARD_BLOCK_MAX_RETRIES
                        and not _futile
                        and not _operator_action_only
                    ):
                        hard_retry_count += 1
                        backoff = min(3600, 300 * (2 ** (hard_retry_count - 1)))  # 5min, 10min, 20min, capped 1h
                        _final_state["quality_gate_hard_retry_count"] = hard_retry_count
                        _final_state["quality_gate_hard_block_fingerprint"] = list(
                            quality_gate_blocker_fingerprint(_quality_gate)
                        )
                        # Tells recover_scan_if_orphaned's watchdog this
                        # status="running"-with-no-active-task window is
                        # intentional (a scheduled backoff wait), not
                        # abandonment -- without this, the watchdog's
                        # per-minute orphan check burns through its own
                        # unrelated redrive budget and permanently fails the
                        # scan long before this retry ever gets to run.
                        _final_state["quality_gate_retry_scheduled_until"] = (
                            datetime.now() + timedelta(seconds=backoff + 60)
                        ).isoformat()
                        _final_state = _assign_scan_state(db, job, _final_state)
                        job.status = "running"
                        job.mission_progress = 99
                        job.current_step = (
                            f"P21 Quality Gate · retry automático "
                            f"{hard_retry_count}/{QUALITY_GATE_HARD_BLOCK_MAX_RETRIES} apos bloqueio de qualidade"
                        )
                        job.last_error = None
                        db.add(ScanLog(
                            scan_job_id=scan_id,
                            source="quality-gate",
                            level="WARNING",
                            message=(
                                "QUALITY GATE bloqueou conclusão — retry automático "
                                f"{hard_retry_count}/{QUALITY_GATE_HARD_BLOCK_MAX_RETRIES} agendado "
                                f"score={_score} gap_count={_gap_count} blockers={_blockers}"
                            )[:2000],
                        ))
                        db.commit()
                        _schedule_scan_work_dispatch(scan_id, limit, countdown=backoff)
                        return {"claimed": len(item_ids), "counts": counts, "quality_gate": _quality_gate}
                    # No generator exists that can act on these blockers (they
                    # never populated `actions`), and either the retry budget
                    # is spent or another retry is provably futile (identical
                    # blockers, no action scheduled last round). Nothing will
                    # ever look at this scan again if left "blocked" --
                    # auto-complete with gaps recorded instead, the same
                    # outcome POST /scans/{id}/finalize gives an operator who
                    # notices it stuck, but without requiring anyone to notice.
                    _final_state["quality_gate_active"] = False
                    _final_state["quality_gate_blocked"] = False
                    _final_state["completion_source"] = "quality_gate_exhausted"
                    _final_state.pop("quality_gate_hard_block_fingerprint", None)
                    _final_state.pop("quality_gate_retry_scheduled_until", None)
                    _final_state = _assign_scan_state(db, job, _final_state)
                    job.status = "completed_with_gaps"
                    job.mission_progress = 100
                    job.current_step = "P21 Quality Gate · concluído com gaps (sem remediação automática disponível)"
                    job.last_error = None
                    job.next_retry_at = None
                    db.add(ScanLog(
                        scan_job_id=scan_id,
                        source="quality-gate",
                        level="ERROR",
                        message=(
                            "QUALITY GATE sem remediação automática disponível — "
                            f"{'retry adicional seria fútil (blockers inalterados)' if _futile else f'{QUALITY_GATE_HARD_BLOCK_MAX_RETRIES} retries automáticos esgotados'} "
                            f"score={_score} gap_count={_gap_count} blockers={_blockers}. "
                            "Concluído automaticamente como completed_with_gaps; achados preservados."
                        )[:2000],
                    ))
                    try:
                        from app.services.operational_sli import persist_scan_sli_alerts
                        persist_scan_sli_alerts(db, job, dict(_quality_gate.get("quality") or {}))
                    except Exception:
                        pass
                    db.commit()
                    try:
                        from app.workers.tasks import sweep_orphan_candidates
                        sweep_orphan_candidates.apply_async(args=[int(scan_id)], countdown=30)
                    except Exception:
                        pass
                    return {"claimed": len(item_ids), "counts": counts, "quality_gate": _quality_gate}

                _final_state = dict(job.state_data or {})
                _final_state["completion_source"] = "work_queue_dispatcher"
                _final_state["quality_gate_active"] = False
                _final_state["items_total"] = _total
                _final_state["items_terminal"] = _done
                _final_state["current_pentest_phase_id"] = "P22"
                _final_state = _assign_scan_state(db, job, _final_state)
                job.status = str(_quality_gate.get("completion_status") or "completed_with_gaps")
                job.mission_progress = 100
                job.current_step = "P22 Campaign Report"
                job.last_error = None
                job.next_retry_at = None
                db.add(ScanLog(
                    scan_job_id=scan_id,
                    source="work-queue",
                    level="INFO",
                    message=(
                        f"SCAN CONCLUÍDO via work_queue_dispatcher — "
                        f"total={_total} terminal={_done} "
                        f"(completed={counts.get('completed',0)} "
                        f"failed={counts.get('failed',0)} "
                        f"timeout={counts.get('timeout',0)} "
                        f"skipped={counts.get('skipped',0)} "
                        f"blocked={counts.get('blocked',0)})"
                    ),
                ))
                # Commit terminal scan state before optional enrichment/synthesis.
                # Those post-completion steps can touch external services or
                # lazy-load local models; they must not hold the scan_jobs row
                # lock and block reporting/handoff workers from updating status.
                db.commit()
                try:
                    from app.services.operational_sli import persist_scan_sli_alerts
                    persist_scan_sli_alerts(db, job, dict(_quality_gate.get("quality") or {}))
                    db.commit()
                except Exception:
                    db.rollback()
                    pass
                # Trigger post-scan CVE enrichment pass
                try:
                    from app.services.cve_enrichment_service import enrichment_service as _enrich
                    _enrich.enrich_scan_findings(db, scan_id)
                    db.commit()
                except Exception:
                    db.rollback()
                    pass
                # Sweep pós-scan: adjudica candidates/hypothesis órfãos e
                # persiste as métricas de eficácia (Fase 1b/4 do plano).
                try:
                    from app.workers.tasks import sweep_orphan_candidates
                    sweep_orphan_candidates.apply_async(args=[int(scan_id)], countdown=30)
                except Exception:
                    pass
                # Feature 5 — diff contínuo de superfície: alerta novos
                # subdomínios vs o scan anterior do mesmo alvo.
                try:
                    from app.services.surface_diff import detect_and_alert_surface_changes
                    detect_and_alert_surface_changes(db, job)
                    db.commit()
                except Exception:
                    db.rollback()
                    pass
                # P2/P7 — síntese de PENTEST.
                try:
                    from app.services.pentest_synthesis import synthesize_pentest
                    synthesize_pentest(db, job)
                    db.commit()
                except Exception:
                    db.rollback()
                    pass
        return {"claimed": len(item_ids), "counts": counts}
    finally:
        db.close()
        # Release dispatch lock so the next scheduled dispatch can run immediately
        try:
            if _r_lock is not None:
                _r_lock.delete(_lock_key)
        except Exception:
            pass


def schedule_post_scan_validation_wire(item_id: int, *, countdown: int = 0) -> str | None:
    """Publish the dedicated dispatcher used by terminal-scan P21 wires."""
    result = dispatch_post_scan_validation_wire.apply_async(
        args=[int(item_id)],
        countdown=max(0, int(countdown)),
        queue=SCAN_PARALLEL_QUEUE,
    )
    return str(getattr(result, "id", "") or "") or None


@celery.task(name="dispatch_post_scan_validation_wire", queue=SCAN_PARALLEL_QUEUE, ignore_result=True)
def dispatch_post_scan_validation_wire(item_id: int):
    """Capacity-aware dispatcher for one bounded P21 wire on a closed scan."""
    from app.db.session import SessionLocal
    from app.models.models import ScanJob, ScanLog, ScanWorkItem, ValidationWire
    from app.services.scan_work_queue import capacity_limits, kali_inflight_claim, kali_inflight_release
    from app.workers.worker_groups import phase_queue

    db = SessionLocal()
    claimed_capacity = False
    resource_class = "medium"
    try:
        item = (
            db.query(ScanWorkItem)
            .filter(ScanWorkItem.id == int(item_id))
            .with_for_update(skip_locked=True)
            .first()
        )
        if item is None:
            return {"error": f"work item {item_id} not found"}
        job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
        if job is None or not _is_post_scan_revalidation(item, job):
            return {"id": item.id, "status": item.status, "error": "invalid_post_scan_revalidation_binding"}
        if item.status == "submitted":
            db.commit()
            _schedule_work_item_poll(item.id, countdown=1)
            return {"id": item.id, "status": item.status, "poll_rehydrated": True}
        if item.status not in {"queued", "retry"}:
            return {"id": item.id, "status": item.status}
        if int(item.attempts or 0) >= int(item.max_attempts or 1):
            item.status = "failed"
            item.finished_at = datetime.now()
            item.lease_until = None
            item.last_error = "post_scan_revalidation_attempts_exhausted"
            db.commit()
            return {"id": item.id, "status": item.status}

        resource_class = str(item.resource_class or "medium")
        cap = int(capacity_limits().get(resource_class) or 1)
        if not kali_inflight_claim(resource_class, 1, cap):
            db.commit()
            schedule_post_scan_validation_wire(item.id, countdown=10)
            return {"id": item.id, "status": item.status, "deferred": "capacity"}

        claimed_capacity = True
        item.status = "dispatched"
        item.lease_until = datetime.now() + timedelta(seconds=max(60, int(settings.scan_work_queue_lease_seconds)))
        item.updated_at = datetime.now()
        db.add(ScanLog(
            scan_job_id=item.scan_job_id,
            source="validation-wire",
            level="INFO",
            message=(
                f"post_scan_wire_dispatched item={item.id} "
                f"wire={(item.item_metadata or {}).get('validation_wire_id')} tool={item.tool_name}"
            ),
        ))
        db.commit()
        queue = phase_queue("P21", mode="scheduled" if str(job.mode or "").lower() == "scheduled" else "unit")
        execute_scan_work_item.apply_async(args=[item.id], queue=queue)
        claimed_capacity = False
        return {"id": item.id, "status": "dispatched", "queue": queue}
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        if claimed_capacity:
            try:
                kali_inflight_release(resource_class, 1)
            except Exception:
                pass
        return {"id": int(item_id), "status": "error", "error": str(exc)[:500]}
    finally:
        db.close()


@celery.task(
    name="execute_scan_work_item",
    queue=SCAN_PARALLEL_QUEUE,
    ignore_result=True,
    soft_time_limit=max(300, int(os.getenv("WORK_ITEM_SOFT_TIME_LIMIT", "900"))),
    time_limit=max(360, int(os.getenv("WORK_ITEM_TIME_LIMIT", "960"))),
)
def execute_scan_work_item(item_id: int):
    """Submit one tool/profile/target work item through MCP -> Kali and release the worker."""
    from datetime import datetime, timedelta
    import requests
    from app.db.session import SessionLocal
    from app.core.config import settings
    from app.models.models import AgentTraceEvent, ScanJob, ScanLog, ScanWorkItem, ValidationWire
    from app.services.scan_work_queue import (
        enforce_work_item_scope,
        kali_inflight_release,
        work_item_applicability_decision,
        work_queue_counts,
    )

    db = SessionLocal()
    _execute_lock = None
    _execute_lock_key = f"work_item_execute_lock:{int(item_id)}"
    _execute_lock_token = uuid.uuid4().hex
    job = None
    try:
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if not item:
            return {"error": f"work item {item_id} not found"}
        job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
        if not job:
            item.status = "failed"
            item.last_error = "scan_not_found"
            item.finished_at = datetime.now()
            db.commit()
            return {"error": "scan_not_found"}
        if _scan_is_terminal(job.status) and not _is_post_scan_revalidation(item, job):
            if item.status in {"dispatched", "running", "submitted", "retry"}:
                try:
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
            _finish_work_item_for_terminal_scan(item, job.status, "before_execution")
            db.commit()
            return {"id": item.id, "status": item.status, "scan_status": job.status}
        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            if item.status in {"dispatched", "running", "submitted", "retry"}:
                item.status = "queued"
                item.lease_until = None
                item.last_error = f"{job.status}_before_execution"
                item.updated_at = datetime.now()
                db.commit()
            return {"id": item.id, "status": item.status, "scan_status": job.status}
        if item.status not in {"dispatched", "queued", "retry"}:
            return {"status": item.status}
        try:
            from app.services.scan_work_queue import _redis_client as _work_item_redis

            _execute_lock = _work_item_redis()
            # Never let the Redis lock outlive the durable DB lease. Lease
            # expiry/pause also deletes this exact key, so a worker OOM can be
            # retried without a second multi-hour lockout.
            _execute_lock_ttl = max(60, int(settings.scan_work_queue_lease_seconds))
            if str(item.tool_name or "").strip().lower() == "zap-api":
                _execute_lock_ttl = max(_execute_lock_ttl, int(os.getenv("ZAP_API_WORK_ITEM_LEASE_SECONDS", "5400")))
            if not _execute_lock.set(_execute_lock_key, _execute_lock_token, nx=True, ex=_execute_lock_ttl):
                db.add(ScanLog(
                    scan_job_id=item.scan_job_id,
                    source="work-queue",
                    level="INFO",
                    message=f"work_item_execute_lock_held id={item.id} status={item.status}",
                ))
                db.commit()
                return {"id": item.id, "status": item.status, "skipped": "execute_lock_held"}
        except Exception:
            _execute_lock = None

        _scope_decision = enforce_work_item_scope(db, item, job)
        if not _scope_decision.get("in_scope"):
            if item.status in {"dispatched", "running", "submitted", "retry"}:
                try:
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
            counts = work_queue_counts(db, item.scan_job_id)
            _state = dict(job.state_data or {})
            _state["work_queue_counts"] = counts
            job.state_data = _state
            _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item)
            db.commit()
            _schedule_post_scan_followups(_post_scan_followups)
            return {
                "id": item.id,
                "status": item.status,
                "skipped": "out_of_scope",
                "scope": _scope_decision.get("authorized_scope") or [],
            }

        _validation_meta = dict(item.item_metadata or {})
        _resolved_request_contract: dict[str, Any] = {}
        if _validation_meta.get("validation_wire_id"):
            from app.services.validation_execution_context import resolve_validation_execution_context

            wire = db.query(ValidationWire).filter(ValidationWire.id == int(_validation_meta["validation_wire_id"])).first()
            _resolution = resolve_validation_execution_context(db, item, wire=wire)
            _validation_meta["validation_resolution"] = _resolution
            if _resolution.get("status") == "awaiting_evidence":
                collection_attempts = int(_validation_meta.get("evidence_collection_attempts") or 0)
                collection_target = str(_resolution.get("execution_target") or getattr(wire, "target_ref", "") or "").split("#easm-wire-", 1)[0]
                if collection_attempts < 2 and collection_target.startswith(("http://", "https://")):
                    from app.services.browser_request_harvester import harvest_target

                    collection_result = harvest_target(
                        db,
                        job,
                        collection_target,
                        identity_key=str(_validation_meta.get("identity_key") or ""),
                    )
                    _validation_meta["evidence_collection_attempts"] = collection_attempts + 1
                    _validation_meta["evidence_collection_result"] = collection_result
                    item.item_metadata = _validation_meta
                    db.flush()
                    _resolution = resolve_validation_execution_context(db, item, wire=wire)
                    _validation_meta["validation_resolution"] = _resolution
                    if _resolution.get("status") == "resolved":
                        _validation_meta["execution_target"] = _resolution["execution_target"]
                        _validation_meta["target_parameter"] = _resolution.get("parameter_ref") or _validation_meta.get("target_parameter")
                        item.item_metadata = _validation_meta
                if _resolution.get("status") == "resolved":
                    pass
                else:
                    now = datetime.now()
                    collection_attempts = int(_validation_meta.get("evidence_collection_attempts") or 0)
                    item.status = "retry" if collection_attempts < 2 else "blocked"
                    item.lease_until = None
                    item.finished_at = None if item.status == "retry" else now
                    item.last_error = str(_resolution.get("reason") or "awaiting_evidence")[:2000]
                    _validation_meta["runtime_recovery"] = {"type": "recollect_context", "verification": "pending" if item.status == "retry" else "failed", "verification_attempt": collection_attempts}
                    item.item_metadata = _validation_meta
                    item.result = {"status": item.status, "blocked_reason": item.last_error, "validation_resolution": _resolution, "evidence_collection": _validation_meta.get("evidence_collection_result") or {}, "finished_at": now.isoformat()}
                    if wire is not None:
                        wire.status = "awaiting_evidence"
                        wire.result_summary = {"validation_resolution": _resolution, "evidence_collection": _validation_meta.get("evidence_collection_result") or {}}
                        db.add(wire)
                    db.add(item)
                    db.commit()
                    try:
                        kali_inflight_release(str(item.resource_class or "light"), 1)
                    except Exception:
                        pass
                    if item.status == "retry":
                        _schedule_scan_work_dispatch(item.scan_job_id, countdown=2)
                    return {"id": item.id, "status": item.status, "reason": item.last_error}
            if _resolution.get("status") == "resolved":
                _validation_meta["execution_target"] = _resolution["execution_target"]
                _validation_meta["target_parameter"] = _resolution.get("parameter_ref") or _validation_meta.get("target_parameter")
                _validation_meta["resolved_request_contract"] = dict(_resolution)
                _resolved_request_contract = dict(_resolution)
                item.item_metadata = _validation_meta

        # Internal, read-only validators are first-class persistent work items.
        # This keeps large hypothesis sets resumable and observable without
        # sending a fake tool profile to the Kali runner.
        _internal_meta = dict(item.item_metadata or {})
        if _internal_meta.get("internal_hypothesis_batch"):
            now = datetime.now()
            item.status = "running"
            item.attempts = int(item.attempts or 0) + 1
            item.started_at = now
            item.finished_at = None
            item.lease_until = now + timedelta(seconds=1800)
            item.updated_at = now
            db.commit()
            try:
                from app.services.hypothesis_planner import ensure_hypothesis_drain_work_item
                from app.services.pentest_validators import run_validators_for_scan

                batch_size = max(1, min(250, int(_internal_meta.get("batch_size") or 100)))
                validation_result = run_validators_for_scan(db, job, limit=batch_size)
                success_state = dict(job.state_data or {})
                success_state["hypothesis_drain_failures"] = 0
                job.state_data = success_state
                finished_at = datetime.now()
                item.status = "completed"
                item.lease_until = None
                item.finished_at = finished_at
                item.updated_at = finished_at
                item.result = {"status": "completed", **validation_result, "finished_at": finished_at.isoformat()}
                db.flush()
                continuation = ensure_hypothesis_drain_work_item(db, job, batch_size=batch_size)
                db.add(ScanLog(
                    scan_job_id=item.scan_job_id,
                    source="hypothesis-validator",
                    level="INFO",
                    message=(
                        f"hypothesis_batch completed item={item.id} processed={validation_result.get('seen', 0)} "
                        f"remaining={validation_result.get('remaining', 0)} continuation={continuation.get('active_work_item_id')}"
                    )[:2000],
                ))
                try:
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                db.commit()
                _schedule_scan_work_dispatch(item.scan_job_id, countdown=1)
                return {"id": item.id, "status": item.status, "validation": validation_result, "continuation": continuation}
            except Exception as exc:  # noqa: BLE001
                # Flush errors leave the SQLAlchemy transaction aborted. Reload
                # the controller after rollback before persisting the visible
                # failure, otherwise this handler raises PendingRollbackError
                # and strands the scan at the final quality gate.
                db.rollback()
                item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
                job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first() if item else None
                if not item or not job:
                    return {"id": item_id, "status": "failed", "error": str(exc)[:500]}
                finished_at = datetime.now()
                transient_error = _is_transient_worker_error(exc)
                can_retry = transient_error and int(item.attempts or 0) < int(item.max_attempts or 1)
                item.status = "retry" if can_retry else "failed"
                item.lease_until = (
                    finished_at + timedelta(seconds=min(300, 30 * max(1, int(item.attempts or 1))))
                    if can_retry else None
                )
                item.finished_at = None if can_retry else finished_at
                item.updated_at = finished_at
                item.last_error = (
                    f"internal_hypothesis_validator_transient_retry:{exc!s}"[:2000]
                    if can_retry else f"internal_hypothesis_validator_failed:{exc!s}"[:2000]
                )
                item.result = {
                    "status": item.status,
                    "transient": bool(can_retry),
                    "error": str(exc)[:1000],
                    "finished_at": finished_at.isoformat(),
                }
                failure_state = dict(job.state_data or {})
                if not can_retry:
                    failure_state["hypothesis_drain_failures"] = int(failure_state.get("hypothesis_drain_failures") or 0) + 1
                failure_state["hypothesis_drain_last_error"] = str(exc)[:500]
                failure_state["hypothesis_drain_last_failed_at"] = finished_at.isoformat()
                failure_state["hypothesis_drain_last_transient"] = bool(can_retry)
                job.state_data = failure_state
                try:
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                db.commit()
                _schedule_scan_work_dispatch(item.scan_job_id, countdown=30 if can_retry else 1)
                return {"id": item.id, "status": item.status, "error": str(exc)[:500]}

        _state_for_applicability = dict(job.state_data or {})
        _applicability = work_item_applicability_decision(item, _state_for_applicability, at="dispatch")
        _meta_for_applicability = dict(item.item_metadata or {})
        _meta_for_applicability["applicability_dispatch"] = _applicability
        if _meta_for_applicability.get("skill_id") and not _meta_for_applicability.get("skill_activity_plan"):
            from app.services.skill_activity_materializer import build_skill_activity_plan

            _skill_id = str(_meta_for_applicability["skill_id"])
            _meta_for_applicability["skill_activity_plan"] = build_skill_activity_plan(
                {"id": _skill_id, "name": _skill_id, "objective": f"Executar {_skill_id}", "evidence_required": list(_meta_for_applicability.get("expected_evidence") or [])},
                phase_id=str(item.phase_id or ""),
                target=str(item.target or ""),
            )
        if not _applicability.get("applicable"):
            now = datetime.now()
            reason = str(_applicability.get("reason") or "not_applicable")
            item.status = "skipped"
            item.lease_until = None
            item.finished_at = now
            item.updated_at = now
            item.last_error = f"skipped:applicability:{reason}"[:2000]
            item.result = {
                "status": "skipped",
                "skipped_reason": f"applicability:{reason}",
                "applicability": _applicability,
                "finished_at": now.isoformat(),
            }
            item.item_metadata = _meta_for_applicability
            try:
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            for _sid in [str(s) for s in _meta_for_applicability.get("skill_ids") or [] if str(s)]:
                db.add(AgentTraceEvent(
                    scan_id=item.scan_job_id,
                    event_type="skill_execution_result",
                    from_node="work_queue",
                    to_node="supervisor",
                    skill_id=_sid[:120],
                    tool_name=str(item.tool_name or "")[:100],
                    capability=str(item.phase_id or "")[:100],
                    status="skipped",
                    payload={
                        "work_item_id": item.id,
                        "phase_id": item.phase_id,
                        "target": item.target,
                        "tool_name": item.tool_name,
                        "reason": reason,
                        "applicability": _applicability,
                    },
                    created_at=now,
                ))
            counts = work_queue_counts(db, item.scan_job_id)
            state = dict(job.state_data or {})
            state["work_queue_counts"] = counts
            job.state_data = state
            db.add(ScanLog(
                scan_job_id=item.scan_job_id,
                source="work-queue",
                level="INFO",
                message=(
                    f"work_item_skip_applicability id={item.id} phase={item.phase_id} "
                    f"target={item.target} tool={item.tool_name} reason={reason}"
                ),
            ))
            _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item)
            db.commit()
            _schedule_post_scan_followups(_post_scan_followups)
            return {"id": item.id, "status": "skipped", "reason": reason}

        if _is_work_item_batch_target(item.target) and _applicability.get("batch_targets"):
            _meta_for_applicability["batch_targets"] = list(_applicability.get("batch_targets") or [])
            _meta_for_applicability["batch_count"] = len(_meta_for_applicability["batch_targets"])
            _meta_for_applicability["skipped_batch_targets"] = list(_applicability.get("skipped_batch_targets") or [])
            item.item_metadata = _meta_for_applicability
        else:
            item.item_metadata = _meta_for_applicability

        now = datetime.now()
        item.status = "running"
        from app.services.work_item_attempts import start_attempt

        attempt = start_attempt(db, item)
        item.started_at = now
        item.finished_at = None
        _work_item_lease_seconds = 1800
        if str(item.tool_name or "").strip().lower() == "zap-api":
            _work_item_lease_seconds = int(os.getenv("ZAP_API_WORK_ITEM_LEASE_SECONDS", "5400"))
        item.lease_until = now + timedelta(seconds=_work_item_lease_seconds)
        item.updated_at = now
        db.add(ScanLog(
            scan_job_id=item.scan_job_id,
            source="work-queue",
            level="INFO",
            message=(
                f"work_item_start id={item.id} phase={item.phase_id} "
                f"target={item.target} tool={item.tool_name} rc={item.resource_class}"
            ),
        ))
        db.commit()

        # ── T4: Batch dispatch — one MCP call for all targets in batch item ──
        _item_meta = dict(item.item_metadata or {})
        _batch_targets: list[str] = list(_item_meta.get("batch_targets") or [])
        _is_batch = _is_work_item_batch_target(item.target) and len(_batch_targets) > 1
        _dispatch_target = (
            _batch_targets[0]
            if _is_batch
            else str(_item_meta.get("execution_target") or item.target)
        )
        _skill_ids = [str(s) for s in _item_meta.get("skill_ids") or [] if str(s)]
        if not _skill_ids and _item_meta.get("skill_id"):
            _skill_ids = [str(_item_meta.get("skill_id"))]
        _primary_skill_id = _skill_ids[0] if _skill_ids else f"work_queue.{item.phase_id}"

        # ── Per-job env vars: load API keys from AppSetting and forward to Kali ──
        _job_env: dict[str, str] = {}
        try:
            from app.models.models import AppSetting as _AppSetting
            _shodan_key = str(
                db.query(_AppSetting.value)
                .filter(_AppSetting.owner_id == job.owner_id, _AppSetting.key == "shodan_api_key")
                .scalar() or ""
            ).strip()
            if _shodan_key:
                _job_env["SHODAN_API_KEY"] = _shodan_key
        except Exception:
            pass
        for _env_name, _env_value in dict(_item_meta.get("env") or {}).items():
            if str(_env_name) in {"SCAN_FUZZ_PARAM", "SCAN_FUZZ_POST_DATA", "SCAN_FUZZ_CONTENT_TYPE", "SCAN_HTTP_METHOD"}:
                _job_env[str(_env_name)] = str(_env_value)

        _norm_item_tool = str(item.tool_name or "").strip().lower()
        if _norm_item_tool == "ffuf-post" and not str(_job_env.get("SCAN_FUZZ_POST_DATA") or "").strip():
            from urllib.parse import urlparse

            state = dict(job.state_data or {}) if job else {}
            target_path = urlparse(_dispatch_target if "://" in _dispatch_target else f"http://{_dispatch_target}").path.rstrip("/")
            candidates = list(state.get("discovered_parameterized_requests") or []) + list(state.get("fuzz_post_templates") or [])
            for row in candidates:
                if not isinstance(row, dict):
                    continue
                if str(row.get("method") or "POST").upper() not in {"POST", "PUT", "PATCH"}:
                    continue
                body_template = str(row.get("body_template") or row.get("SCAN_FUZZ_POST_DATA") or "").strip()
                if not body_template:
                    env = dict(row.get("env") or {})
                    body_template = str(env.get("SCAN_FUZZ_POST_DATA") or "").strip()
                if not body_template or "FUZZ" not in body_template:
                    continue
                row_url = str(row.get("url") or row.get("endpoint") or row.get("target") or "")
                row_path = urlparse(row_url if "://" in row_url else f"http://{row_url}").path.rstrip("/")
                if row_path and row_path == target_path:
                    _job_env["SCAN_FUZZ_POST_DATA"] = body_template
                    _job_env.setdefault("SCAN_FUZZ_CONTENT_TYPE", str(row.get("content_type") or "application/x-www-form-urlencoded"))
                    break
            if not str(_job_env.get("SCAN_FUZZ_POST_DATA") or "").strip():
                now_done = datetime.now()
                item.status = "skipped"
                item.finished_at = now_done
                item.lease_until = None
                item.last_error = "skipped:applicability:required_evidence_absent:fuzz_post_templates,post_endpoints"
                item.result = {
                    "status": "skipped",
                    "exit_code": 0,
                    "stderr": "ffuf_post_body_template_not_observed",
                    "parsed_result": {"blocked_precondition": "ffuf_post_body_template_not_observed"},
                    "finished_at": now_done.isoformat(),
                    "execution_path": "worker_precondition",
                }
                item.updated_at = now_done
                from app.services.work_item_attempts import transition_attempt

                transition_attempt(db, item, "skipped", error_class="missing_post_template")
                try:
                    from app.services.scan_work_queue import kali_inflight_release
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                db.commit()
                return {"id": item.id, "status": "skipped", "reason": item.last_error}

        try:
            from app.services.scan_scope import authorized_scope_for_scan
            _authorized_scope = authorized_scope_for_scan(db, item.scan_job_id)
        except Exception:
            _authorized_scope = []

        # Resolve a captured auth session for this scan (if any) so tools that
        # go through the generic MCP path — katana/gospider/hakrawler and any
        # other kali-runner profile, not just the {bl-test, code-analyzer,
        # semgrep} carve-out below — also crawl authenticated once an operator
        # has captured a valid session. mcp_server.py already forwards
        # arguments.auth_headers to the kali runner (see _submit_kali_profile);
        # this was the only missing link for these tools.
        _auth_headers = {}
        if str(getattr(item, "execution_context", "external") or "external").lower() == "internal":
            try:
                from app.services.worker_dispatcher import _resolve_auth_context
                from app.services.kali_executor import _auth_headers_from_skill_context
                _auth_context = _resolve_auth_context(item.scan_job_id, {"identity_key": _item_meta.get("identity_key")})
                _auth_headers = _auth_headers_from_skill_context({"auth_context": _auth_context}) if _auth_context else {}
            except Exception:
                _auth_headers = {}

        # Atribuição de parâmetro para fases de injeção (P10–P14): o seed da
        # fila acontece antes da descoberta de parâmetros, então resolve aqui,
        # no dispatch — e persiste no metadata. O endpoint-map usa esse campo
        # para provar que a superfície descoberta está sendo consumida.
        if item.phase_id in ("P10", "P11", "P12", "P13", "P14") and not _item_meta.get("target_parameter"):
            try:
                from app.services.scan_work_queue import resolve_target_parameter_for_item
                _tp = resolve_target_parameter_for_item(db, item)
            except Exception:
                _tp = ""
            if _tp:
                _item_meta["target_parameter"] = _tp
                _tp_bindings = dict(_item_meta.get("input_bindings") or {})
                _tp_bindings.setdefault("target_parameter", _tp)
                _item_meta["input_bindings"] = _tp_bindings
                item.item_metadata = _item_meta

        execution = {
            "mcp_request_id": f"wi-{item.id}",
            "phase_id": item.phase_id,
            "skill_id": _primary_skill_id,
            "skill_ids": _skill_ids,
            "skill_consultation_ids": list(_item_meta.get("skill_consultation_ids") or []),
            "tool_name": item.tool_name,
            "profile": item.profile or item.tool_name,
            "target": _dispatch_target,
            "arguments": {
                "target": _dispatch_target,
                "scan_id": item.scan_job_id,
                "authorized_scope": _authorized_scope,
                **({"validation_wire": dict(_item_meta.get("validation_wire") or {})} if _item_meta.get("validation_wire") else {}),
                **({"input_bindings": dict(_item_meta.get("input_bindings") or {})} if _item_meta.get("input_bindings") else {}),
                **({"parameter": str(_item_meta.get("target_parameter"))} if _item_meta.get("target_parameter") else {}),
                **({"expected_signals": dict(_item_meta.get("expected_signals") or {})} if _item_meta.get("expected_signals") else {}),
                **({"targets": _batch_targets, "batch_count": len(_batch_targets)} if _is_batch else {}),
                **({"env_vars": dict(_job_env)} if _job_env else {}),
                **({"auth_headers": _auth_headers} if _auth_headers else {}),
            },
            "expected_evidence": ["stdout", "raw_tool_output", "parsed_result"],
        }
        from app.services.request_execution_contract import adapt_execution_to_request_contract

        _request_adaptation = adapt_execution_to_request_contract(execution, _resolved_request_contract)
        _item_meta["request_contract_adaptation"] = {
            key: value for key, value in _request_adaptation.items() if key != "execution"
        }
        item.item_metadata = _item_meta
        execution = _request_adaptation["execution"]
        if not _request_adaptation.get("compatible", True):
            now_done = datetime.now()
            item.status = "failed"
            item.finished_at = now_done
            item.lease_until = None
            item.last_error = str(_request_adaptation.get("reason") or "capability_contract_degraded")[:2000]
            item.result = {
                "status": "failed",
                "error": item.last_error,
                "request_contract": _resolved_request_contract,
                "finished_at": now_done.isoformat(),
                "execution_path": "request_contract_adapter",
            }
            from app.services.work_item_attempts import transition_attempt

            transition_attempt(db, item, "failed", error_class="capability_contract_degraded")
            from app.services.runtime_supervisor import apply_recovery_decision, evaluate_runtime_outcome, materialize_replan

            _runtime_decision = evaluate_runtime_outcome(db, job, item)
            apply_recovery_decision(item, _runtime_decision)
            _recovery_item = materialize_replan(db, item, _runtime_decision, job=job)
            try:
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            db.commit()
            if _recovery_item is not None:
                _schedule_scan_work_dispatch(item.scan_job_id, countdown=1)
            return {
                "id": item.id,
                "status": item.status,
                "recovery_work_item_id": getattr(_recovery_item, "id", None),
                "reason": item.last_error,
            }
        if str(item.tool_name or "").lower() == "sqlmap":
            from app.services.sqlmap_request import resolve_sqlmap_request

            request = resolve_sqlmap_request(
                db, item.scan_job_id, _dispatch_target,
                str(execution["profile"]), _job_env,
            )
            if not request["reason"]:
                execution["profile"] = request["profile"]
                _request_env = dict(execution["arguments"].get("env_vars") or {})
                _request_env.update(request["arguments"])
                if _request_env:
                    execution["arguments"]["env_vars"] = _request_env
            else:
                now_done = datetime.now()
                item.status = "skipped"
                item.finished_at = now_done
                item.lease_until = None
                item.last_error = "skipped:applicability:required_evidence_absent:post_body"
                item.result = {
                    "status": "skipped",
                    "exit_code": 0,
                    "stderr": "sqlmap_post_body_not_observed",
                    "parsed_result": {"blocked_precondition": "sqlmap_post_body_not_observed"},
                    "finished_at": now_done.isoformat(),
                    "execution_path": "worker_precondition",
                }
                item.updated_at = now_done
                db.add(item)
                from app.services.work_item_attempts import transition_attempt

                transition_attempt(db, item, "skipped", error_class="missing_post_body")
                try:
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                db.commit()
                return {"id": item.id, "status": "skipped", "reason": "sqlmap_post_body_not_observed"}
        if _is_batch:
            execution["targets"] = _batch_targets

        # Everything needed to call local/MCP executors has been snapshotted
        # above. Release the implicit transaction opened by scope/auth/settings
        # reads before any external or long-running executor call. Otherwise a
        # worker can sit idle-in-transaction while Kali/ZAP/LLM/browser work is
        # happening and block scan_jobs/scan_logs through FK/row locks.
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise

        _PHASE_CONTROL_TOOL_NAMES = {
            "credential-boundary-review",
            "post-exploitation-boundary-review",
            "attack-path-correlator",
            "evidence-adjudicator",
            "report-snapshot-builder",
        }
        if (
            _norm_item_tool in {"bl-test", "code-analyzer", "semgrep", "zap-api", "api-skill-top20"}
            or _norm_item_tool in _PHASE_CONTROL_TOOL_NAMES
            or _norm_item_tool.startswith("skill-probe")
        ):
            from app.services.worker_dispatcher import execute_tool_with_workers

            _wire_contract = dict(_item_meta.get("validation_wire") or {})
            _execution_skill_contract = {
                "phase_id": item.phase_id,
                "skill_id": _primary_skill_id,
                "identity_key": _item_meta.get("identity_key"),
                "secondary_identity_key": _item_meta.get("secondary_identity_key"),
                "validation_wire": _wire_contract,
                "input_bindings": dict(_item_meta.get("input_bindings") or {}),
                "expected_signals": dict(_item_meta.get("expected_signals") or {}),
                "api_scan_config": dict(_item_meta.get("api_scan_config") or {}),
                "openapi_url": _item_meta.get("openapi_url"),
                "swagger_url": _item_meta.get("swagger_url"),
                "api_skill_id": _item_meta.get("api_skill_id"),
                "mcp_adapter_contract": execution,
            }
            result = execute_tool_with_workers(
                item.tool_name,
                _dispatch_target,
                scan_mode="unit",
                scan_id=item.scan_job_id,
                skill_id=_primary_skill_id,
                skill_contract=_execution_skill_contract,
                evidence_required=list((dict(_item_meta.get("expected_signals") or {})).values()),
                targets=_batch_targets if _is_batch else None,
            )
            raw_status = str(result.get("status") or "").lower()
            exit_code = result.get("return_code", result.get("exit_code", 0))
            _local_error = str(
                result.get("stderr")
                or result.get("error")
                or result.get("dispatch_error")
                or ""
            ).strip()
            terminal = _backend_local_terminal_status(raw_status, exit_code, _local_error)
            if _norm_item_tool == "zap-api" and terminal == "failed" and item.attempts < item.max_attempts:
                _zap_local_error = _local_error.lower()
                if any(token in _zap_local_error for token in (
                    "connection refused",
                    "connection reset",
                    "zap service unavailable",
                    "zap_unavailable",
                    "max retries exceeded",
                    "read timed out",
                )):
                    terminal = "retry"
            if _norm_item_tool == "api-skill-top20" and terminal == "failed" and item.attempts < item.max_attempts:
                _api_skill_error = _local_error.lower()
                if any(token in _api_skill_error for token in (
                    "503 service unavailable",
                    "502 bad gateway",
                    "504 gateway timeout",
                    "httpstatuserror",
                    "mcp_server",
                    "mcp service unavailable",
                    "read timed out",
                    "connection reset",
                    "connection refused",
                )):
                    terminal = "retry"
            if terminal == "failed" and item.attempts < item.max_attempts and _work_item_tool_is_required(item):
                terminal = "retry"
            if terminal == "failed" and not _local_error:
                _local_error = f"backend_local_failed_without_detail exit_code={exit_code}"
            now_done = datetime.now()
            item.status = terminal
            item.finished_at = now_done if terminal != "retry" else None
            item.lease_until = None if terminal != "retry" else now_done + timedelta(seconds=120)
            item.last_error = (
                "skipped:applicability:source_code_required"
                if terminal == "skipped"
                and _local_error == "source_code_required"
                else (
                    "skipped:backend_local:blocked_precondition"
                    if terminal == "skipped"
                    else _local_error[:2000] or None
                )
            )
            stdout = str(result.get("stdout") or "")
            _parser_stdout_limit = 200_000
            _parsed_result = result.get("parsed") or result.get("parsed_result") or {}
            _findings_extracted = result.get("findings_extracted") or result.get("findings") or []
            if isinstance(_parsed_result, dict):
                _parsed_result = dict(_parsed_result)
                _parsed_result.setdefault("finding_count", len(_findings_extracted))
            _stdout_full_path = ""
            if len(stdout) > _parser_stdout_limit:
                try:
                    from app.services.artifact_store import write_artifact_file
                    _stdout_full_path = write_artifact_file(item.scan_job_id, "full_stdout", stdout, suffix=".txt")
                except Exception:
                    _stdout_full_path = ""
            item.result = {
                "status": raw_status or terminal,
                "exit_code": exit_code,
                "command": result.get("command") or f"{item.tool_name} {_dispatch_target}",
                "stdout_preview": stdout[:3000],
                "stdout_full": stdout[:_parser_stdout_limit],
                "stdout_full_chars": len(stdout),
                "stdout_full_path": _stdout_full_path,
                "stdout_parser_limit_chars": _parser_stdout_limit,
                "stdout_truncated_for_parser": len(stdout) > _parser_stdout_limit,
                "stderr": result.get("stderr") or "",
                "parsed_result": _parsed_result,
                "findings_extracted": _findings_extracted,
                "finished_at": now_done.isoformat(),
                "execution_path": result.get("execution_path") or "backend_local",
                "mcp_used": bool(result.get("mcp_used")),
                "source_agent_id": result.get("source_agent_id"),
                "source_agent_name": result.get("source_agent_name"),
                "evidence_path": _stdout_full_path,
            }
            try:
                from app.services.skill_activity_materializer import materialize_skill_execution

                _activity_execution = materialize_skill_execution(
                    _item_meta,
                    {
                        **item.result,
                        "stdout": stdout,
                        "blocked_reason": _parsed_result.get("blocked_reason") if isinstance(_parsed_result, dict) else None,
                    },
                )
                _item_meta["skill_activity_execution"] = _activity_execution
                item.item_metadata = _item_meta
                item.result["skill_activity_execution"] = _activity_execution
            except Exception as _activity_exc:
                item.item_metadata = {
                    **_item_meta,
                    "skill_activity_execution_error": str(_activity_exc)[:500],
                }
            item.updated_at = now_done
            from app.services.work_item_attempts import transition_attempt

            transition_attempt(
                db,
                item,
                terminal if terminal != "retry" else "failed",
                error_class="backend_local_retry" if terminal == "retry" else (_local_error[:80] or None),
            )
            if _norm_item_tool in {"zap-api", "api-skill-top20"} and job:
                state = dict(job.state_data or {})
                api_config = dict(state.get("api_scan_config") or {})
                api_runs = list(state.get("api_scan_observability_runs") or [])
                _response_observations = list(_parsed_result.get("response_observations") or [])
                _http_status_counts: dict[str, int] = {}
                _observation_error_counts: dict[str, int] = {}
                for _observation in _response_observations[:300]:
                    if not isinstance(_observation, dict):
                        continue
                    if _observation.get("ok"):
                        _status_key = str(int(_observation.get("status_code") or 0))
                        _http_status_counts[_status_key] = int(_http_status_counts.get(_status_key) or 0) + 1
                    else:
                        _error_key = str(_observation.get("error") or "unknown")
                        _observation_error_counts[_error_key] = int(_observation_error_counts.get(_error_key) or 0) + 1
                _skill_results = list(_parsed_result.get("skill_results") or [])[:20]
                _finding_count = len(_findings_extracted)
                _execution_outcome = ""
                if _norm_item_tool == "api-skill-top20":
                    if terminal != "completed":
                        _execution_outcome = "not_completed"
                    elif _finding_count > 0:
                        _execution_outcome = "executed_with_findings"
                    elif _response_observations:
                        _execution_outcome = "executed_no_findings"
                    else:
                        _execution_outcome = "executed_without_observable_http_responses"
                summary = {
                    "work_item_id": item.id,
                    "status": terminal,
                    "target": item.target,
                    "tool": item.tool_name,
                    "api_skill_id": _item_meta.get("api_skill_id"),
                    "openapi_url": _parsed_result.get("openapi_url"),
                    "scan_policy": _parsed_result.get("scan_policy"),
                    "import_source": _parsed_result.get("import_source"),
                    "rewritten_spec": dict(_parsed_result.get("rewritten_spec") or {}),
                    "skills_total": int(_parsed_result.get("skills_total") or 0),
                    "endpoint_count": int(_parsed_result.get("endpoint_count") or 0),
                    "identity_count": int(_parsed_result.get("identity_count") or 0),
                    "skill_results": _skill_results,
                    "endpoint_coverage_complete": bool(_parsed_result.get("endpoint_coverage_complete", True)),
                    "endpoint_coverage_gaps": list(_parsed_result.get("endpoint_coverage_gaps") or [])[:20],
                    "api_skill_execution_outcome": _execution_outcome,
                    "response_observation_count": int(_parsed_result.get("response_observation_count") or len(_response_observations)),
                    "anonymous_exposure_candidates": int(_parsed_result.get("anonymous_exposure_candidates") or 0),
                    "http_status_counts": _http_status_counts,
                    "observation_error_counts": _observation_error_counts,
                    "inventory_source": _parsed_result.get("inventory_source") or "",
                    "reused_inventory_scan_ids": list(_parsed_result.get("reused_inventory_scan_ids") or []),
                    "spec_fallback_reason": _parsed_result.get("spec_fallback_reason") or "",
                    "api_spec_ingestion": dict(_parsed_result.get("api_spec_ingestion") or {}),
                    "imported_url_count": int(_parsed_result.get("imported_url_count") or 0),
                    "alert_count": int(_parsed_result.get("alert_count") or 0),
                    "finding_count": _finding_count,
                    "active_error": _parsed_result.get("active_error") or "",
                    "finished_at": now_done.isoformat(),
                }
                api_runs.append(summary)
                state["api_scan_observability_runs"] = api_runs[-20:]
                state["api_scan_observability"] = {
                    "enabled": True,
                    "latest_status": terminal,
                    "spec_url": summary.get("openapi_url") or api_config.get("spec_url") or "",
                    "scanner": "API Top 20 Skills" if _norm_item_tool == "api-skill-top20" else "OWASP ZAP",
                    "activity": "api_skill_top20" if _norm_item_tool == "api-skill-top20" else "openapi_dast",
                    "latest": summary,
                }
                job.state_data = state
                if _norm_item_tool == "api-skill-top20" and terminal == "completed":
                    # Materializa as observações como EndpointObservation do
                    # inventário (headers/status por rota) — sem isso o painel
                    # de superfície acusava rotas sem análise de headers mesmo
                    # com o catálogo drenado (scan #18).
                    try:
                        from app.services.execution_context_service import materialize_api_skill_endpoint_observations

                        materialize_api_skill_endpoint_observations(db, job, _parsed_result)
                    except Exception:
                        pass
                db.add(ScanLog(
                    scan_job_id=item.scan_job_id,
                    source="api-scan",
                    level="INFO",
                    message=(
                        f"api_scan_finish item={item.id} status={terminal} target={item.target} "
                        f"tool={item.tool_name} spec_url={summary.get('openapi_url')} "
                        f"imported_urls={summary['imported_url_count']} alerts={summary['alert_count']} "
                        f"skills={summary['skills_total']} endpoints={summary['endpoint_count']} findings={summary['finding_count']} "
                        f"active_error={summary['active_error']}"
                    )[:4000],
                ))
            try:
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            for _sid in _skill_ids:
                db.add(AgentTraceEvent(
                    scan_id=item.scan_job_id,
                    event_type="skill_execution_result",
                    from_node="work_queue",
                    to_node="supervisor",
                    skill_id=_sid[:120],
                    tool_name=str(item.tool_name or "")[:100],
                    capability=str(item.phase_id or "")[:100],
                    status=terminal,
                    payload={
                        "work_item_id": item.id,
                        "phase_id": item.phase_id,
                        "target": item.target,
                        "tool_name": item.tool_name,
                        "execution_path": result.get("execution_path") or "backend_local",
                        "mcp_used": bool(result.get("mcp_used")),
                        "skill_activity_execution": dict(_item_meta.get("skill_activity_execution") or {}),
                    },
                    created_at=now_done,
                ))
            db.add(ScanLog(
                scan_job_id=item.scan_job_id,
                source="work-queue",
                level="INFO",
                message=(
                    f"work_item_finish id={item.id} phase={item.phase_id} target={item.target} "
                    f"tool={item.tool_name} status={terminal} execution_path={result.get('execution_path') or 'backend_local'}"
                ),
            ))
            _recovery_item = None
            if job:
                try:
                    from app.services.runtime_supervisor import evaluate_runtime_outcome
                    from app.services.runtime_supervisor import apply_recovery_decision, materialize_replan

                    _runtime_decision = evaluate_runtime_outcome(db, job, item)
                    apply_recovery_decision(item, _runtime_decision)
                    _recovery_item = materialize_replan(db, item, _runtime_decision, job=job)
                    if _runtime_decision.get("action") == "open_broken_glass" and terminal in {"skipped", "failed", "timeout"}:
                        item.item_metadata = {
                            **dict(item.item_metadata or {}),
                            "runtime_supervisor_decision": _runtime_decision,
                        }
                        item.last_error = f"supervisor_broken_glass:{';'.join(_runtime_decision.get('reasons') or [])}"[:2000]
                        item.status = "blocked"
                        item.finished_at = datetime.now()
                        item.lease_until = None
                except Exception as _runtime_exc:
                    logger.warning("runtime supervisor evaluation failed item=%s: %s", item.id, _runtime_exc)
            db.commit()
            if terminal == "completed":
                try:
                    from app.services.findings_extractor import persist_findings_from_work_item as _persist_findings

                    _persist_findings(db, item, job)
                    db.commit()
                except Exception:
                    db.rollback()
            # Backend-local tools return from this branch and never enter the
            # asynchronous MCP poller below.  Close a P21 validation wire here
            # as the same terminal hook used by polled tools.
            if terminal != "retry" and item.phase_id == "P21" and _item_meta.get("validation_wire_id"):
                try:
                    _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item)
                    db.commit()
                    _schedule_post_scan_followups(_post_scan_followups)
                except Exception as _wire_exc:
                    db.rollback()
                    logger.warning(
                        "backend-local validation wire consume failed item=%s: %s",
                        item.id,
                        _wire_exc,
                    )
            if terminal == "retry" and _is_post_scan_revalidation(item, job):
                schedule_post_scan_validation_wire(item.id, countdown=30)
            if _recovery_item is not None:
                _schedule_scan_work_dispatch(item.scan_job_id, countdown=1)
            return {"id": item.id, "status": item.status, "recovery_work_item_id": getattr(_recovery_item, "id", None), "execution_path": result.get("execution_path") or "backend_local"}

        # Never pass timeout to the kali runner — the profile's own timeout is
        # the authoritative limit. A backend-side value kills long-running tools.
        execution.get("arguments", {}).pop("timeout", None)

        response = requests.post(
            f"{settings.mcp_server_url.rstrip('/')}/mcp/submit",
            json=execution,
            timeout=30,
        )
        result = dict(response.json())
        from app.services.work_item_attempts import transition_attempt

        transition_attempt(
            db,
            item,
            "mcp_accepted" if response.status_code < 300 else "failed",
            mcp_request_id=result.get("mcp_request_id") or result.get("request_id"),
            error_class=None if response.status_code < 300 else "mcp_rejected",
        )
        response.raise_for_status()
        db.refresh(job)
        if _scan_is_terminal(job.status) and not _is_post_scan_revalidation(item, job):
            try:
                from app.services.scan_work_queue import kali_inflight_release
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            _finish_work_item_for_terminal_scan(item, job.status, "after_submit")
            db.commit()
            return {"id": item.id, "status": item.status, "scan_status": job.status}
        if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            try:
                from app.services.scan_work_queue import kali_inflight_release
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            item.status = "queued"
            item.lease_until = None
            item.last_error = f"{job.status}_after_submit"
            item.updated_at = datetime.now()
            db.commit()
            return {"id": item.id, "status": "queued", "scan_status": job.status}
        raw_status = str(result.get("status") or "").lower()
        if raw_status != "submitted":
            # 'skipped' = terminal, non-retryable (e.g. tool/profile genuinely
            # missing). Don't burn retries — mark terminal so the phase completes
            # and its gate fires. Other non-submit statuses retry up to max.
            if raw_status == "skipped":
                item.status = "skipped"
                item.lease_until = None
                item.finished_at = datetime.now()
            else:
                item.status = "retry" if item.attempts < item.max_attempts else (raw_status or "failed")
                item.lease_until = datetime.now() + timedelta(seconds=120) if item.status == "retry" else None
                item.finished_at = datetime.now() if item.status != "retry" else None
            item.last_error = str(result.get("error") or "mcp_submit_failed")[:2000]
            transition_attempt(
                db,
                item,
                "skipped" if item.status == "skipped" else "failed",
                mcp_request_id=result.get("mcp_request_id"),
                runner_job_id=result.get("kali_job_id") or result.get("dispatch_task_id"),
                error_class=str(result.get("error") or raw_status or "mcp_submit_failed")[:80],
            )
        else:
            timeout = int(result.get("timeout") or 300)
            item.status = "submitted"
            # lease = tool_timeout + generous polling buffer (at least 600s / 10 min)
            # This prevents premature expiration when poll tasks are briefly delayed
            # (e.g. during worker pool contention on startup).
            item.lease_until = datetime.now() + timedelta(seconds=max(600, timeout + 300))
            item.last_error = None
            item.result = {
                "status": "submitted",
                "mcp_execution_id": result.get("mcp_execution_id"),
                "mcp_request_id": result.get("mcp_request_id"),
                "kali_job_id": result.get("kali_job_id") or result.get("dispatch_task_id"),
                "dispatch_task_id": result.get("dispatch_task_id"),
                "profile": result.get("profile"),
                "timeout": timeout,
                "execution_path": result.get("execution_path"),
                "submitted_at": datetime.now().isoformat(),
            }
            transition_attempt(
                db,
                item,
                "runner_started",
                mcp_request_id=result.get("mcp_request_id"),
                runner_job_id=result.get("kali_job_id") or result.get("dispatch_task_id"),
            )
            _schedule_work_item_poll(item.id, countdown=5)
        item.updated_at = datetime.now()
        try:
            execution_key = f"wi-{item.id}"
            run = (
                db.query(ExecutedToolRun)
                .filter(
                    ExecutedToolRun.scan_job_id == item.scan_job_id,
                    ExecutedToolRun.execution_key == execution_key,
                )
                .first()
            )
            if not run:
                run = ExecutedToolRun(
                    scan_job_id=item.scan_job_id,
                    execution_context=str(getattr(item, "execution_context", "external") or "external"),
                    phase_id=str(item.phase_id or "")[:10] or None,
                    skill_id=str(_primary_skill_id or "")[:120] or None,
                    tool_name=str(item.tool_name or "")[:100],
                    profile=str(item.profile or item.tool_name or "")[:120] or None,
                    target=str(_dispatch_target or item.target or "")[:500],
                    execution_key=execution_key,
                    arguments_hash=str(item.id)[:80],
                    status=str(item.status or "submitted")[:50],
                    created_at=datetime.now(),
                )
                db.add(run)
            run.phase_id = str(item.phase_id or "")[:10] or None
            run.execution_context = str(getattr(item, "execution_context", "external") or "external")
            run.skill_id = str(_primary_skill_id or "")[:120] or None
            run.profile = str(item.profile or item.tool_name or "")[:120] or None
            run.target = str(_dispatch_target or item.target or "")[:500]
            run.status = str(item.status or "submitted")[:50]
            run.error_message = str(item.last_error or "")[:2000] or None
        except Exception:
            pass

        counts = work_queue_counts(db, item.scan_job_id)
        state = dict(job.state_data or {})
        state["work_queue_counts"] = counts
        job.state_data = state
        db.add(ScanLog(
            scan_job_id=item.scan_job_id,
            source="work-queue",
            level="INFO",
            message=(
                f"work_item_submit id={item.id} phase={item.phase_id} target={item.target} "
                f"tool={item.tool_name} status={item.status} kali_job_id={(item.result or {}).get('kali_job_id')}"
            ),
        ))
        _post_scan_followups: list[int] = []
        if item.status in {"completed", "done", "failed", "timeout", "skipped"}:
            _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item)
        db.commit()
        _schedule_post_scan_followups(_post_scan_followups)
        if item.status == "retry" and _is_post_scan_revalidation(item, job):
            schedule_post_scan_validation_wire(item.id, countdown=120)
        return {"id": item.id, "status": item.status}
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if item:
            transient_error = _is_transient_worker_error(exc)
            attempts = int(item.attempts or 0)
            max_attempts = int(item.max_attempts or 1)
            if transient_error and attempts >= max_attempts and max_attempts < 3:
                item.max_attempts = attempts + 1
                max_attempts = int(item.max_attempts or max_attempts)
            item.status = "retry" if attempts < max_attempts else "failed"
            item.last_error = (
                f"transient_worker_error_retry:{exc!s}"[:2000]
                if transient_error and item.status == "retry"
                else str(exc)[:2000]
            )
            item.lease_until = datetime.now() + timedelta(seconds=120) if item.status == "retry" else None
            item.finished_at = datetime.now() if item.status == "failed" else None
            from app.services.work_item_attempts import transition_attempt

            transition_attempt(
                db,
                item,
                "failed",
                error_class="transient_worker_error" if transient_error else "worker_error",
            )
            # ── Camada 0: semaphore leak fix — release slot on exception ──────
            if item.status == "failed":
                try:
                    from app.services.scan_work_queue import kali_inflight_release as _release_exc
                    _release_exc(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
            _post_scan_followups = (
                _consume_validation_wire_and_collect_followups(db, job, item)
                if item.status == "failed" and job is not None else []
            )
            db.commit()
            _schedule_post_scan_followups(_post_scan_followups)
            if item.status == "retry" and job is not None and _is_post_scan_revalidation(item, job):
                schedule_post_scan_validation_wire(item.id, countdown=120)
        return {"id": item_id, "status": "error", "error": str(exc)}
    finally:
        if _execute_lock is not None:
            try:
                _lock_value = _execute_lock.get(_execute_lock_key)
                if isinstance(_lock_value, bytes):
                    _lock_value = _lock_value.decode("utf-8", errors="ignore")
                if str(_lock_value or "") == _execute_lock_token:
                    _execute_lock.delete(_execute_lock_key)
            except Exception:
                pass
        db.close()


def _resolve_linkfinder_stdout_to_absolute_urls(stdout: str, base_target: str) -> str:
    """linkfinder emits bare paths pulled out of JS source (e.g.
    "/rest/products/search"), not absolute URLs like katana/gospider/
    hakrawler -- extract_endpoints_from_crawl only keeps lines starting with
    http(s), so a relative path is silently dropped unless resolved against
    the crawled target first."""
    from urllib.parse import urljoin

    resolved_lines = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("http://") or line.startswith("https://"):
            resolved_lines.append(line)
            continue
        try:
            resolved_lines.append(urljoin(base_target, line))
        except Exception:
            continue
    return "\n".join(resolved_lines)


@celery.task(name="poll_scan_work_item", queue=SCAN_POLL_QUEUE, ignore_result=True)
def poll_scan_work_item(item_id: int, _poll_token: str | None = None):
    """Poll an async MCP/Kali job and persist the terminal result."""
    from datetime import datetime, timedelta
    import requests
    from app.db.session import SessionLocal
    from app.core.config import settings
    from app.models.models import ExecutedToolRun, ScanJob, ScanLog, ScanWorkItem
    from app.services.scan_work_queue import work_queue_counts

    _pending_key = f"poll_pending:{int(item_id)}"
    if _poll_token:
        if not _singleflight_claim(_pending_key, _poll_token):
            return {"id": item_id, "status": "duplicate_poll", "reason": "stale_poll_token"}
    elif not _legacy_delivery_allowed(f"poll_legacy_guard:{int(item_id)}", ttl=10):
        return {"id": item_id, "status": "duplicate_poll", "reason": "legacy_poll_rate_limited"}

    db = SessionLocal()
    try:
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if not item:
            return {"error": f"work item {item_id} not found"}
        if item.status != "submitted":
            return {"id": item.id, "status": item.status}
        job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
        if job and _scan_is_terminal(job.status) and not _is_post_scan_revalidation(item, job):
            try:
                from app.services.scan_work_queue import kali_inflight_release
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            _finish_work_item_for_terminal_scan(item, job.status, "before_poll")
            db.commit()
            return {"id": item.id, "status": item.status, "scan_status": job.status}
        if job and str(job.status or "").lower() in HALTED_SCAN_STATUSES:
            try:
                from app.services.scan_work_queue import kali_inflight_release
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass
            item.status = "queued"
            item.lease_until = None
            item.last_error = f"{job.status}_before_poll"
            item.updated_at = datetime.now()
            db.commit()
            return {"id": item.id, "status": "queued", "scan_status": job.status}
        result_state = dict(item.result or {})
        kali_job_id = str(result_state.get("kali_job_id") or result_state.get("dispatch_task_id") or "")
        if not kali_job_id:
            item.status = "retry" if item.attempts < item.max_attempts else "failed"
            item.last_error = "missing_kali_job_id"
            item.lease_until = datetime.now() + timedelta(seconds=120) if item.status == "retry" else None
            item.finished_at = datetime.now() if item.status == "failed" else None
            db.commit()
            return {"id": item.id, "status": item.status}

        # Important: do not keep a SQLAlchemy transaction open while polling the
        # external runner. A SELECT above starts a transaction; if we then wait
        # on MCP/Kali with the Session alive, Postgres sees an
        # "idle in transaction" backend that can block scan_jobs/scan_logs and
        # cascade into lock timeouts. Commit/close the read snapshot, perform
        # network I/O, then open a fresh short-lived transaction to persist.
        db.commit()
        db.close()
        status_response = requests.get(
            f"{settings.mcp_server_url.rstrip('/')}/mcp/jobs/{kali_job_id}",
            timeout=30,
        )
        status_response.raise_for_status()
        status_payload = dict(status_response.json())
        raw_status = str(status_payload.get("status") or "").lower()
        db = SessionLocal()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if not item:
            return {"error": f"work item {item_id} not found"}
        job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
        if item.status != "submitted":
            return {"id": item.id, "status": item.status}
        result_state = dict(item.result or result_state)
        if raw_status not in {"done", "failed", "timeout", "skipped"}:
            _now = datetime.now()
            _runner_timeout = max(60, int(result_state.get("timeout") or 300))
            item.lease_until = _now + timedelta(seconds=max(600, _runner_timeout + 300))
            result_state["last_poll"] = _now.isoformat()
            result_state["kali_status"] = raw_status or "running"
            # Preserve the runner's independent process heartbeat. Output may
            # remain silent during blind/time-based validation, so last_poll is
            # only transport health; runner_heartbeat_at proves the subprocess
            # itself was alive at the reported instant.
            result_state["runner_heartbeat_at"] = status_payload.get("heartbeat_at")
            result_state["runner_heartbeat_sequence"] = int(status_payload.get("heartbeat_sequence") or 0)
            result_state["runner_output_activity_at"] = status_payload.get("output_activity_at")
            result_state["runner_output_bytes"] = int(status_payload.get("output_bytes") or 0)
            result_state["runner_elapsed_seconds"] = status_payload.get("elapsed_seconds")
            result_state["runner_timeout_policy"] = dict(status_payload.get("timeout_policy") or {})
            from app.services.work_item_attempts import transition_attempt

            transition_attempt(
                db,
                item,
                "runner_started",
                runner_job_id=kali_job_id,
            )
            # P1 — heartbeat de progresso VISÍVEL. O updated_at já era tocado a
            # cada poll (sinal mudo p/ o watchdog), mas o branch "ainda rodando"
            # não emitia log nenhum — então no log/UI o job parecia morto. Conta
            # os polls e emite um ScanLog de progresso a cada ~60s (poll=15s) p/
            # operador e watchdog distinguirem "progredindo" de "preso".
            _polls = int(result_state.get("poll_count") or 0) + 1
            result_state["poll_count"] = _polls
            item.result = result_state
            item.updated_at = _now
            # The durable item heartbeat and ScanLog below are sufficient while
            # the runner is active. Updating ScanJob.state_data on every poll
            # rewrote a 500+ KiB JSON document and caused row-lock contention
            # between concurrent pollers during scan #67.
            if _polls == 1 or _polls % 4 == 0:
                _started_at = item.started_at or _now
                _elapsed = int((_now - _started_at).total_seconds())
                db.add(ScanLog(
                    scan_job_id=item.scan_job_id,
                    source="work-queue",
                    level="INFO",
                    message=(
                        f"work_item_progress id={item.id} phase={item.phase_id} "
                        f"target={item.target} tool={item.tool_name} "
                        f"kali_status={raw_status or 'running'} elapsed={_elapsed}s poll={_polls} "
                        f"runner_heartbeat={result_state.get('runner_heartbeat_at') or 'pending'} "
                        f"heartbeat_seq={result_state.get('runner_heartbeat_sequence') or 0} "
                        f"output_bytes={result_state.get('runner_output_bytes') or 0}"
                    ),
                ))
            db.commit()
            _schedule_work_item_poll(item.id, countdown=15)
            return {"id": item.id, "status": "submitted", "kali_status": raw_status}

        db.commit()
        db.close()
        result_response = requests.get(
            f"{settings.mcp_server_url.rstrip('/')}/mcp/jobs/{kali_job_id}/result",
            timeout=75,
        )
        result_response.raise_for_status()
        result = dict(result_response.json())
        db = SessionLocal()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if not item:
            return {"error": f"work item {item_id} not found"}
        job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
        if item.status != "submitted":
            return {"id": item.id, "status": item.status}
        result_state = dict(item.result or result_state)
        if job:
            db.refresh(job)
            if _scan_is_terminal(job.status) and not _is_post_scan_revalidation(item, job):
                try:
                    from app.services.scan_work_queue import kali_inflight_release
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                _finish_work_item_for_terminal_scan(item, job.status, "before_result_persist")
                db.commit()
                return {"id": item.id, "status": item.status, "scan_status": job.status}
            if str(job.status or "").lower() in HALTED_SCAN_STATUSES:
                try:
                    from app.services.scan_work_queue import kali_inflight_release
                    kali_inflight_release(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                item.status = "queued"
                item.lease_until = None
                item.last_error = f"{job.status}_before_result_persist"
                item.updated_at = datetime.now()
                db.commit()
                return {"id": item.id, "status": "queued", "scan_status": job.status}
        exit_code = result.get("return_code", result.get("exit_code"))
        terminal = "completed" if raw_status in {"done", "success"} and exit_code == 0 else raw_status
        terminal_error = _terminal_result_error(result, raw_status, exit_code)
        if (
            terminal in {"failed", "timeout"}
            and item.attempts < item.max_attempts
            and (
                _is_recoverable_runner_infra_error(terminal_error)
                or _work_item_tool_is_required(item)
            )
        ):
            terminal = "retry"

        item.status = terminal
        item.finished_at = datetime.now() if terminal != "retry" else None
        item.lease_until = None if terminal != "retry" else datetime.now() + timedelta(seconds=120)
        item.last_error = terminal_error
        from app.services.work_item_attempts import transition_attempt

        transition_attempt(
            db,
            item,
            terminal if terminal != "retry" else "failed",
            runner_job_id=kali_job_id,
            error_class=terminal_error if terminal != "completed" else None,
        )

        # Libera slot no semáforo Redis global quando tarefa termina (não é retry)
        if terminal != "retry":
            try:
                from app.services.scan_work_queue import kali_inflight_release
                kali_inflight_release(str(item.resource_class or "light"), 1)
            except Exception:
                pass

        # ── L2: Interactsh OOB — poll for callbacks and confirm blind findings ─
        if terminal != "retry" and job:
            try:
                from app.services.interactsh_callback import check_and_confirm_oob_findings
                _oob_confirmed = check_and_confirm_oob_findings(db, job.id)
                if _oob_confirmed > 0:
                    import logging as _ooblog
                    _ooblog.getLogger(__name__).info(
                        "interactsh_oob scan=%d confirmed=%d", job.id, _oob_confirmed
                    )
            except Exception as _ooberr:
                pass  # OOB polling is best-effort

        # Capture full stdout BEFORE truncating for storage — parsers see the whole output
        _full_stdout = str(result.get("stdout") or "")
        _parser_stdout_limit = 200_000
        _parsed_result = result.get("parsed")
        _scope_output_guard: dict[str, Any] = {}
        if str(item.tool_name or "").strip().lower() == "httpx":
            from app.services.scan_scope import (
                authorized_scope_from_target_query as _scope_roots,
                filter_httpx_output_to_authorized_scope as _filter_httpx_scope,
            )
            _parsed_result, _full_stdout, _scope_output_guard = _filter_httpx_scope(
                _parsed_result,
                _full_stdout,
                _scope_roots(str(job.target_query or "")) if job else [],
            )
            if job and _parsed_result:
                from app.services.endpoint_discovery import promote_httpx_results_to_test_queue

                _scope_output_guard["endpoint_test_promotion"] = promote_httpx_results_to_test_queue(
                    db,
                    job,
                    item,
                    _parsed_result,
                )
            if _scope_output_guard.get("rejected_count") or _scope_output_guard.get("rejected_hosts"):
                db.add(ScanLog(
                    scan_job_id=item.scan_job_id,
                    source="scope-guard",
                    level="WARNING",
                    message=(
                        f"tool_output_scope_blocked item={item.id} tool=httpx "
                        f"rejected={_scope_output_guard.get('rejected_count', 0)} "
                        f"hosts={_scope_output_guard.get('rejected_hosts', [])}"
                    )[:4000],
                ))
            if _scope_output_guard.get("allowed_redirects"):
                from app.services.scan_work_queue import enqueue_scope_safe_redirect_probes
                _scope_output_guard["redirect_probe_schedule"] = enqueue_scope_safe_redirect_probes(
                    db,
                    job,
                    item,
                    list(_scope_output_guard.get("allowed_redirects") or []),
                )
        from app.services.tool_output_compression import compress_tool_output as _compress_stdout
        _stdout_full_path = ""
        if len(_full_stdout) > _parser_stdout_limit:
            try:
                from app.services.artifact_store import write_artifact_file
                _stdout_full_path = write_artifact_file(item.scan_job_id, "full_stdout", _full_stdout, suffix=".txt")
            except Exception:
                _stdout_full_path = ""
        item.result = {
            **result_state,
            "status": raw_status,
            "exit_code": exit_code,
            "command": result.get("command"),
            "stdout_path": result.get("stdout_path") or result.get("workdir"),
            "stderr_path": result.get("stderr_path"),
            "duration_seconds": result.get("duration_seconds"),
            "error": result.get("error"),
            "stderr_preview": str(result.get("stderr") or "")[:3000] or None,
            # display only — never fed to a parser, safe to lossily compact
            "stdout_preview": _compress_stdout(_full_stdout, max_chars=3000),
            "stdout_full": _full_stdout[:_parser_stdout_limit],        # parser input (bounded for JSONB safety)
            "stdout_full_chars": len(_full_stdout),
            "stdout_full_path": _stdout_full_path,
            "stdout_parser_limit_chars": _parser_stdout_limit,
            "stdout_truncated_for_parser": len(_full_stdout) > _parser_stdout_limit,
            "parsed_result": _parsed_result,
            "egress_context": result.get("egress_context") or {},
            "egress_observation": result.get("egress_observation") or {},
            "batch_targets": list(result.get("batch_targets") or []),
            "batch_target_count": int(result.get("batch_target_count") or 0),
            "batch_target_file_sha256": result.get("batch_target_file_sha256"),
            "scope_output_guard": _scope_output_guard,
            "finished_at": datetime.now().isoformat(),
            "evidence_path": _stdout_full_path or result.get("evidence_path") or "",
        }
        try:
            from app.services.skill_activity_materializer import materialize_skill_execution

            _activity_execution = materialize_skill_execution(
                dict(item.item_metadata or {}),
                {
                    **item.result,
                    "stdout": _full_stdout,
                    "blocked_reason": _parsed_result.get("blocked_reason") if isinstance(_parsed_result, dict) else None,
                },
            )
            _item_meta = dict(item.item_metadata or {})
            _item_meta["skill_activity_execution"] = _activity_execution
            item.item_metadata = _item_meta
            item.result["skill_activity_execution"] = _activity_execution
        except Exception as _activity_exc:
            _item_meta = dict(item.item_metadata or {})
            _item_meta["skill_activity_execution_error"] = str(_activity_exc)[:500]
            item.item_metadata = _item_meta
        item.updated_at = datetime.now()
        db.commit()
        db.refresh(item)
        if job:
            job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()

        run_status = "success" if item.status == "completed" else ("failed" if item.status in {"failed", "timeout", "skipped"} else "timeout")
        try:
            # Upsert to avoid UniqueViolation when the same tool+target re-runs
            # (happens after worker restarts reset items to queued)
            from sqlalchemy.dialects.postgresql import insert as _pg_insert
            import hashlib as _hashlib
            import json as _json
            _execution_key = f"wi-{item.id}"
            _arguments_hash = _hashlib.sha256(_json.dumps(execution.get("arguments") or {}, sort_keys=True, default=str).encode()).hexdigest()[:20]
            _upsert_stmt = (
                _pg_insert(ExecutedToolRun.__table__)
                .values(
                    scan_job_id=item.scan_job_id,
                    phase_id=item.phase_id,
                    skill_id=_primary_skill_id[:120] if _primary_skill_id else None,
                    tool_name=item.tool_name[:100],
                    profile=(item.profile or item.tool_name)[:120],
                    target=item.target[:500],
                    execution_key=_execution_key,
                    arguments_hash=_arguments_hash,
                    status=run_status,
                    error_message=item.last_error,
                    execution_time_seconds=(
                        float(result.get("duration_seconds"))
                        if result.get("duration_seconds") is not None else None
                    ),
                    created_at=datetime.now(),
                )
                .on_conflict_do_update(
                    constraint="uq_executed_tool_runs_scan_execution_key",
                    set_={
                        "phase_id": item.phase_id,
                        "skill_id": _primary_skill_id[:120] if _primary_skill_id else None,
                        "profile": (item.profile or item.tool_name)[:120],
                        "arguments_hash": _arguments_hash,
                        "status": run_status,
                        "error_message": item.last_error,
                        "execution_time_seconds": (
                            float(result.get("duration_seconds"))
                            if result.get("duration_seconds") is not None else None
                        ),
                    },
                )
            )
            db.execute(_upsert_stmt)
        except Exception:
            db.rollback()
            item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
            job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first() if item else None
            pass  # best-effort; skip run tracking on unexpected error

        # ── Extract and persist findings from completed tool output ──────────
        # Use full_result so parsers receive un-truncated stdout
        findings_created = 0
        if item.status == "completed" and job:
            try:
                from app.services.findings_extractor import persist_findings_from_work_item as _persist_findings
                from app.db.session import SessionLocal as _FindingsSession
                from app.models.models import ScanJob as _FindingsJob, ScanWorkItem as _FindingsItem

                _fdb = _FindingsSession()
                try:
                    _f_item = _fdb.query(_FindingsItem).filter(_FindingsItem.id == item.id).first()
                    _f_job = _fdb.query(_FindingsJob).filter(_FindingsJob.id == job.id).first()
                    if _f_item and _f_job:
                        findings_created = _persist_findings(_fdb, _f_item, _f_job)
                finally:
                    _fdb.close()
            except Exception as _fe:  # noqa: BLE001
                import logging as _log
                _log.getLogger(__name__).warning(
                    "findings_extractor failed for item %s tool=%s: %s", item.id, item.tool_name, _fe
                )
                db.rollback()

        # ── Skill feedback loop: skill → tool execution → result quality ──────
        # This is the operational learning substrate: every work item reports
        # back to the supervisor which skill(s) it served and whether it yielded
        # actionable evidence.
        try:
            from app.services.pentest_outcome_learning import record_outcome as _record_outcome

            if job:
                _record_outcome(
                    db,
                    job,
                    dimension="tool",
                    metric_key=str(item.tool_name or "unknown"),
                    outcome=str(item.status or "unknown"),
                    context=f"phase:{item.phase_id or 'unknown'}",
                    duration_seconds=float(result.get("duration_seconds") or 0.0),
                    metadata={
                        "profile": item.profile,
                        "resource_class": item.resource_class,
                        "findings_created_unvalidated": int(findings_created or 0),
                    },
                )
            _feedback_meta = dict(item.item_metadata or {})
            _feedback_skill_ids = [str(s) for s in _feedback_meta.get("skill_ids") or [] if str(s)]
            if not _feedback_skill_ids and _feedback_meta.get("skill_id"):
                _feedback_skill_ids = [str(_feedback_meta.get("skill_id"))]
            _success = 1 if item.status == "completed" else 0
            _failure = 1 if item.status in {"failed", "timeout"} else 0
            _confirmed_findings = 0
            try:
                from app.models.models import Finding as _FeedbackFinding
                _confirmed_findings = db.query(_FeedbackFinding).filter(
                    _FeedbackFinding.scan_job_id == item.scan_job_id,
                    _FeedbackFinding.tool == str(item.tool_name or ""),
                    _FeedbackFinding.verification_status.in_(("confirmed", "validated")),
                    _FeedbackFinding.details["work_item_id"].astext == str(item.id),
                ).count()
            except Exception:
                _confirmed_findings = 0
            _promoted = 1 if _confirmed_findings > 0 else 0
            _efficiency = 1.0 if _success else 0.0
            _productivity = min(1.0, float(_confirmed_findings) / 3.0) if _success else 0.0
            for _sid in _feedback_skill_ids:
                db.add(SkillScore(
                    scan_id=item.scan_job_id,
                    iteration=int(item.attempts or 0),
                    skill_id=_sid[:120],
                    capability=str(item.phase_id or ""),
                    library_hits=len(_feedback_meta.get("learning_sources") or []),
                    tool_attempts=1,
                    tool_successes=_success,
                    tool_failures=_failure,
                    findings_raw=int(findings_created or 0),
                    findings_promoted=_confirmed_findings,
                    duration_ms=float(result.get("duration_seconds") or 0.0) * 1000.0,
                    efficiency_score=_efficiency,
                    productivity_score=_productivity,
                    created_at=datetime.now(),
                ))
                db.add(AgentTraceEvent(
                    scan_id=item.scan_job_id,
                    event_type="skill_execution_result",
                    from_node="work_queue",
                    to_node="supervisor",
                    skill_id=_sid[:120],
                    tool_name=str(item.tool_name or "")[:100],
                    capability=str(item.phase_id or "")[:100],
                    status="positive" if _promoted else ("success" if _success else "failed"),
                    payload={
                        "work_item_id": item.id,
                        "phase_id": item.phase_id,
                        "target": item.target,
                        "tool_name": item.tool_name,
                        "status": item.status,
                        "findings_created": findings_created,
                        "findings_confirmed": _confirmed_findings,
                        "skill_consultation_ids": list(_feedback_meta.get("skill_consultation_ids") or []),
                        "learning_used": bool(_feedback_meta.get("learning_sources")),
                    },
                    created_at=datetime.now(),
                ))
            db.commit()

            # ── Score real: persist EMA into scan state so next dispatch reads it ─
            # validate_skill_applicability() reads state["skill_execution_scores"]
            # to modulate future decisions; this closes the feedback loop.
            try:
                from app.services.scan_work_queue import update_skill_execution_score as _upd_score
                if job and _feedback_skill_ids:
                    job = (
                        db.query(ScanJob)
                        .filter(ScanJob.id == item.scan_job_id)
                        .populate_existing()
                        .with_for_update()
                        .first()
                    )
                    _score_state = dict(job.state_data or {})
                    if item.status == "skipped":
                        _score_result = "skipped"
                    elif item.status == "completed":
                        _score_result = "productive" if _confirmed_findings > 0 else "unproductive"
                    elif item.status in {"failed", "timeout"}:
                        _score_result = "unproductive"
                    else:
                        _score_result = str(item.status or "unknown")
                    for _sid in _feedback_skill_ids:
                        _upd_score(
                            _score_state,
                            _sid,
                            str(item.tool_name or ""),
                            _score_result,
                            findings_count=int(_confirmed_findings),
                        )
                    job.state_data = _score_state
                    db.commit()
            except Exception:
                pass
        except Exception:
            db.rollback()

        # Fold the just-finished authoritative recon result into the durable
        # per-target qualification map before deciding whether a gate can open.
        if job and item.phase_id in {"P02", "P06"}:
            try:
                from app.services.scan_work_queue import record_recon_work_item_evidence as _record_recon_evidence
                from app.services.recon_observability import emit_recon_event as _emit_recon_event
                from app.db.session import SessionLocal as _FoldSession

                # Sessão dedicada: polls longos derrubam a transação principal
                # (Postgres idle-in-transaction timeout). Sem isolamento o fold
                # morria com InFailedSqlTransaction e o gate P06 nunca abria —
                # 85 itens drenados no scan #21, gate travado no #22.
                _fold_db = _FoldSession()
                try:
                    # Qualification state is a shared JSON document. Acquire the
                    # row lock immediately so concurrent P02/P06 pollers cannot
                    # overwrite each other's per-target evidence.
                    _f_job = (
                        _fold_db.query(ScanJob)
                        .filter(ScanJob.id == item.scan_job_id)
                        .with_for_update()
                        .first()
                    )
                    _f_item = _fold_db.query(ScanWorkItem).filter(ScanWorkItem.id == item.id).first()
                    _evidence_summary = _record_recon_evidence(_f_job, _f_item)
                    if _evidence_summary:
                        _emit_recon_event(
                            _fold_db,
                            _f_job.id,
                            "qualification_evidence_folded",
                            level=(
                                "INFO"
                                if int(_evidence_summary.get("covered_targets") or 0) > 0
                                else "WARNING"
                            ),
                            **_evidence_summary,
                        )
                        _item_meta_recon = dict(item.item_metadata or {})
                        if (
                            item.phase_id == "P06"
                            and _item_meta_recon.get("source") == "p02_open_port_origin"
                            and int(_evidence_summary.get("qualified_targets") or 0) > 0
                        ):
                            from app.services.scan_work_queue import enqueue_scan_work_items as _enqueue_origin_matrix

                            _origin_seed = _enqueue_origin_matrix(
                                _fold_db,
                                _f_job,
                                [str(item.target)],
                                source="p06_nonstandard_origin_promoted",
                            )
                            _emit_recon_event(
                                _fold_db,
                                _f_job.id,
                                "p06_origin_promoted_to_test_matrix",
                                origin=str(item.target),
                                work_items_created=int(_origin_seed.get("created") or 0),
                                work_items_existing=int(_origin_seed.get("existing") or 0),
                            )
                    _fold_db.commit()
                finally:
                    _fold_db.close()
                # A sessão principal ainda segura um snapshot velho do
                # state_data; sem expirar, qualquer commit posterior neste
                # poll sobrescreve o fold recém-persistido (scan #23:
                # preflight.targets={} apesar do fold → P02 não qualificou →
                # drain órfão de 92 itens no início do scan).
                try:
                    db.expire(job, ["state_data"])
                except Exception:
                    pass
            except Exception as _recon_state_err:
                import logging as _recon_state_log
                _recon_state_log.getLogger(__name__).warning(
                    "recon evidence fold failed scan=%s item=%s: %s",
                    item.scan_job_id,
                    item.id,
                    _recon_state_err,
                )

        # Materializa probes HTTP (curl-headers/httpx/curl) como observações de
        # endpoint com response_headers — fecha pelo fluxo o gap "Rotas sem
        # análise de headers" em vez de deixar a evidência morrer no stdout.
        if job and item.status in ("completed", "done", "failed", "timeout", "blocked", "skipped"):
            try:
                from app.services.execution_context_service import (
                    materialize_http_probe_observations as _materialize_http_probe,
                )

                _materialize_http_probe(db, job, item)
            except Exception:
                pass

        # ── Camada 2: Phase gate unblocking ──────────────────────────────────────
        # Progressive unlock: when a gate phase reaches terminal state for a target,
        # unblock all dependent phases for that target.
        #   P02 conclusivo → unlock P06/P15
        #   P06/httpx live → unlock P03-P05/P07-P09/P16
        #   P09 done → triage + unlock P10-P14/P17/P19/P20 for targets WITH findings
        # Failed/timeout/skipped items close their attempt but do NOT qualify a
        # target.  Their dependents remain blocked and become explicit gaps.
        _GATE_PHASES = {"P02", "P06", "P09"}
        if item.phase_id in _GATE_PHASES and item.status in ("completed", "failed", "timeout", "skipped") and job:
            try:
                # Cura transação abortada (idle-in-transaction kill em poll
                # longo) E relê state_data com o fold recém-commitado em sessão
                # dedicada — sem isto o desbloqueio rodava com perfil velho ou
                # morria com InFailedSqlTransaction (scans #21/#22).
                try:
                    db.rollback()
                except Exception:
                    pass
                job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
                from app.services.scan_work_queue import (
                    unblock_phase_items as _unblock,
                    qualified_targets_for_gate as _qualified_gate_targets,
                )
                from sqlalchemy import func as _sfunc2

                _imeta_gate = dict(item.item_metadata or {})
                _is_batch_gate = _is_work_item_batch_target(item.target)
                _gate_targets: list[str] = (
                    list(_imeta_gate.get("batch_targets") or []) if _is_batch_gate else [item.target]
                )

                if _gate_targets:
                    # Check if ALL other items for this gate phase (same target scope) are done
                    from app.models.models import ScanWorkItem as _SWI_gate
                    _TERM_GATE = frozenset({"completed", "done", "failed", "timeout", "skipped"})
                    _still_q = (
                        db.query(_sfunc2.count(_SWI_gate.id))
                        .filter(
                            _SWI_gate.scan_job_id == job.id,
                            _SWI_gate.phase_id == item.phase_id,
                            ~_SWI_gate.status.in_(list(_TERM_GATE)),
                            # Item 'blocked' por supervisor_broken_glass está morto
                            # (nunca roda) — não pode segurar o gate para sempre.
                            ~((_SWI_gate.status == "blocked") & (_SWI_gate.last_error.like("supervisor_broken_glass%"))),
                            _SWI_gate.id != item.id,  # exclude the just-finished item
                        )
                    )
                    if item.phase_id == "P02":
                        _still_q = _still_q.filter(_SWI_gate.tool_name.in_(["naabu", "nmap"]))
                    elif item.phase_id == "P06":
                        _still_q = _still_q.filter(_SWI_gate.tool_name == "httpx")
                    if not _is_batch_gate:
                        # Individual item: only check same target (com variantes
                        # de scheme — produtores semeiam 'host:porta' e
                        # 'http://host:porta' para o mesmo alvo, scan #24).
                        from app.services.scan_work_queue import _target_variants_for_match as _tvm_gate
                        _still_q = _still_q.filter(_SWI_gate.target.in_(_tvm_gate(item.target)))
                        _still_pending_gate = _still_q.scalar() or 0
                    else:
                        # Batch: pendência contada POR ALVO — itens não-terminais
                        # de outra onda/alvo não seguram o gate deste (scan #22:
                        # onda degradada sem porta travou o gate do alvo bom).
                        # Comparação em forma canônica (sem scheme) pelos mesmos
                        # motivos do match por variantes acima.
                        def _canon_gt(_t: str) -> str:
                            return str(_t or "").split("://", 1)[-1].rstrip("/").lower()

                        _gate_set = {_canon_gt(t) for t in _gate_targets if str(t or "")}
                        _still_pending_gate = 0
                        for _pt, _pm in _still_q.with_entities(_SWI_gate.target, _SWI_gate.item_metadata).all():
                            _pt_targets = (
                                [str(t) for t in (dict(_pm or {}).get("batch_targets") or []) if str(t or "")]
                                if str(_pt or "").startswith("__batch__")
                                else [str(_pt or "")]
                            )
                            if _gate_set & {_canon_gt(t) for t in _pt_targets}:
                                _still_pending_gate += 1

                    if _still_pending_gate == 0:
                        # All gate items done → unblock dependents
                        _unblock_targets = _qualified_gate_targets(
                            job.state_data,
                            item.phase_id,
                            _gate_targets,
                        )
                        if not _unblock_targets and item.phase_id in {"P02", "P06"}:
                            db.add(ScanLog(
                                scan_job_id=job.id,
                                source="work-queue",
                                level="WARNING",
                                message=(
                                    f"phase_gate_not_qualified gate={item.phase_id} "
                                    f"targets={len(_gate_targets)} reason=no_authoritative_evidence"
                                ),
                            ))
                            db.flush()
                        if item.phase_id == "P09":
                            # P09 is a positive priority signal, not a negative
                            # gate for unrelated methodologies.
                            from app.services.scan_work_queue import triage_post_p09_injection as _triage_p09
                            _triage_result = _triage_p09(db, job.id)
                            try:
                                from app.services.scan_work_queue import (
                                    repair_authenticated_deep_test_work_items as _repair_g1_deep,
                                )
                                _repair_g1_deep(db, job)
                            except Exception:
                                pass
                            if _triage_result.get("cancelled", 0) > 0:
                                import logging as _trilog
                                _trilog.getLogger(__name__).info(
                                    "triage_post_p09 scan=%d cancelled=%d kept=%d twf=%d",
                                    job.id, _triage_result["cancelled"], _triage_result["kept"],
                                    len(_triage_result.get("targets_with_findings", [])),
                                )
                        if item.phase_id == "P02" and _unblock_targets:
                            try:
                                from app.services.scan_work_queue import (
                                    enqueue_p06_discovered_port_origins as _seed_p06_origins,
                                )

                                _origin_seed = _seed_p06_origins(db, job, _unblock_targets)
                                if int(_origin_seed.get("created") or 0) > 0:
                                    from app.services.recon_observability import (
                                        emit_recon_event as _emit_origin_event,
                                    )
                                    _emit_origin_event(
                                        db,
                                        job.id,
                                        "p06_port_origins_seeded",
                                        source_item_id=item.id,
                                        targets=len(_unblock_targets),
                                        origins_created=int(_origin_seed.get("created") or 0),
                                        origins_existing=int(_origin_seed.get("existing") or 0),
                                    )
                            except Exception as _origin_err:
                                import logging as _origin_log
                                _origin_log.getLogger(__name__).warning(
                                    "p06 port-origin seeding failed scan=%s: %s",
                                    job.id,
                                    _origin_err,
                                )

                        _unblocked = _unblock(db, job.id, _unblock_targets, item.phase_id)
                        try:
                            from app.services.recon_observability import emit_recon_event as _emit_gate_event
                            _emit_gate_event(
                                db,
                                job.id,
                                "phase_gate_decision",
                                level=(
                                    "INFO"
                                    if _unblock_targets or item.phase_id == "P09"
                                    else "WARNING"
                                ),
                                gate_phase=item.phase_id,
                                source_item_id=item.id,
                                candidate_targets=len(_gate_targets),
                                qualified_targets=len(_unblock_targets),
                                unblocked_items=int(_unblocked or 0),
                                still_pending_gate_items=int(_still_pending_gate or 0),
                            )
                        except Exception:
                            pass
                        if _unblocked > 0:
                            import logging as _gatelog
                            _gatelog.getLogger(__name__).info(
                                "phase_gate_unblock scan=%d gate=%s targets=%d unblocked=%d",
                                job.id, item.phase_id, len(_unblock_targets), _unblocked,
                            )
                            db.flush()

                        # ── PoC Batch Scheduler: P09 → P21 ──────────────────────
                        # After P09 (reconnaissance triage) gate unblocks exploitation
                        # phases, bulk-schedule PoC validation items for any HIGH/CRITICAL
                        # candidate findings accumulated during P01-P09.
                        # This catches findings created before poc_validator was wired in,
                        # and ensures ALL reconnaissance findings get a validation chance
                        # before the pentest report is generated.
                        if item.phase_id == "P09":
                            try:
                                from app.services.poc_validator import batch_schedule_poc_validations as _batch_poc
                                _poc_result = _batch_poc(db, job.id, max_findings=30)
                                if _poc_result.get("scheduled", 0) > 0:
                                    import logging as _poclog
                                    _poclog.getLogger(__name__).info(
                                        "poc_batch_scheduler: scan=%d scheduled=%d "
                                        "skipped_confirmed=%d skipped_cap=%d skipped_no_tool=%d",
                                        job.id,
                                        _poc_result.get("scheduled", 0),
                                        _poc_result.get("skipped_confirmed", 0),
                                        _poc_result.get("skipped_cap", 0),
                                        _poc_result.get("skipped_no_tool", 0),
                                    )
                            except Exception as _pocbatch_err:
                                import logging as _pocbatchlog
                                _pocbatchlog.getLogger(__name__).debug(
                                    "poc_batch_scheduler failed scan=%d: %s", job.id, _pocbatch_err
                                )
            except Exception as _gate_err:
                import logging as _gatelog2
                _gatelog2.getLogger(__name__).debug("phase_gate_unblock failed: %s", _gate_err)

        # ── JS endpoint extraction + high-value probe seeding ───────────────
        if item.status == "completed" and job and item.tool_name in (
            "katana", "katana-js", "gospider", "hakrawler", "linkfinder",
        ):
            try:
                from app.services.js_endpoint_extractor import process_crawl_result as _crawl_proc
                _crawl_meta = dict(item.item_metadata or {})
                _crawl_base = item.target
                if _is_work_item_batch_target(item.target):
                    _crawl_base = str((_crawl_meta.get("batch_targets") or [job.target_query])[0])
                _crawl_result_payload = dict(item.result or {})
                if item.tool_name == "linkfinder":
                    _raw_stdout = str(
                        _crawl_result_payload.get("stdout_full")
                        or _crawl_result_payload.get("stdout_preview")
                        or ""
                    )
                    _crawl_result_payload["stdout_full"] = _resolve_linkfinder_stdout_to_absolute_urls(
                        _raw_stdout, _crawl_base
                    )
                _crawl_summary = _crawl_proc(db, job.id, _crawl_base, item.tool_name, _crawl_result_payload)
                if _crawl_summary.get("probes_seeded", 0) > 0 or _crawl_summary.get("high_value_found", 0) > 0:
                    import logging as _jlog
                    _jlog.getLogger(__name__).info(
                        "js_endpoint_extractor: target=%s urls=%d api_paths=%d high_value=%d probes=%d",
                        item.target,
                        _crawl_summary.get("urls", 0),
                        _crawl_summary.get("api_paths", 0),
                        _crawl_summary.get("high_value_found", 0),
                        _crawl_summary.get("probes_seeded", 0),
                    )
            except Exception as _je:
                import logging as _jlog2
                _jlog2.getLogger(__name__).debug("js_endpoint_extractor failed: %s", _je)

        # ── Technology → CVE correlation (async Celery task) ─────────────────
        if item.status == "completed" and job and item.tool_name in (
            "httpx", "whatweb", "whatweb-basic", "nmap", "nmap-http", "nmap-ssl", "nmap-vuln",
            "wapiti", "nuclei", "shodan-cli",
        ):
            try:
                correlate_tech_vulns.apply_async(
                    args=[job.id, item.target, item.tool_name, item.id],
                    countdown=5,
                    queue="worker.unit.reconhecimento",
                )
            except Exception:
                pass

        # ── Identidades descartáveis: provisionar sessão autenticada CEDO ─────
        # O hook do offensive_operator_runner (P08) só roda no caminho da
        # missão LangGraph — scans dirigidos pela fila de work items nunca o
        # alcançam, e todo o ecossistema autenticado (bola_probe, nosql_probe,
        # business_logic_test, user_enum_probe...) lê ScanAuthSession via
        # AuthSessionManager. Disparado na conclusão da descoberta de endpoints
        # (P03/P08), antes das fases que consomem sessão; idempotente via
        # ledger do postprocessor + guarda _self_registration_attempted.
        if item.status == "completed" and job and item.phase_id in ("P03", "P08") and item.target and not _is_work_item_batch_target(item.target):
            try:
                _schedule_scan_postprocessor(
                    job.id, item.id, "identity_provisioning", item.target,
                    queue="worker.unit.reporting",
                    db=db,
                )
            except Exception as _idp_err:
                import logging as _idplog

                _idplog.getLogger(__name__).debug("identity_provisioning schedule failed: %s", _idp_err)

        # ── L4: Multi-identity BOLA/BFLA tester ────────────────────────────────
        # Run after web app scanning phases complete for targets with auth endpoints
        if item.status == "completed" and job and item.phase_id in ("P09", "P10", "P12"):
            try:
                _schedule_scan_postprocessor(
                    job.id, item.id, "multi_identity", item.target,
                    queue="worker.unit.reporting",
                    db=db,
                )
            except Exception as _bola_err:
                import logging as _bolog2
                _bolog2.getLogger(__name__).debug("multi_identity_tester failed: %s", _bola_err)

        # ── L3: LLM operator — proposes novel attack chains after key phases ────
        if item.status == "completed" and job and item.phase_id in ("P09", "P10", "P11"):
            try:
                _schedule_scan_postprocessor(
                    job.id, item.id, "llm_operator", item.target,
                    queue="worker.unit.reporting",
                    db=db,
                )
            except Exception as _llme:
                import logging as _llmlog2
                _llmlog2.getLogger(__name__).debug("llm_operator failed: %s", _llme)

        # BLA (business_logic_analyzer.py) is no longer scheduled here as a
        # second, parallel automatic trigger — it ran unauthenticated (its
        # tests never received a captured session's headers/cookies) and
        # wrote Finding rows directly, bypassing the evidence/scope-guard
        # gate. Its test battery now runs INSIDE bl-test's run_as_tool
        # (business_logic_test.py), which already gets real auth_headers via
        # worker_dispatcher._resolve_auth_context and persists through the
        # gated pipeline — bl-test's own P16/P19 dispatch is the single
        # automatic trigger now. run_business_logic_analysis_postprocess and
        # POST /scans/{id}/business-logic remain available for on-demand use.

        # ── JSP: JS Prototype Pollution Analyzer — after crawl/nuclei ─────────
        # Triggered after katana (P08) or nuclei (P09) completes. Node.js apps
        # identified by tech stack detection get full pollution test suite.
        if item.status == "completed" and job and item.tool_name in (
            "katana", "katana-js", "httpx", "nuclei", "whatweb",
        ):
            try:
                _state_jsp = dict(job.state_data or {})
                _jsp_done_key = f"jsp_done_{item.target}"
                if not _state_jsp.get(_jsp_done_key):
                    # Only run if target shows Node.js/Express signals
                    _tech_str = str(item.result or "").lower()
                    _is_node_target = any(kw in _tech_str for kw in [
                        "node", "express", "nestjs", "next.js", "nuxt", "fastify",
                        "x-powered-by: express", "x-powered-by: next.js",
                        "vercel", "netlify",
                    ])
                    if _is_node_target:
                        _schedule_scan_postprocessor(
                            job.id, item.id, "js_pollution", item.target,
                            queue="worker.unit.exploitation",
                            db=db,
                        )
            except Exception as _jsp_err:
                import logging as _jsplog2
                _jsplog2.getLogger(__name__).debug("js_pollution_analyzer failed: %s", _jsp_err)

        # ── ZAP: OWASP ZAP baseline scan — after endpoint discovery populates
        # OffensiveEndpoint ──
        # ZAP runs as a separate container (zap:8090), not via Kali CLI, so it's
        # triggered as a post-processing hook (like js_pollution/multi_identity).
        # Previously gated on P06/P07 (HTTP fingerprint/WAF detection) completing
        # — but P06/P07 are gate SIBLINGS of P03 in PHASE_GATE (both unblock the
        # instant P02 finishes), and the dispatcher drains gate phases (P02/P06/P09)
        # ahead of P03, so ZAP structurally fired before any crawler had populated
        # OffensiveEndpoint — its spider ran blind, endpoint-discovery-wise, on
        # every scan regardless of auth. Gated on P03/P08 (the real endpoint-
        # discovery phases: katana/gospider/hakrawler/feroxbuster/dirsearch, and JS
        # endpoint analysis) instead, so ZAP's own spider has real endpoint context
        # by the time it runs. Findings go through the same gated path.
        # One ZAP run per target per scan (guarded by state key).
        if item.status == "completed" and job and item.phase_id in ("P03", "P08") and item.target and not _is_work_item_batch_target(item.target):
            try:
                _schedule_scan_postprocessor(
                    job.id, item.id, "zap", item.target,
                    queue="worker.unit.exploitation",
                    db=db,
                )
            except Exception:
                pass
            # Same trigger point (endpoints now exist) seeds skill-probe items
            # for the markdown-only skills — see skill_execution_engine.py.
            # No-ops (returns 0) without a valid captured session.
            try:
                from app.services.skill_execution_engine import seed_skill_probe_items

                for _sp_phase in ("P13", "P16", "P19"):
                    seed_skill_probe_items(db, job, _sp_phase, item.target)
            except Exception:
                pass

        if False and item.status == "completed" and job and item.phase_id in ("P06", "P07") and item.target and not _is_work_item_batch_target(item.target):
            _zap_lock_client = None
            _zap_lock_acquired = False
            _zap_lock_key = "zap_scan_global_lock"
            _zap_lock_token = f"{job.id}:{item.id}:{item.target}"
            try:
                _state_zap = dict(job.state_data or {})
                _zap_key = f"zap_done_{item.target}"
                # Cap: ZAP is heavy (1-2 min/target) — limit to first 15 live targets.
                _zap_count = int(_state_zap.get("zap_run_count") or 0)
                if not _state_zap.get(_zap_key) and _zap_count < 15:
                    from app.services.zap_scanner import (
                        run_zap_baseline as _zap_baseline,
                        run_zap_active_scan as _zap_active,
                        is_zap_available as _zap_avail,
                    )
                    if _zap_avail():
                        # ZAP keeps one in-memory site tree and active scanner.
                        # Concurrent post-process hooks multiply heap/native
                        # usage, caused repeat OOMs, and made the work queue look
                        # locked while two poll threads waited on the service.
                        from app.services.scan_work_queue import _redis_client as _zap_redis

                        _zap_lock_client = _zap_redis()
                        _zap_lock_acquired = bool(
                            _zap_lock_client.set(
                                _zap_lock_key,
                                _zap_lock_token,
                                nx=True,
                                ex=2400,
                            )
                        )
                        if not _zap_lock_acquired:
                            db.add(ScanLog(
                                scan_job_id=job.id,
                                source="zap",
                                level="INFO",
                                message=(
                                    f"zap_scan_deferred target={item.target} "
                                    "reason=global_zap_scan_in_progress"
                                ),
                            ))
                            db.commit()
                            raise RuntimeError("global_zap_scan_in_progress")

                        # Release any transaction opened by earlier
                        # post-processors before waiting on an external scan for
                        # several minutes. Otherwise the dispatcher blocks on
                        # the ScanJob row and appears dead.
                        db.commit()
                        _tgt = item.target
                        _zap_url = _tgt if str(_tgt).startswith("http") else f"https://{_tgt}"
                        # Scan AUTENTICADO: injeta credenciais do scan (auth_config)
                        # nos cabeçalhos do ZAP → alcança endpoints pós-login.
                        _zap_auth = {}
                        try:
                            from app.services.scan_intelligence import auth_headers_from_state
                            _zap_auth = auth_headers_from_state(_state_zap) or {}
                        except Exception:
                            _zap_auth = {}
                        # P8 — ZAP ACTIVE SCAN (DAST real OWASP Top 10) nos alvos de
                        # ALTO VALOR (crown jewel / bank/auth/api/admin/login); baseline
                        # (passivo) no resto, p/ equilibrar profundidade × tempo. O active
                        # acha inj/XSS/IDOR que ALIMENTAM a regra de negócio (P13).
                        _tl = str(_tgt).lower()
                        _crown_hosts = {str(c.get("host") if isinstance(c, dict) else c).lower()
                                        for c in (_state_zap.get("crown_jewels") or [])}
                        _hv = (_tl in _crown_hosts) or any(
                            k in _tl for k in ("bank", "invoice", "fatura", "pay", "auth",
                                               "sso", "login", "admin", "token", "api", "account", "conta"))
                        _zap_active_used = int(_state_zap.get("zap_active_count") or 0)
                        _zap_mode = "active" if _hv and _zap_active_used < 8 else "baseline"
                        import time as _zap_time
                        _zap_started = _zap_time.monotonic()
                        db.add(ScanLog(
                            scan_job_id=job.id,
                            source="zap",
                            level="INFO",
                            message=f"zap_scan_started target={_tgt} mode={_zap_mode}",
                        ))
                        db.commit()
                        if _hv and _zap_active_used < 8:
                            _zap_res = _zap_active(_zap_url, auth_headers=_zap_auth or None)
                            _state_zap["zap_active_count"] = _zap_active_used + 1
                        else:
                            _zap_res = _zap_baseline(_zap_url, auth_headers=_zap_auth or None)
                        try:
                            from app.services.crawler_result_normalizer import normalize_crawler_result as _norm_zap
                            from app.services.hypothesis_rules import generate_hypotheses_for_scan as _hyp_zap
                            _zap_urls = []
                            for _zf in (_zap_res.get("findings") or []):
                                _zd = _zf.get("details") or {}
                                if _zd.get("matched_at"):
                                    _zap_urls.append(str(_zd.get("matched_at")))
                                if _zf.get("url"):
                                    _zap_urls.append(str(_zf.get("url")))
                            _norm_zap(
                                db,
                                job,
                                target=_zap_url,
                                tool_name=str(_zap_res.get("scan_type") or "zap-baseline"),
                                result={"parsed_result": {"urls": _zap_urls}, "stdout": "\n".join(_zap_urls)},
                                auth_context="authenticated" if _zap_auth else "anonymous",
                            )
                            _hyp_zap(db, job)
                        except Exception:
                            pass
                        _zap_findings = _zap_res.get("findings") or []
                        # Item 31b — NÃO persistir alerta ZAP oco ("ZAP Finding"
                        # sem nome/cwe/descrição), que poluía com coverage vazio.
                        def _zap_meaningful(_f):
                            _t = str(_f.get("title") or "").strip().lower()
                            _d = _f.get("details") or {}
                            if not _t or _t in ("zap finding", "[zap]", "zap"):
                                return bool(_d.get("cwe_id") or _d.get("description") or _d.get("solution"))
                            return True
                        _zap_findings = [f for f in _zap_findings if _zap_meaningful(f)]
                        _state_zap[_zap_key] = True
                        _state_zap["zap_run_count"] = _zap_count + 1
                        _zap_patch = {
                            _zap_key: True,
                            "zap_run_count": _zap_count + 1,
                        }
                        if _hv and _zap_active_used < 8:
                            _zap_patch["zap_active_count"] = _zap_active_used + 1
                        job = _patch_scan_state(db, job.id, _zap_patch) or job
                        if _zap_findings:
                            from app.services.findings_extractor import persist_finding_dicts as _persist_zap
                            _zap_created = _persist_zap(
                                db, job, _zap_findings,
                                default_tool="zap-baseline", default_target=_tgt, source_item=None,
                            )
                            import logging as _zaplog
                            _zaplog.getLogger(__name__).info(
                                "zap_baseline scan=%d target=%s alerts=%d findings_created=%d",
                                job.id, _tgt, _zap_res.get("alert_count", 0), _zap_created,
                            )
                        db.add(ScanLog(
                            scan_job_id=job.id,
                            source="zap",
                            level="INFO",
                            message=(
                                f"zap_scan_finished target={_tgt} mode={_zap_mode} "
                                f"elapsed={int(_zap_time.monotonic() - _zap_started)}s "
                                f"alerts={len(_zap_findings)}"
                            ),
                        ))
                        db.commit()
            except Exception as _zap_err:
                import logging as _zaplog2
                _zaplog2.getLogger(__name__).debug("zap_baseline failed: %s", _zap_err)
            finally:
                if _zap_lock_acquired and _zap_lock_client is not None:
                    try:
                        _zap_lock_client.eval(
                            "if redis.call('get',KEYS[1]) == ARGV[1] "
                            "then return redis.call('del',KEYS[1]) else return 0 end",
                            1,
                            _zap_lock_key,
                            _zap_lock_token,
                        )
                    except Exception:
                        pass

        # ── EXC: Attack Graph + Exploit Chain correlation — post-exploitation ────
        # Runs after P12, P13, P17 or P20 items complete (exploitation phases).
        # P17 (Exploit Validation) and P20 (Attack Path Correlation) are the primary
        # triggers — chains have the most evidence at this point.
        # Also triggered on P12/P13 for early partial chain detection.
        _CHAIN_TRIGGER_PHASES = {"P10", "P12", "P13", "P17", "P20"}
        if item.status == "completed" and job and item.phase_id in _CHAIN_TRIGGER_PHASES:
            try:
                _schedule_scan_postprocessor(
                    job.id, item.id, "exploit_chain", item.target,
                    queue="worker.unit.reporting",
                    db=db,
                )
            except Exception:
                pass

        if False and item.status == "completed" and job and item.phase_id in _CHAIN_TRIGGER_PHASES:
            try:
                _state_exc = dict(job.state_data or {})
                # Re-correlate after each P17/P20 completion (not just once)
                _is_high_value_phase = item.phase_id in ("P17", "P20")
                _already_correlated = bool(_state_exc.get("exploit_chains_correlated"))
                _last_chain_phase = str(_state_exc.get("_last_chain_phase") or "")
                _should_run = _is_high_value_phase or not _already_correlated

                if _should_run:
                    from app.models.models import ScanWorkItem as _SWI_exc
                    # Check no remaining active items in exploitation phases
                    _remaining_exploitation = (
                        db.query(_SWI_exc)
                        .filter(
                            _SWI_exc.scan_job_id == job.id,
                            _SWI_exc.phase_id.in_(list(_CHAIN_TRIGGER_PHASES)),
                            _SWI_exc.status.in_(["queued", "dispatched", "running", "submitted"]),
                        )
                        .count()
                    )
                    # For P17/P20, run even if other phases still active — new evidence
                    if _remaining_exploitation == 0 or _is_high_value_phase:
                        from app.services.exploit_chain import correlate_chains as _corr_chains
                        try:
                            from app.services.attack_graph import build_attack_graph as _build_ag
                            _graph = _build_ag(db, job.id)
                        except Exception:
                            _graph = {}
                        _chains = _corr_chains(db, job.id)
                        _state_exc["exploit_chains_correlated"] = True
                        _state_exc["_last_chain_phase"] = item.phase_id
                        _state_exc["exploit_chains_count"] = len(_chains) if isinstance(_chains, list) else 0
                        _state_exc["attack_graph_nodes"] = _graph.get("node_count", 0) if isinstance(_graph, dict) else 0
                        job = _patch_scan_state(
                            db,
                            job.id,
                            {
                                "exploit_chains_correlated": True,
                                "_last_chain_phase": item.phase_id,
                                "exploit_chains_count": _state_exc["exploit_chains_count"],
                                "attack_graph_nodes": _state_exc["attack_graph_nodes"],
                            },
                        ) or job
                        import logging as _exclog
                        _exclog.getLogger(__name__).info(
                            "exploit_chain_correlation scan=%d trigger_phase=%s chains=%d graph_nodes=%d",
                            job.id,
                            item.phase_id,
                            _state_exc["exploit_chains_count"],
                            _state_exc["attack_graph_nodes"],
                        )
            except Exception as _exc_err:
                import logging as _exclog2
                _exclog2.getLogger(__name__).debug("exploit_chain_correlation failed: %s", _exc_err)

        # ── CASCADE FILTER: nmap-vulscan + nmap-vuln findings auto-downgrade ─────
        # nmap-vulscan is pure CVE version-matching (no exploitation). All its
        # findings are downgraded from HIGH→MEDIUM and tagged needs_verification=True
        # so they don't inflate the CRITICAL/HIGH count in the report.
        # This mirrors the pentest principle: port open ≠ CVE confirmed.
        if item.status == "completed" and job and item.tool_name in ("nmap-vulscan", "nmap-vuln"):
            try:
                from app.models.models import Finding as _FindingCF
                _cf_findings = (
                    db.query(_FindingCF)
                    .filter(
                        _FindingCF.scan_job_id == job.id,
                        _FindingCF.tool == item.tool_name,
                        _FindingCF.severity.in_(["critical", "high"]),
                        _FindingCF.verification_status != "confirmed",
                    )
                    .all()
                )
                for _cf in _cf_findings:
                    _cf_details = dict(_cf.details or {})
                    _cf_details["verification_status"] = "hypothesis"
                    _cf_details["needs_verification"] = True
                    _cf_details["cascade_filter"] = (
                        f"Auto-downgraded: {item.tool_name} uses version-matching only — "
                        "no active exploitation. Requires P17 confirmation to restore severity."
                    )
                    _cf_details["original_severity"] = _cf.severity
                    _cf.details = _cf_details
                    _cf.verification_status = "hypothesis"
                    if _cf.severity == "critical":
                        _cf.severity = "high"
                    elif _cf.severity == "high":
                        _cf.severity = "medium"
                    _cf.confidence_score = min(_cf.confidence_score, 20)
                if _cf_findings:
                    import logging as _cfl
                    _cfl.getLogger(__name__).info(
                        "cascade_filter: scan=%d tool=%s downgraded=%d findings",
                        job.id, item.tool_name, len(_cf_findings)
                    )
            except Exception as _cf_err:
                import logging as _cflog2
                _cflog2.getLogger(__name__).debug("cascade_filter failed: %s", _cf_err)

        # ── M1: Crown jewel mid-scan analyzer ────────────────────────────────────
        # After P01 or P02 items complete, identify crown jewel targets and
        # boost their priority across the remaining work queue.
        if item.status == "completed" and job and item.phase_id in ("P01", "P02"):
            try:
                _state = dict(job.state_data or {})
                if not _state.get("crown_jewel_analysis_done"):
                    from app.models.models import ScanWorkItem as _SWI
                    _done_p01p02 = (
                        db.query(_SWI)
                        .filter(
                            _SWI.scan_job_id == job.id,
                            _SWI.phase_id.in_(["P01", "P02"]),
                            _SWI.status.in_(["completed", "done", "failed", "skipped"]),
                        )
                        .count()
                    )
                    if _done_p01p02 >= 3:  # enough recon data to identify crown jewels
                        from app.services.crown_jewel_analyzer import run_crown_jewel_analysis
                        _cj_result = run_crown_jewel_analysis(db, job.id)
                        import logging as _cjlog
                        _cjlog.getLogger(__name__).info(
                            "crown_jewel_analysis scan=%d: %s", job.id, _cj_result
                        )
            except Exception as _cje:
                import logging as _cjlog2
                _cjlog2.getLogger(__name__).debug("crown_jewel_analysis failed: %s", _cje)

        # ── Shared surface memory / probes ─────────────────────────────────────
        # Crawler/spider/fuzzing and scan-wide probes are intentionally scheduled
        # outside the poll critical path.  They may normalize many endpoints and
        # enqueue follow-up work; doing that inline was holding DB transactions
        # while other workers needed to update the same scan.
        if item.status == "completed" and job:
            try:
                _schedule_scan_postprocessor(
                    job.id,
                    item.id,
                    "surface_expansion",
                    f"{item.id}:{item.target}",
                    queue="worker.unit.reporting",
                    db=db,
                )
            except Exception as _pe:
                import logging as _plog
                _plog.getLogger(__name__).debug("surface expansion scheduling failed: %s", _pe)

        # ── T1: Evidence gate stage 2 — promote candidate finding to confirmed ──
        # When a verification work item completes, update the original finding.
        if item.status in ("completed", "done", "failed") and job:
            try:
                _meta = dict(item.item_metadata or {})
                _orig_finding_id = _meta.get("verifies_finding_id")
                if _orig_finding_id:
                    from app.models.models import Finding as _Finding
                    _orig = db.query(_Finding).filter(_Finding.id == _orig_finding_id).first()
                    if _orig:
                        from app.services.poc_outcome import classify_poc_work_item

                        # passive_reprobe (LA-2/LA-3): o veredito vem da
                        # comparação do sinal essencial (porta/header/banner),
                        # não do classificador genérico de PoC. A comparação É
                        # o grounding — o bloco de grounding abaixo é pulado.
                        _is_passive_reprobe = str(_meta.get("adjudication_action_id") or "") == "passive_reprobe"
                        if _is_passive_reprobe:
                            from app.services.candidate_validators import extract_passive_signal, signals_match
                            _verify_result0 = dict(item.result or {}) if isinstance(item.result, dict) else {}
                            _stdout0 = str(_verify_result0.get("stdout_full") or _verify_result0.get("stdout_preview") or "")
                            _sig = extract_passive_signal(_orig.title, _orig.tool, dict(_orig.details or {}))
                            if item.status in ("completed", "done"):
                                _ok, _reason = signals_match(_sig, _stdout0)
                                _poc_decision = {"result": "confirmed" if _ok else "refuted", "reason": f"passive_reprobe:{_reason}"}
                            else:
                                _poc_decision = {"result": "candidate", "reason": f"passive_reprobe_item_{item.status}"}
                        else:
                            _poc_decision = classify_poc_work_item(item)
                        _poc_result = str(_poc_decision.get("result") or "candidate")

                        # ── Feedback loop do Motor de Oportunidade: o outcome
                        # de cada follow-up calibra a regra que o gerou (M1↔
                        # aprendizado). Regras que nunca confirmam são revistas.
                        _opp_meta = dict(_meta.get("opportunity") or {})
                        if _opp_meta.get("rule_id"):
                            try:
                                from app.services.pentest_outcome_learning import record_outcome as _record_opp

                                _record_opp(
                                    db, job,
                                    dimension="opportunity_rule",
                                    metric_key=str(_opp_meta["rule_id"]),
                                    outcome=_poc_result,
                                    metadata={
                                        "finding_id": _orig_finding_id,
                                        "item_id": item.id,
                                        "tool": item.tool_name,
                                        "reason": str(_poc_decision.get("reason") or "")[:200],
                                    },
                                )
                            except Exception:
                                pass
                        _orig_details = dict(_orig.details or {})
                        _orig_details["poc_outcome"] = {
                            **_poc_decision,
                            "item_id": item.id,
                            "tool": item.tool_name,
                            "evaluated_at": datetime.now().isoformat(),
                        }

                        # ── Grounding gate on promotion too: this path sets
                        # "confirmed" directly (bypassing evidence_gate's
                        # creation-time check), so a mis-classified PoC result
                        # must be re-checked against what the verification
                        # tool actually printed before it can stand.
                        # (passive_reprobe já faz grounding por comparação de
                        # sinal — não re-checar por âncora de URL/CVE.)
                        if _poc_result == "confirmed" and not _is_passive_reprobe:
                            from app.services.evidence_gate import validate_finding_grounding
                            _verify_result = dict(item.result or {}) if isinstance(item.result, dict) else {}
                            _verify_raw = str(_verify_result.get("stdout_full") or _verify_result.get("stdout_preview") or "")
                            _verify_parsed = _verify_result.get("parsed_result")
                            if _verify_parsed:
                                try:
                                    _verify_raw = f"{_verify_raw}\n{json.dumps(_verify_parsed, default=str)}"
                                except (TypeError, ValueError):
                                    pass
                            _grounding = validate_finding_grounding([_orig.url, _orig.cve], _verify_raw)
                            _orig_details["grounding"] = _grounding
                            if _grounding["checked"] and not _grounding["grounded"]:
                                _poc_result = "candidate"
                                _orig_details["verification_note"] = (
                                    "Downgraded from confirmed: cited URL/CVE was not found in the "
                                    "verification tool's captured output — requires independent reproduction."
                                )

                        if _poc_result == "confirmed":
                            _orig.verification_status = "confirmed"
                            _orig_details["verification_status"] = "confirmed"
                            _orig_details["verified_by_item_id"] = item.id
                            _orig_details["verified_by_tool"] = item.tool_name
                            _orig_details["needs_verification"] = False
                            # ── Frente B: validação ativa (P21) → PoC reproduzível
                            # + evidência de actions-on-objectives (segura, sem
                            # extração/shell). Mantém status="confirmed".
                            if item.phase_id == "P21":
                                try:
                                    from app.services.exploitation_evidence import (
                                        enrich_confirmed_finding,
                                        persist_p21_validation_record,
                                        propagate_to_vulnerability,
                                    )
                                    _orig.details = _orig_details  # base p/ enrich
                                    _orig_details = enrich_confirmed_finding(_orig, item)
                                    _validation_record = persist_p21_validation_record(db, job, _orig, item, confirmed=True)
                                    _orig_details["p21_validation_record"] = _validation_record
                                    _orig.details = _orig_details
                                    propagate_to_vulnerability(db, _orig, _orig_details)
                                except Exception as _ee:
                                    import logging as _eelog
                                    _eelog.getLogger(__name__).debug(
                                        "exploitation_evidence failed: %s", _ee
                                    )
                            _orig.details = _orig_details
                        elif _poc_result == "refuted":
                            # Only an explicit negative observation refutes a candidate.
                            _orig.verification_status = "refuted"
                            _orig_details["verification_status"] = "refuted"
                            _orig_details["refuted_by_tool"] = item.tool_name
                            if item.phase_id == "P21":
                                try:
                                    from app.services.exploitation_evidence import persist_p21_validation_record
                                    _validation_record = persist_p21_validation_record(db, job, _orig, item, confirmed=False)
                                    _orig_details["p21_validation_record"] = _validation_record
                                except Exception as _ee:
                                    import logging as _eelog
                                    _eelog.getLogger(__name__).debug(
                                        "p21_refutation_record failed: %s", _ee
                                    )
                        else:
                            # Tool failure/timeout or exit 0 without proof remains candidate.
                            _orig.verification_status = "candidate"
                            _orig_details["verification_status"] = "candidate"
                            _orig_details["needs_verification"] = True
                            if item.phase_id == "P21":
                                from app.models.models import ValidationRun as _ValidationRun
                                db.add(_ValidationRun(
                                    scan_job_id=job.id,
                                    finding_id=_orig.id,
                                    validator_name=str(item.tool_name or "p21-validator")[:120],
                                    result="candidate",
                                    reason=str(_poc_decision.get("reason") or "inconclusive")[:2000],
                                    run_metadata={"phase_id": "P21", "work_item_id": item.id, "poc_outcome": _poc_decision},
                                    created_at=datetime.now(),
                                ))
                        _orig.details = _orig_details
                        try:
                            from app.services.pentest_outcome_learning import record_outcome as _record_poc_outcome
                            _record_poc_outcome(
                                db, job, dimension="validator", metric_key=str(item.tool_name or "unknown"),
                                outcome=_poc_result,
                                duration_seconds=float((item.result or {}).get("duration_seconds") or 0.0),
                                metadata={"finding_id": _orig.id, "phase_id": item.phase_id, "reason": _poc_decision.get("reason")},
                            )
                            _record_poc_outcome(
                                db, job, dimension="tool", metric_key=str(item.tool_name or "unknown"),
                                outcome=_poc_result,
                                metadata={"finding_id": _orig.id, "validation_observation": True},
                            )
                        except Exception:
                            pass
                        db.flush()

                        # ValidationWire closes the loop: a terminal P21 test
                        # returns to the exact finding/endpoint/parameter and
                        # starts a fresh evidence adjudication.  Keep this
                        # isolated so a reasoning/enrichment failure never
                        # discards the already-persisted PoC outcome above.
                        if item.phase_id == "P21" and (item.item_metadata or {}).get("validation_wire_id"):
                            try:
                                from app.services.finding_adjudication import consume_terminal_validation_wire

                                with db.begin_nested():
                                    _wire_result = consume_terminal_validation_wire(db, job, item)
                                _orig_details = dict(_orig.details or {})
                                _orig_details["validation_wire_result"] = _wire_result
                                _orig.details = _orig_details
                                db.add(_orig)
                                db.flush()
                            except Exception as _wire_exc:
                                import logging as _wire_log
                                _wire_log.getLogger(__name__).warning(
                                    "validation wire consume failed item=%s finding=%s: %s",
                                    item.id, _orig.id, _wire_exc,
                                )

                        # ── P21 confirmation → re-correlate exploit chains ────────
                        # A newly-confirmed finding may complete a chain pattern
                        # (e.g., SQLi confirmed + admin panel → full takeover chain).
                        # Re-run correlate_chains() so chains reflect live confirmed state.
                        if _poc_result == "confirmed" and item.phase_id == "P21":
                            try:
                                from app.services.exploit_chain import correlate_chains as _cc_p21
                                _cc_p21(db, job.id)
                            except Exception as _cc_p21_err:
                                import logging as _cc21log
                                _cc21log.getLogger(__name__).debug(
                                    "p21_chain_recorr failed: %s", _cc_p21_err
                                )
                            # ── Frente B: ingere callbacks OOB (interactsh) e
                            # confirma SSRF/RCE/XXE cego via interação out-of-band.
                            try:
                                from app.services.interactsh_callback import (
                                    check_and_confirm_oob_findings as _oob_confirm,
                                )
                                _oob_n = _oob_confirm(db, job.id)
                                if _oob_n:
                                    import logging as _ooblog
                                    _ooblog.getLogger(__name__).info(
                                        "oob: %d finding(s) confirmados por callback OOB (scan=%d)",
                                        _oob_n, job.id,
                                    )
                            except Exception as _oob_err:
                                import logging as _ooblog2
                                _ooblog2.getLogger(__name__).debug(
                                    "oob_confirm failed: %s", _oob_err
                                )
            except Exception as _ve:
                import logging as _vlog
                _vlog.getLogger(__name__).debug("evidence gate stage2 update failed: %s", _ve)

        # ── Target triage: se httpx ou naabu confirma target morto, cancela fila ──
        # ── Target liveness triage — ONLY httpx is authoritative ─────────────────
        # CRITICAL: naabu (SYN port scan) is routinely filtered by Cloudflare/AWS
        # WAF/firewalls. "no ports found" from naabu does NOT mean the target is
        # dead — it usually responds fine on HTTP 443 behind the edge. Killing all
        # HTTP phases (P03-P20, including whatweb/httpx tech detection) based on
        # naabu was skipping live targets en masse. Only httpx (which actually
        # speaks HTTP) can declare a target dead for web-scanning purposes.
        if item.status == "completed" and item.tool_name == "httpx" and job:
            try:
                _result = dict(item.result or {})
                _parsed = _result.get("parsed_result")
                _stdout = str(_result.get("stdout_preview") or "")
                _is_dead = False
                # httpx: parsed_result é lista; vazia OU todos failed=true → morto
                if isinstance(_parsed, list):
                    live = [r for r in _parsed if isinstance(r, dict) and not r.get("failed")]
                    _is_dead = len(live) == 0 and len(_parsed) > 0
                elif not _parsed and not _stdout.strip():
                    _is_dead = True
                if _is_dead:
                    from app.services.scan_work_queue import triage_dead_target as _triage
                    _cancelled = _triage(db, job.id, item.target, reason="httpx_no_http_response")
                    if _cancelled:
                        import logging as _log2
                        _log2.getLogger(__name__).info(
                            "target_triage: cancelled %d items for dead target %s (httpx confirmed no HTTP)",
                            _cancelled, item.target
                        )
            except Exception as _te:
                import logging as _log3
                _log3.getLogger(__name__).debug("triage check failed: %s", _te)

        if job:
            counts = work_queue_counts(db, item.scan_job_id)
            state = dict(job.state_data or {})
            state["work_queue_counts"] = counts
            _persist_progress_state = False

            # ── subdomain_coverage: atualiza a cada 10 items terminados ──────────
            # Para scans work_queue, state_data.subdomain_coverage não é populado
            # pelo workflow LangGraph. Calculamos aqui a cada N completions para que
            # a UI de cobertura mostre progresso real sem overhead por item.
            _cov_update_every = 10
            _cov_last = int(state.get("_cov_last_total") or 0)
            _cov_current = sum(counts.get(s, 0) for s in {"completed", "done", "failed", "timeout", "skipped"})
            if _cov_current - _cov_last >= _cov_update_every or _cov_current == 0:
                try:
                    from sqlalchemy import case as _sa_case, func as _sfunc_cov
                    from app.models.models import ScanWorkItem as _SWI_cov
                    _TERM_COV = {"completed", "done", "failed", "timeout", "skipped"}
                    _ACTIVE_COV = {"dispatched", "running", "submitted", "retry"}
                    # Subdomínios únicos por status (apenas targets individuais)
                    # Using case() instead of func.cast() for boolean→integer conversion
                    _sub_q = (
                        db.query(
                            _SWI_cov.target,
                            _sfunc_cov.sum(
                                _sa_case((_SWI_cov.status.in_(list(_ACTIVE_COV)), 1), else_=0)
                            ).label("active"),
                            _sfunc_cov.sum(
                                _sa_case((_SWI_cov.status == "queued", 1), else_=0)
                            ).label("queued"),
                            _sfunc_cov.sum(
                                _sa_case((_SWI_cov.status.in_(list(_TERM_COV)), 1), else_=0)
                            ).label("terminal"),
                        )
                        .filter(_SWI_cov.scan_job_id == item.scan_job_id, ~_SWI_cov.target.like("__batch__%"))
                        .group_by(_SWI_cov.target)
                        .all()
                    )
                    _n_scanned = sum(1 for r in _sub_q if int(r.terminal or 0) > 0 and int(r.queued or 0) == 0 and int(r.active or 0) == 0)
                    _n_analyzing = sum(1 for r in _sub_q if int(r.active or 0) > 0)
                    _n_total_wq = len(_sub_q)
                    # active_total usa lista_ativos se disponível (maior cobertura)
                    _lista = list(state.get("lista_ativos") or [])
                    _active_total = max(_n_total_wq, len(_lista))
                    state["subdomain_coverage"] = {
                        "active_total": _active_total,
                        "scanned": _n_scanned,
                        "analyzing": _n_analyzing,
                        "total_work_targets": _n_total_wq,
                    }
                    state["_cov_last_total"] = _cov_current
                    _persist_progress_state = True
                except Exception:
                    pass

            # ── mission_progress: baseado em work items reais, não phase_ledger ──
            # Terminal = completed | done | failed | timeout | skipped
            # Não terminais = queued | retry | dispatched | running | submitted
            # Progresso = terminais / total (cap 99% — 100% reservado para "scan completed")
            # Blocked items are NOT done — they are pending (awaiting gate phase).
            # Progress = truly terminal / (total - still-blocked)
            # This prevents progress from appearing 90% done at scan start.
            _total_items = sum(counts.values())
            _blocked_items = counts.get("blocked", 0)
            _effective_total = max(1, _total_items - _blocked_items)
            _terminal_statuses = {"completed", "done", "failed", "timeout", "skipped"}
            _done_items = sum(counts.get(s, 0) for s in _terminal_statuses)
            if _total_items > 0:
                _pct = min(99, int(_done_items / _effective_total * 99))
                _current_pct = int(job.mission_progress or 0)
                # Always apply the real work-queue progress.
                # The old "never regress" rule caused the bug: when the LangGraph
                # engine prematurely set mission_progress=100, it would never
                # be corrected by subsequent WQ completions (WQ pct < 100).
                # Now we always write the real pct unless the scan is already
                # marked completed (where 100% is correct and final).
                if job.status == "running" and abs(_pct - _current_pct) > 1:
                    job.mission_progress = _pct
                if job.status == "running":
                    _frontier_phase = _first_active_work_queue_phase_for_scan(db, item.scan_job_id)
                    _next_phase_id = str(
                        _frontier_phase
                        or item.phase_id
                        or state.get("current_pentest_phase_id")
                        or ""
                    )
                    if _next_phase_id != str(state.get("current_pentest_phase_id") or ""):
                        _persist_progress_state = True
                    state["current_pentest_phase_id"] = _next_phase_id
                    job.current_step = _format_work_queue_current_step(
                        state,
                        counts,
                        phase_id=str(_frontier_phase or item.phase_id or ""),
                    )
                    if _persist_progress_state:
                        job.state_data = state

            db.add(ScanLog(
                scan_job_id=item.scan_job_id,
                source="work-queue",
                level="INFO",
                message=(
                    f"work_item_finish id={item.id} phase={item.phase_id} target={item.target} "
                    f"tool={item.tool_name} status={item.status} kali_status={raw_status}"
                    f" progress={job.mission_progress}%"
                    + (f" findings={findings_created}" if findings_created else "")
                ),
            ))
        _runtime_decision = None
        if job:
            try:
                from app.services.runtime_supervisor import evaluate_runtime_outcome
                from app.services.runtime_supervisor import apply_recovery_decision, materialize_replan

                _runtime_decision = evaluate_runtime_outcome(db, job, item)
                apply_recovery_decision(item, _runtime_decision)
                _recovery_item = materialize_replan(db, item, _runtime_decision, job=job)
                if _runtime_decision.get("action") == "open_broken_glass" and item.status in {"skipped", "failed", "timeout"}:
                    item.item_metadata = {
                        **dict(item.item_metadata or {}),
                        "runtime_supervisor_decision": _runtime_decision,
                    }
                    item.last_error = f"supervisor_broken_glass:{';'.join(_runtime_decision.get('reasons') or [])}"[:2000]
                    item.status = "blocked"
                    item.finished_at = datetime.now()
                    item.lease_until = None
            except Exception as _runtime_exc:
                logger.warning("runtime supervisor evaluation failed item=%s: %s", item.id, _runtime_exc)
        _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item) if job else []
        db.commit()
        _schedule_post_scan_followups(_post_scan_followups)
        if _is_post_scan_revalidation(item, job):
            if item.status == "retry":
                schedule_post_scan_validation_wire(item.id, countdown=120)
        elif item.status == "retry":
            _schedule_scan_work_dispatch(item.scan_job_id)
        else:
            _schedule_scan_work_dispatch(item.scan_job_id, countdown=1)
        return {"id": item.id, "status": item.status}
    except requests.RequestException as exc:
        db.rollback()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if item and item.status == "submitted":
            now = datetime.now()
            result_state = dict(item.result or {})
            result_state["poll_transport_error"] = str(exc)[:1000]
            result_state["poll_transport_error_at"] = now.isoformat()
            item.result = result_state
            item.last_error = f"poll_transport_error:{exc!s}"[:2000]
            item.lease_until = now + timedelta(seconds=180)
            item.updated_at = now
            db.commit()
            _schedule_work_item_poll(item.id, countdown=30)
            return {"id": item.id, "status": "submitted", "poll_error": "transport"}
        raise
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        item = db.query(ScanWorkItem).filter(ScanWorkItem.id == item_id).first()
        if item:
            # The runner result is committed before optional parsers, feedback,
            # gates and progress bookkeeping. A post-processing failure must
            # not overwrite the authoritative terminal result or manufacture a
            # retry/failed state (observed under ScanJob row contention in #67).
            if str(item.status or "").lower() in {"completed", "done", "failed", "timeout", "skipped"}:
                job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
                _post_scan_followups = _consume_validation_wire_and_collect_followups(db, job, item) if job else []
                db.commit()
                _schedule_post_scan_followups(_post_scan_followups)
                if not _is_post_scan_revalidation(item, job):
                    _schedule_scan_work_dispatch(item.scan_job_id, countdown=1)
                return {
                    "id": item.id,
                    "status": item.status,
                    "postprocess_error": str(exc)[:2000],
                }
            item.last_error = str(exc)[:2000]
            # If max attempts exceeded, mark failed and release semaphore
            _over_limit = int(getattr(item, "attempts", 0) or 0) >= int(getattr(item, "max_attempts", 2) or 2)
            if _over_limit:
                item.status = "failed"
                item.finished_at = datetime.now()
                item.lease_until = None
                # ── Camada 0: semaphore leak fix — release slot on exception ──
                try:
                    from app.services.scan_work_queue import kali_inflight_release as _release_poll
                    _release_poll(str(item.resource_class or "light"), 1)
                except Exception:
                    pass
                from app.services.work_item_attempts import transition_attempt

                transition_attempt(db, item, "failed", error_class="poll_processing_error")
            else:
                item.lease_until = datetime.now() + timedelta(seconds=120)
            item.updated_at = datetime.now()
            job = db.query(ScanJob).filter(ScanJob.id == item.scan_job_id).first()
            _post_scan_followups = (
                _consume_validation_wire_and_collect_followups(db, job, item)
                if _over_limit and job else []
            )
            db.commit()
            _schedule_post_scan_followups(_post_scan_followups)
            if not _over_limit:
                _schedule_work_item_poll(item.id, countdown=30)
        return {"id": item_id, "status": "poll_error", "error": str(exc)}
    finally:
        db.close()


@celery.task(bind=True, name="run_scan_job_scheduled", queue=SCAN_SCHEDULED_QUEUE)
def run_scan_job_scheduled(self, scan_id: int, _lock_wait: int = 0, _phase_queue_task: bool = False):
    """
    Task para scans AGENDADOS (execucao periodica/batch).
    Consumida exclusivamente pelos workers 'worker_scheduled' no docker-compose.
    Prioridade normal | concurrency=2 | cobertura completa.
    """
    return _run_scan_with_retry(
        self,
        scan_id,
        "scheduled",
        lock_wait=_lock_wait,
        phase_queue_task=bool(_phase_queue_task),
    )


# Alias retroativo — usado por fallback síncrono quando a fila nao esta disponivel
def run_scan_job(scan_id: int):
    """Compatibilidade retroativa: infere o modo pelo campo 'mode' do ScanJob."""
    db: Session = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        mode: ScanMode = "scheduled" if job and job.mode == "scheduled" else "unit"
    finally:
        db.close()
    return _execute_scan(scan_id, mode)


# ──────────────────────────────────────────────────────────────────────────────
# Scheduler tick — verifica ScheduledScan devidos e dispara ScanJobs
# Executado a cada minuto pelo Celery Beat
# ──────────────────────────────────────────────────────────────────────────────


@celery.task(bind=True, name="create_vulnerability_learning_task", queue="worker.unit.reporting")
def create_vulnerability_learning_task(self, owner_id: int, urls_text: str):
    """Background task to process vulnerability learning from URLs.
    
    This prevents timeouts by running the expensive operations (HTTP fetches, LLM calls)
    in a background worker instead of blocking the API endpoint.
    """
    from app.models.models import User, VulnerabilityLearning
    from app.services.vulnerability_learning_service import (
        create_vulnerability_learning,
        serialize_vulnerability_learning,
    )
    
    db = SessionLocal()
    try:
        owner = db.query(User).filter(User.id == owner_id).first()
        if not owner:
            return {"error": f"User {owner_id} not found"}
        
        rows = create_vulnerability_learning(db, owner, urls_text)
        return {
            "success": True,
            "item": serialize_vulnerability_learning(rows[0]),
            "items": [serialize_vulnerability_learning(r) for r in rows],
            "items_count": len(rows),
        }
    except ValueError as exc:
        return {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Falha no aprendizado: {exc}"}
    finally:
        db.close()


@celery.task(bind=True, name="create_github_hackerone_learning_task", queue="worker.unit.reporting")
def create_github_hackerone_learning_task(
    self,
    owner_id: int,
    min_per_phase: int = 50,
    min_per_skill: int = 150,
    max_created: int = 10_000,
    purge_source: bool = True,
    auto_approve: bool = True,
):
    """Seed accepted operational learnings from public GitHub HackerOne indexes.

    auto_approve=True (padrão): aprova os relatórios em bulk e consolida tudo
    nos livros por família (skill_book) — um aprendizado concentrado por skill,
    sem as milhares de linhas raw. Com False, mantém o fluxo legado (linhas
    pendentes aguardando revisão humana).
    """
    import importlib.util
    from pathlib import Path
    from app.graph.mission import PENTEST_PHASES

    script_path = Path("/app/scripts/crawl_github_hackerone_learnings.py")
    spec = importlib.util.spec_from_file_location("crawl_github_hackerone_learnings", script_path)
    if spec is None or spec.loader is None:
        return {"error": f"Nao foi possivel carregar {script_path}"}
    crawler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(crawler)

    db = SessionLocal()
    try:
        reports = crawler.crawl_github_hackerone_reports()
        purged = crawler.purge_crawler_learnings(db) if purge_source else 0
        before_phase, before_skill = crawler._counts(db)
        created = crawler.seed(
            db,
            reports,
            min_per_phase=max(0, int(min_per_phase or 0)),
            min_per_skill=max(0, int(min_per_skill or 0)),
            owner_id=owner_id,
            max_created=max(1, int(max_created or 10_000)),
        )
        mcp_ingested = 0
        mcp_url = str(settings.mcp_server_url or "http://mcp_server:3000").rstrip("/")
        mcp_purged = crawler._purge_mcp_source(mcp_url) if purge_source else 0
        auto_approved = 0
        book_stats: dict[str, Any] = {}
        if auto_approve:
            from app.models.models import User as _User
            from app.models.models import VulnerabilityLearning as _VL
            from app.services.skill_book_service import (
                SOURCE_KIND_BOOK,
                auto_approve_h1_crawler_learnings,
                consolidate_h1_crawler_learnings,
            )

            owner = db.query(_User).filter(_User.id == owner_id).first() or crawler._owner(db, owner_id)
            auto_approved = auto_approve_h1_crawler_learnings(db, owner)
            book_stats = consolidate_h1_crawler_learnings(db, owner)
            books = (
                db.query(_VL)
                .filter(_VL.source_kind == SOURCE_KIND_BOOK)
                .all()
            )
            mcp_ingested = crawler._ingest_mcp_bulk(books, mcp_url)
        else:
            mcp_ingested = crawler._ingest_mcp_bulk(created, mcp_url)
        after_phase, after_skill = crawler._counts(db)
        return {
            "success": True,
            "reports_crawled": len(reports),
            "purged": purged,
            "created": len(created),
            "auto_approve": bool(auto_approve),
            "auto_approved": auto_approved,
            "skill_books": book_stats,
            "mcp_ingested": mcp_ingested,
            "mcp_purged": mcp_purged,
            "max_created": int(max_created or 10_000),
            "min_per_phase": int(min_per_phase or 0),
            "min_per_skill": int(min_per_skill or 0),
            "phase_counts_before_min": min(before_phase.get(str(p.get("id")), 0) for p in PENTEST_PHASES),
            "phase_counts_after_min": min(after_phase.get(str(p.get("id")), 0) for p in PENTEST_PHASES),
            "skill_counts_before_min": min(before_skill.get(skill_id, 0) for skill_id in crawler._skill_catalog()),
            "skill_counts_after_min": min(after_skill.get(skill_id, 0) for skill_id in crawler._skill_catalog()),
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Falha no crawler GitHub/HackerOne: {exc}"}
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Sweep pós-scan — adjudica candidates/hypothesis órfãos (PLANO LA-4 / Fase 1b)
# ─────────────────────────────────────────────────────────────────────────────

def _build_manual_next_steps(finding: Any, dossier: dict) -> list[str]:
    """Gera passos manuais específicos para findings que esgotaram o orçamento.

    Baseado na vuln_family/owasp_category do finding e no dossier, produz uma
    lista de ações concretas que um analista deve executar para reproduzir ou
    descartar a hipótese. Nunca retorna lista vazia.
    """
    details = dict(finding.details or {})
    vuln_family = str(details.get("vuln_family") or "").lower()
    owasp = str(details.get("owasp_category") or "").lower()
    asset = str(details.get("asset") or details.get("matched_at") or finding.domain or "")
    tool = str(details.get("tool") or "")

    # Passos por família de vulnerabilidade
    _STEPS_BY_FAMILY: dict[str, list[str]] = {
        "sqli": [
            f"sqlmap -u '{asset}' --dbs --batch --level=2 --risk=1 --random-agent",
            "Testar manualmente: adicionar '  OR 1=1-- ao param suspeito",
            "Verificar mensagens de erro SQL na resposta (MySQL/MSSQL/ORA)",
            "Usar burp scanner com módulo SQLi ativo",
        ],
        "xss": [
            f"dalfox url '{asset}' --skip-bav --silence",
            "Testar payload: <img src=x onerror=alert(1)> em campos de entrada",
            "Verificar se Content-Security-Policy bloqueia execução",
            "Usar DOM Invader (Burp) para detectar sinks via browser",
        ],
        "open_redirect": [
            f"curl -sk -D - '{asset}?redirect=https://evil.com' | grep -i location",
            "Testar variações: //evil.com, /\\evil.com, %2F%2Fevil.com",
        ],
        "ssrf": [
            "Usar Burp Collaborator / interactsh para confirmar callback",
            f"curl '{asset}' -d 'url=http://169.254.169.254/latest/meta-data/'",
            "Testar headers: X-Forwarded-For, X-Real-IP, Referer",
        ],
        "idor": [
            "Trocar ID/UUID na URL por outro valor numérico sequencial",
            "Verificar se recurso de outro usuário é retornado",
            "Testar com dois usuários diferentes e comparar respostas",
        ],
        "lfi": [
            f"curl '{asset}?file=../../etc/passwd'",
            "Testar path traversal: ../, %2e%2e%2f, ..%2f",
        ],
        "secrets": [
            "Rotacionar o segredo imediatamente",
            "Verificar se chave/token ainda está válido",
            "Buscar o segredo em outros arquivos do repositório",
        ],
        "prototype_pollution": [
            "Testar: ?__proto__[test]=xss na URL",
            "Usar PPscan/ppmap para identificar gadget chains",
        ],
    }

    steps: list[str] = []
    for family, family_steps in _STEPS_BY_FAMILY.items():
        if family in vuln_family or family in owasp:
            steps.extend(family_steps)
            break

    # Passos genéricos quando família não identificada
    if not steps:
        steps = [
            f"Reproduzir manualmente: curl -sk '{asset}' | grep -i erro",
            "Verificar se a resposta HTTP muda ao alterar parâmetros",
            f"Revisar output da ferramenta '{tool}' nos logs do scan",
            "Escalar para analista sênior se comportamento suspeito confirmado",
        ]

    # Adicionar passos de existing findings do dossier se disponíveis
    _existing_evidence = dossier.get("evidence") or {}
    if isinstance(_existing_evidence, dict) and _existing_evidence.get("http_status"):
        steps.append(f"Status HTTP observado: {_existing_evidence['http_status']} — verificar diferença em contexto autenticado")

    return steps[:6]


@celery.task(name="quality.sweep_orphan_candidates", bind=True, max_retries=1, queue="worker.unit.reporting")
def sweep_orphan_candidates(self, scan_id: int) -> dict[str, Any]:
    """Adjudica todo finding candidate/hypothesis sem adjudicação no ciclo atual.

    Fecha o gap de findings que nunca entraram no gate (scan #5: 10/44 órfãos).
    Reusa adjudicate_finding (idempotente por dossier_hash) e
    retry_blocked_post_scan_wire para wires pendentes pós-scan.
    """
    from app.db.session import SessionLocal
    from app.models.models import Finding, FindingAdjudication, ScanJob, ScanLog

    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == int(scan_id)).first()
        if not job:
            return {"scan_id": scan_id, "swept": 0, "reason": "scan_missing"}
        orphans = (
            db.query(Finding)
            .filter(
                Finding.scan_job_id == job.id,
                Finding.verification_status.in_(["candidate", "hypothesis"]),
                Finding.is_false_positive.is_(False),
            )
            .all()
        )
        adjudicated = wires = errors = 0
        for finding in orphans:
            try:
                has_adjudication = (
                    db.query(FindingAdjudication.id)
                    .filter(FindingAdjudication.finding_id == finding.id)
                    .first()
                )
                if has_adjudication:
                    # Tem adjudicação antiga mas ainda candidate: retry de wire
                    # bloqueado pós-scan; se não havia wire a recuperar, RE-adjudica
                    # com force — a adjudicação anterior pode ter abortado após o
                    # consumo do wire (scan #18: 22 findings com wire completed e
                    # nenhum ciclo novo). O dossier_hash idempotente evita trabalho
                    # redundante quando nada mudou.
                    retried = False
                    try:
                        from app.services.finding_adjudication import retry_blocked_post_scan_wire
                        if retry_blocked_post_scan_wire(db, job, finding):
                            wires += 1
                            retried = True
                    except Exception:
                        pass
                    if retried:
                        continue
                    from app.services.finding_adjudication import adjudicate_finding as _adj_force
                    result = _adj_force(db, job, finding, force=True)
                    adjudicated += 1
                    if result.get("wires"):
                        wires += len(result["wires"])
                    continue
                from app.services.finding_adjudication import adjudicate_finding
                try:
                    result = adjudicate_finding(db, job, finding)
                    adjudicated += 1
                    if result.get("wires"):
                        wires += len(result["wires"])
                except RuntimeError as rerr:
                    # Orçamento de ciclos esgotado (re-adjudicações): o finding
                    # foi INVESTIGADO — o fechamento honesto é o veredito
                    # determinístico do dossiê (inconclusive/not_applicable/...),
                    # nunca needs_human_review genérico (isso é exclusivo do
                    # guardrail). Aplica o verdict final diretamente.
                    if "adjudication_budget_exhausted" not in str(rerr):
                        raise
                    from app.services.finding_adjudication import (
                        build_adjudication_dossier,
                        deterministic_verdict,
                        project_adjudication_to_finding,
                    )
                    from app.models.models import FindingAdjudication
                    from datetime import datetime as _dt
                    _dossier = build_adjudication_dossier(db, job, finding)
                    _decision = deterministic_verdict(_dossier)
                    _manual_steps = _build_manual_next_steps(finding, _dossier)
                    _final = FindingAdjudication(
                        scan_job_id=job.id,
                        finding_id=finding.id,
                        cycle=99,
                        status="completed",
                        dossier=_dossier,
                        final_verdict=str(_decision.get("verdict") or "inconclusive"),
                        reason_code=f"validation_exhausted:{_decision.get('reason_code')}",
                        confidence=float(_decision.get("confidence") or 0.5),
                        completed_at=_dt.now(),
                        decision_metadata={
                            "single_judge": "deterministic_evidence_gate",
                            "terminal": "budget_exhausted",
                            "manual_next_steps": _manual_steps,
                        },
                    )
                    db.add(_final)
                    db.flush()
                    project_adjudication_to_finding(db, finding, _final)
                    adjudicated += 1
            except Exception as exc:  # noqa: BLE001 — sweep não derruba o scan
                errors += 1
                logger.debug("sweep orphan finding=%s failed: %s", finding.id, exc)
        db.add(ScanLog(
            scan_job_id=job.id,
            source="quality-gate",
            level="INFO",
            message=(
                f"sweep_orphan_candidates scan={job.id} orphans={len(orphans)} "
                f"adjudicated={adjudicated} wires={wires} errors={errors}"
            )[:500],
        ))
        # Fase 4: métricas de eficácia persistidas no final do scan.
        try:
            from app.services.scan_validation_metrics import compute_scan_validation_metrics
            metrics = compute_scan_validation_metrics(db, job.id)
        except Exception as exc:  # noqa: BLE001
            metrics = {"error": str(exc)[:120]}
        # P2+P4 (orquestrador): retro-feed de precision por família nos packs,
        # propostas de policy p/ packs fracos e calibração de limiares JEV.
        try:
            from app.services.orchestrator_quality import calibrate_jev_thresholds, retrofeed_scan
            retro = retrofeed_scan(db, job.id)
            calib = calibrate_jev_thresholds(db, min_samples=15)
            metrics["orchestrator"] = {"retrofeed": retro, "jev_calibrated": len(calib)}
        except Exception:  # noqa: BLE001
            pass

        # Fase 5: seed sqlmap enumeration para findings SQLi confirmed.
        # Quando existe SQLi validated/confirmed e active_exploit_authorized=True,
        # enfileira work item sqlmap --dbs --tables para enumerar bases e tabelas.
        # Gate: explícito por flag de autorização — sem esse flag, não toca dados.
        sqli_seeded = 0
        try:
            _state = dict(job.state_data or {})
            _exploit_ok = bool(_state.get("active_exploit_authorized"))
            if _exploit_ok:
                from app.models.models import Finding as _Finding
                _sqli_findings = (
                    db.query(_Finding)
                    .filter(
                        _Finding.scan_job_id == job.id,
                        _Finding.status.in_(["validated", "confirmed"]),
                        _Finding.vuln_family == "sqli",
                    )
                    .all()
                )
                for _sf in _sqli_findings:
                    _asset = str((_sf.details or {}).get("asset") or _sf.domain or "")
                    if not _asset:
                        continue
                    # Verifica se já existe work item sqlmap-discovery para este asset
                    from app.models.models import ScanWorkItem as _SWI
                    _existing_sqlmap = (
                        db.query(_SWI)
                        .filter(
                            _SWI.scan_job_id == job.id,
                            _SWI.tool_name == "sqlmap",
                            _SWI.target == _asset,
                        )
                        .filter(_SWI.status.in_(["pending", "queued", "running", "success"]))
                        .first()
                    )
                    if _existing_sqlmap:
                        continue
                    _sqlmap_item = _SWI(
                        scan_job_id=job.id,
                        tool_name="sqlmap",
                        target=_asset,
                        phase_id="P17",
                        status="pending",
                        item_metadata={
                            "source": "sqli_confirmed_enumeration",
                            "finding_id": _sf.id,
                            "args": ["--batch", "--level=2", "--risk=1", "--random-agent", "--dbs", "--tables"],
                            "purpose": "enumerate databases and tables after SQLi confirmed",
                        },
                    )
                    db.add(_sqlmap_item)
                    sqli_seeded += 1
                if sqli_seeded:
                    db.add(ScanLog(
                        scan_job_id=job.id,
                        source="quality-gate",
                        level="INFO",
                        message=f"sqli_enumeration_seeded scan={job.id} items={sqli_seeded}",
                    ))
        except Exception as exc_sqli:  # noqa: BLE001
            logger.debug("sweep: sqlmap-discovery seed failed: %s", exc_sqli)

        # Fase 6: segundo ciclo de adjudicação para findings ainda candidate/hypothesis.
        # O primeiro ciclo pula findings que já têm adjudicação (apenas retenta wire).
        # Esta fase re-adjudica esses sobreviventes com as evidências acumuladas.
        second_round = 0
        try:
            db.flush()
            _surviving = (
                db.query(Finding)
                .filter(
                    Finding.scan_job_id == job.id,
                    Finding.verification_status.in_(["candidate", "hypothesis"]),
                    Finding.is_false_positive.is_(False),
                )
                .all()
            )
            from app.services.finding_adjudication import adjudicate_finding as _adj2
            from app.services.finding_adjudication import (
                build_adjudication_dossier as _bld2,
                deterministic_verdict as _dv2,
                project_adjudication_to_finding as _proj2,
            )
            from app.models.models import FindingAdjudication as _FA2
            from datetime import datetime as _dt2
            for _sf in _surviving:
                try:
                    _result2 = _adj2(db, job, _sf)
                    second_round += 1
                    if _result2.get("wires"):
                        wires += len(_result2["wires"])
                except RuntimeError as _rerr2:
                    if "adjudication_budget_exhausted" not in str(_rerr2):
                        raise
                    _dossier2 = _bld2(db, job, _sf)
                    _decision2 = _dv2(_dossier2)
                    _final2 = _FA2(
                        scan_job_id=job.id,
                        finding_id=_sf.id,
                        cycle=99,
                        status="completed",
                        dossier=_dossier2,
                        final_verdict=str(_decision2.get("verdict") or "inconclusive"),
                        reason_code=f"validation_exhausted_round2:{_decision2.get('reason_code')}",
                        confidence=float(_decision2.get("confidence") or 0.5),
                        completed_at=_dt2.now(),
                        decision_metadata={
                            "single_judge": "deterministic_evidence_gate",
                            "terminal": "budget_exhausted_round2",
                        },
                    )
                    db.add(_final2)
                    db.flush()
                    _proj2(db, _sf, _final2)
                    second_round += 1
                except Exception:
                    pass
            if second_round:
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="quality-gate",
                    level="INFO",
                    message=f"sweep_second_round scan={job.id} re_adjudicated={second_round}",
                ))
        except Exception as exc_round2:  # noqa: BLE001
            logger.debug("sweep: second-round adjudication failed: %s", exc_round2)

        # Fase 7: seed nuclei-cve para CVE hypothesis em alvos não-CDN.
        # Hypotheses com CVE identificado (nmap-vulscan, shodan) em hosts não-proxy
        # recebem um work item nuclei-cve para confirmação ativa do CVE.
        nuclei_cve_seeded = 0
        try:
            from app.models.models import Finding as _HF, ScanWorkItem as _SWI_N
            _hyp_findings = (
                db.query(_HF)
                .filter(
                    _HF.scan_job_id == job.id,
                    _HF.verification_status == "hypothesis",
                    _HF.is_false_positive.is_(False),
                )
                .all()
            )
            for _hf in _hyp_findings:
                _hf_details = dict(_hf.details or {})
                _cve = _hf_details.get("cve") or str(getattr(_hf, "cve", None) or "")
                if not _cve:
                    continue
                # Pula se alvo é CDN proxy — nuclei não alcança a origem através do edge
                if _hf_details.get("is_cdn_proxied"):
                    continue
                _target = str(_hf_details.get("asset") or getattr(_hf, "domain", None) or "")
                if not _target:
                    continue
                _existing_nuclei = (
                    db.query(_SWI_N)
                    .filter(
                        _SWI_N.scan_job_id == job.id,
                        _SWI_N.tool_name.in_(["nuclei-cve", "nuclei-cves"]),
                        _SWI_N.target == _target,
                    )
                    .filter(_SWI_N.status.in_(["pending", "queued", "running", "success"]))
                    .first()
                )
                if _existing_nuclei:
                    continue
                _nuclei_item = _SWI_N(
                    scan_job_id=job.id,
                    tool_name="nuclei-cve",
                    target=_target,
                    phase_id="P11",
                    status="pending",
                    item_metadata={
                        "source": "cve_hypothesis_verification",
                        "finding_id": _hf.id,
                        "cve": _cve,
                        "args": ["-id", str(_cve)],
                        "purpose": "verify CVE hypothesis from nmap-vulscan/shodan",
                    },
                )
                db.add(_nuclei_item)
                nuclei_cve_seeded += 1
            if nuclei_cve_seeded:
                db.add(ScanLog(
                    scan_job_id=job.id,
                    source="quality-gate",
                    level="INFO",
                    message=f"nuclei_cve_seeded scan={job.id} items={nuclei_cve_seeded}",
                ))
        except Exception as exc_nuclei:  # noqa: BLE001
            logger.debug("sweep: nuclei-cve seed failed: %s", exc_nuclei)

        db.commit()
        return {"scan_id": job.id, "orphans": len(orphans), "adjudicated": adjudicated, "wires": wires, "errors": errors, "metrics": metrics, "sqli_seeded": sqli_seeded, "second_round": second_round, "nuclei_cve_seeded": nuclei_cve_seeded}
    except Exception as exc:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass
        return {"scan_id": scan_id, "swept": 0, "error": f"{type(exc).__name__}: {exc}"[:300]}
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Skill Factory — triagem H1 em lote (Estágio 7)
# ─────────────────────────────────────────────────────────────────────────────

@celery.task(name="skill_factory.triage_h1_batch", bind=True, max_retries=0, queue="worker.unit.reporting")
def skill_factory_triage_h1_batch(self, limit: int = 0) -> dict[str, Any]:
    """Triagem JEV do lote H1 completo. Idempotente: itens já triados
    (raw_extraction.factory) são pulados; reexecutável após restart de worker.
    """
    import time as _time

    from app.db.session import SessionLocal
    from app.models.models import VulnerabilityLearning
    from app.services.candidate_skill_factory import apply_triage, triage_learning

    db = SessionLocal()
    processed = accepted = rejected = queued = skipped = errors = 0
    t0 = _time.time()
    try:
        query = (
            db.query(VulnerabilityLearning)
            .filter(VulnerabilityLearning.status == "pending_review")
            .order_by(VulnerabilityLearning.id.asc())
        )
        if int(limit or 0) > 0:
            query = query.limit(int(limit))
        CHUNK = 50
        last_id = 0
        while True:
            rows = (
                query.filter(VulnerabilityLearning.id > last_id)
                .limit(CHUNK)
                .all()
            )
            if not rows:
                break
            for row in rows:
                last_id = int(row.id)
                if dict((row.raw_extraction or {}).get("factory") or {}):
                    skipped += 1
                    continue
                try:
                    verdict = triage_learning(db, row)
                    action = apply_triage(db, row, verdict)
                    processed += 1
                    accepted += int(action == "auto_accepted")
                    rejected += int(action == "rejected_duplicate")
                    queued += int(action == "queued_ranked")
                except Exception as exc:  # noqa: BLE001
                    errors += 1
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    logger.warning("skill_factory learning=%s failed: %s", row.id, exc)
            db.commit()
            elapsed = round(_time.time() - t0, 1)
            logger.info(
                "skill_factory progress: processed=%d accepted=%d rejected=%d queued=%d "
                "skipped=%d errors=%d elapsed=%ss last_id=%d",
                processed, accepted, rejected, queued, skipped, errors, elapsed, last_id,
            )
            if int(limit or 0) > 0 and processed >= int(limit):
                break
        return {
            "processed": processed, "auto_accepted": accepted, "rejected_duplicate": rejected,
            "queued_ranked": queued, "skipped": skipped, "errors": errors,
            "elapsed_seconds": round(_time.time() - t0, 1),
        }
    except Exception as exc:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass
        return {"processed": processed, "error": f"{type(exc).__name__}: {exc}"[:300]}
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Skill Packs — backfill do corpus + deep-fetch H1 (Estágio 7 definitivo)
# ─────────────────────────────────────────────────────────────────────────────

@celery.task(name="skill_packs.rebuild_from_corpus", bind=True, max_retries=0, queue="worker.unit.reporting")
def skill_packs_rebuild_from_corpus(self, limit: int = 5000) -> dict[str, Any]:
    """Reconstrói family_skill_packs a partir do corpus aceito. Idempotente."""
    from app.db.session import SessionLocal
    from app.services.operational_skills import rebuild_packs_from_corpus

    db = SessionLocal()
    try:
        touched = rebuild_packs_from_corpus(db, limit=limit)
        db.commit()
        return {"families_touched": len(touched), "per_family": touched}
    except Exception as exc:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass
        return {"error": f"{type(exc).__name__}: {exc}"[:250]}
    finally:
        db.close()


@celery.task(name="skill_packs.h1_deep_fetch", bind=True, max_retries=0, queue="worker.unit.reporting")
def skill_packs_h1_deep_fetch(self, limit: int = 25) -> dict[str, Any]:
    """Aumenta a PROFUNDIDADE do H1: puxa o conteúdo completo dos reports
    (source_urls) das learnings aceitas mais promissoras e re-extrai
    payloads/técnicas — sem depth suficiente, o pack fica no builtin
    plataforma (platform_complete). Best-effort, respeitando o alvo."""
    from app.db.session import SessionLocal
    from app.models.models import VulnerabilityLearning

    db = SessionLocal()
    fetched = enriched = errors = 0
    try:
        rows = (
            db.query(VulnerabilityLearning)
            .filter(VulnerabilityLearning.status == "accepted")
            .filter(VulnerabilityLearning.source_urls.isnot(None))
            # profundidade provável primeiro: títulos de injection/nosql/mongo
            .order_by(
                sa_case := __import__("sqlalchemy").case(
                    (
                        VulnerabilityLearning.title.ilike("%inject%")
                        | VulnerabilityLearning.title.ilike("%nosql%")
                        | VulnerabilityLearning.title.ilike("%mongo%")
                        | VulnerabilityLearning.title.ilike("%sqli%"),
                        0,
                    ),
                    else_=1,
                ),
                VulnerabilityLearning.id.asc(),
            )
            .limit(int(limit))
            .all()
        )
        for row in rows:
            urls = [str(u) for u in list(row.source_urls or []) if str(u).startswith("http")][:2]
            if not urls:
                continue
            try:
                from app.services.vulnerability_learning_service import fetch_learning_sources
                reports = fetch_learning_sources(urls)
                fetched += int(bool(reports))
                blob = " ".join(
                    str((r or {}).get("text") or (r or {}).get("body") or "")[:6000]
                    for r in (reports or [])
                )
                if not blob.strip():
                    continue
                from app.services.operational_skills import extract_pack_from_learning

                class _Row:
                    pass
                shadow = _Row()
                shadow.title = row.title
                shadow.summary = blob[:3000]
                shadow.steps_to_reproduce = blob[3000:6000]
                shadow.learned_mission = ""
                pack = extract_pack_from_learning(shadow)
                if pack and (pack["payloads"] or pack["manual_techniques"]):
                    from app.services.operational_skills import upsert_pack_from_learning
                    raw = dict(row.raw_extraction or {})
                    raw["deep_fetched_at"] = __import__("datetime").datetime.now().isoformat()
                    raw["deep_payloads"] = pack["payloads"]
                    row.raw_extraction = raw
                    db.add(row)
                    upsert_pack_from_learning(db, row, quality=4)
                    enriched += 1
            except Exception:  # noqa: BLE001
                errors += 1
        db.commit()
        return {"candidates": len(rows), "fetched": fetched, "enriched": enriched, "errors": errors}
    except Exception as exc:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:
            pass
        return {"error": f"{type(exc).__name__}: {exc}"[:250]}
    finally:
        db.close()
