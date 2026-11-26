"""G0 external / G1 authenticated execution context orchestration.

The platform intentionally has exactly two contexts.  Re-capturing a session
updates G1's session revision instead of creating G2, and no G1 work item ever
overwrites its G0 counterpart.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import (
    EndpointObservation,
    OffensiveEndpoint,
    OffensiveHypothesis,
    ProcessorCheckpoint,
    ScanAuthSession,
    ScanExecutionContext,
    ScanIdentity,
    ScanJob,
    ScanLog,
    ScanWorkItem,
)


EXTERNAL = "external"
INTERNAL = "internal"
VALID_CONTEXTS = {EXTERNAL, INTERNAL}


def normalize_execution_context(value: str | None) -> str:
    raw = str(value or "").strip().lower()
    if raw in {"internal", "authenticated", "g1"}:
        return INTERNAL
    if raw in {"", "external", "anonymous", "g0"}:
        return EXTERNAL
    raise ValueError(f"unsupported_execution_context:{raw}")


def inventory_auth_context(execution_context: str) -> str:
    return "authenticated" if normalize_execution_context(execution_context) == INTERNAL else "anonymous"


_ACTIVE_ITEM_STATUSES = {"queued", "retry", "dispatched", "running", "submitted", "blocked"}
_TERMINAL_ITEM_STATUSES = {"completed", "done", "failed", "timeout", "skipped"}


def _summarize_context_work_items(db: Session, scan_id: int, context_type: str) -> dict[str, Any]:
    context_type = normalize_execution_context(context_type)
    rows = (
        db.query(ScanWorkItem.status, func.count(ScanWorkItem.id))
        .filter(
            ScanWorkItem.scan_job_id == int(scan_id),
            ScanWorkItem.execution_context == context_type,
        )
        .group_by(ScanWorkItem.status)
        .all()
    )
    counts = {str(status or "unknown"): int(count or 0) for status, count in rows}
    total = sum(counts.values())
    active = sum(count for status, count in counts.items() if status in _ACTIVE_ITEM_STATUSES)
    terminal = sum(count for status, count in counts.items() if status in _TERMINAL_ITEM_STATUSES)
    return {
        "context": context_type,
        "counts": counts,
        "total": total,
        "active": active,
        "terminal": terminal,
    }


def reconcile_execution_plan_state(db: Session, job: ScanJob) -> dict[str, Any]:
    """Keep the user-visible G0/G1 execution state derived from durable rows.

    Celery/Redis are transport; ``scan_work_items`` and
    ``scan_execution_contexts`` are the source of truth.  This reconciler makes
    the internal/external split observable even after worker restarts, lost
    broker messages or authenticated reruns that were created before the UI
    state fields existed.
    """
    state = dict(job.state_data or {})
    if (
        str(state.get("execution_plan") or "") != "internal_then_external"
        and not state.get("internal_first_seed")
        and not state.get("external_release_pending")
    ):
        return state

    now = datetime.now()
    internal = _summarize_context_work_items(db, int(job.id), INTERNAL)
    external = _summarize_context_work_items(db, int(job.id), EXTERNAL)

    internal_status = "not_started"
    if internal["total"] > 0:
        internal_status = "running" if internal["active"] > 0 else "completed"

    # ``external_release_pending`` is a request/plan flag; it can remain true on
    # older scans even after external rows were materialized.  Runtime truth is
    # the durable queue: if G0 has active work, G0 is running.
    external_has_active_work = external["active"] > 0
    external_has_any_work = external["total"] > 0
    internal_then_external = str(state.get("execution_plan") or "") == "internal_then_external"
    external_released = bool(state.get("external_released_after_internal"))
    external_pending = bool(state.get("external_release_pending")) or (
        internal_then_external and not external_released and internal_status != "completed"
    )
    external_waiting = (
        external_pending
        and not external_released
        and internal_status != "completed"
    )
    external_status = "waiting_for_internal" if external_waiting else "not_started"
    if not external_waiting:
        if external_has_any_work:
            external_status = "running" if external["active"] > 0 else "completed"
        elif bool(state.get("external_released_after_internal")):
            external_status = "running"

    current_surface = None
    if internal_status == "running":
        current_surface = "G1"
    elif external_status == "waiting_for_internal":
        current_surface = "G1"
    elif external_status == "running":
        current_surface = "G0"
    elif internal_status == "completed" and external_status in {"not_started", "waiting_for_internal"}:
        current_surface = "G1"
    elif external_status == "completed":
        current_surface = "G0"

    state.update(
        {
            "execution_plan": state.get("execution_plan") or "internal_then_external",
            "external_release_pending": bool(external_waiting or state.get("external_release_pending")),
            "g1_status": internal_status,
            "g0_status": external_status,
            "internal_execution_status": internal_status,
            "external_execution_status": external_status,
            "current_surface": current_surface,
            "execution_tracks": {
                "G1": {
                    "label": "Interno autenticado",
                    "context": INTERNAL,
                    "status": internal_status,
                    "counts": internal["counts"],
                    "total": internal["total"],
                    "active": internal["active"],
                },
                "G0": {
                    "label": "Externo anônimo",
                    "context": EXTERNAL,
                    "status": external_status,
                    "counts": external["counts"],
                    "total": external["total"],
                    "active": external["active"],
                },
                "updated_at": now.isoformat(),
            },
        }
    )

    for context_type, status in ((INTERNAL, internal_status), (EXTERNAL, external_status)):
        row = get_context(db, int(job.id), context_type)
        if row is None:
            continue
        if str(row.status or "") != status:
            row.status = status
            row.updated_at = now
            if status == "completed" and row.finished_at is None:
                row.finished_at = now
            if status in {"running", "waiting_for_internal"}:
                row.finished_at = None
            db.add(row)

    # Reconciliation also runs in diagnostics/tests against lightweight job
    # projections that may not carry every mutable ScanJob column.  Treat a
    # missing status/progress as the normal non-terminal default.
    job_status = str(getattr(job, "status", "") or "").lower()
    if job_status not in {"completed", "completed_with_gaps", "failed", "blocked", "cancelled", "canceled"}:
        if current_surface == "G1" and internal_status == "running":
            job.status = "running"
            job.current_step = "G1 interno em execução; G0 externo aguardando conclusão do interno"
            if not int(getattr(job, "mission_progress", 0) or 0):
                job.mission_progress = 1
            state["execution_plan_stage"] = "internal_running"
        elif current_surface == "G0" and external_status == "running":
            job.status = "running"
            job.current_step = "G0 externo em execução após conclusão do G1 interno"
            if not int(getattr(job, "mission_progress", 0) or 0):
                job.mission_progress = 1
            state["execution_plan_stage"] = "external_running"
        elif internal_status == "completed" and external_status == "waiting_for_internal":
            job.status = "running"
            job.current_step = "G1 interno concluído; aguardando liberação do G0 externo"
            state["execution_plan_stage"] = "waiting_external_release"

    job.state_data = state
    return state


def ensure_external_context(db: Session, scan: ScanJob) -> ScanExecutionContext:
    row = (
        db.query(ScanExecutionContext)
        .filter(
            ScanExecutionContext.scan_job_id == scan.id,
            ScanExecutionContext.context_type == EXTERNAL,
        )
        .first()
    )
    if row is None:
        row = ScanExecutionContext(
            scan_job_id=scan.id,
            context_type=EXTERNAL,
            status="running",
            session_revision=0,
            started_at=scan.created_at or datetime.now(),
            context_metadata={"generation": "G0"},
        )
        db.add(row)
        db.flush()
    return row


def activate_internal_context(
    db: Session,
    scan: ScanJob,
    session: ScanAuthSession,
    identity: ScanIdentity | None,
) -> ScanExecutionContext:
    if str(session.status or "").lower() not in {"valid", "static"}:
        raise ValueError("authenticated_session_not_valid")
    ensure_external_context(db, scan)
    row = (
        db.query(ScanExecutionContext)
        .filter(
            ScanExecutionContext.scan_job_id == scan.id,
            ScanExecutionContext.context_type == INTERNAL,
        )
        .first()
    )
    now = datetime.now()
    if row is None:
        row = ScanExecutionContext(
            scan_job_id=scan.id,
            context_type=INTERNAL,
            session_revision=1,
            created_at=now,
        )
    else:
        row.session_revision = int(row.session_revision or 0) + 1
    row.auth_session_id = session.id
    row.identity_key = str(identity.identity_key if identity else "") or None
    row.role = str(identity.role if identity else "") or None
    row.status = "running"
    row.blocking_reason = None
    row.started_at = row.started_at or now
    row.finished_at = None
    row.context_metadata = {
        **dict(row.context_metadata or {}),
        "generation": "G1",
        "activated_at": now.isoformat(),
        "session_revision": int(row.session_revision or 1),
        "validation_result": dict(session.validation_result or {}),
    }
    row.updated_at = now
    db.add(row)
    db.flush()
    db.add(ScanLog(
        scan_job_id=scan.id,
        source="execution-context",
        level="INFO",
        message=(
            f"internal_context_activated identity={row.identity_key or ''} "
            f"session_revision={row.session_revision}"
        ),
    ))
    return row


def get_context(db: Session, scan_id: int, context_type: str) -> ScanExecutionContext | None:
    return (
        db.query(ScanExecutionContext)
        .filter(
            ScanExecutionContext.scan_job_id == int(scan_id),
            ScanExecutionContext.context_type == normalize_execution_context(context_type),
        )
        .first()
    )


def context_from_item(item: Any) -> str:
    explicit = getattr(item, "execution_context", None)
    if explicit:
        return normalize_execution_context(explicit)
    metadata = dict(getattr(item, "item_metadata", None) or {})
    return normalize_execution_context(metadata.get("execution_context"))


def upsert_endpoint_observation(
    db: Session,
    scan: ScanJob,
    endpoint: OffensiveEndpoint,
    *,
    execution_context: str,
    source_tool: str,
    source_artifact_id: int | None = None,
    status_code: int | None = None,
    content_type: str = "",
    body_fingerprint: str = "",
    redirect_location: str = "",
    metadata: dict[str, Any] | None = None,
) -> EndpointObservation:
    context_type = normalize_execution_context(execution_context)
    context = get_context(db, scan.id, context_type)
    revision = int(context.session_revision or 0) if context else 0
    row = (
        db.query(EndpointObservation)
        .filter(
            EndpointObservation.endpoint_id == endpoint.id,
            EndpointObservation.execution_context == context_type,
            EndpointObservation.method == str(endpoint.method or "GET").upper(),
            EndpointObservation.source_tool == str(source_tool or "")[:120],
        )
        .first()
    )
    if row is None:
        row = EndpointObservation(
            scan_job_id=scan.id,
            endpoint_id=endpoint.id,
            execution_context=context_type,
            method=str(endpoint.method or "GET").upper(),
            source_tool=str(source_tool or "")[:120],
        )
    row.auth_session_revision = revision
    row.identity_key = context.identity_key if context else None
    row.role_observed = context.role if context else None
    row.status_code = status_code if status_code is not None else endpoint.status_code
    row.content_type = content_type or endpoint.content_type
    row.body_fingerprint = body_fingerprint or row.body_fingerprint
    row.redirect_location = redirect_location or row.redirect_location
    row.source_artifact_id = source_artifact_id or row.source_artifact_id
    row.observation_metadata = {**dict(row.observation_metadata or {}), **dict(metadata or {})}
    row.last_seen = datetime.now()
    db.add(row)
    db.flush()
    return row


def materialize_api_skill_endpoint_observations(
    db: Session,
    scan: ScanJob,
    parsed_result: dict[str, Any],
    *,
    source_tool: str = "api-skill-top20",
) -> int:
    """Materializa as response_observations do catálogo API Top20 como
    EndpointObservation do inventário ofensivo. Sem isso as sondagens das
    skills API viviam apenas dentro do resultado do work item e o painel de
    superfície acusava "rotas sem análise de headers" mesmo com centenas de
    respostas observadas (scan #18). Casa pelo URL normalizado; endpoints fora
    do inventário são ignorados (a descoberta shadow já persiste os seus)."""
    from app.services.offensive_inventory_service import normalize_url

    observations = [
        row for row in list(dict(parsed_result or {}).get("response_observations") or [])
        if isinstance(row, dict) and str(row.get("url") or row.get("endpoint") or "").strip()
    ]
    if not observations:
        return 0
    by_key: dict[str, OffensiveEndpoint] = {}
    for endpoint in db.query(OffensiveEndpoint).filter(OffensiveEndpoint.scan_job_id == scan.id).all():
        for key in (endpoint.url, endpoint.normalized_url, normalize_url(str(endpoint.url or ""))):
            if key:
                by_key.setdefault(str(key), endpoint)
    materialized = 0
    for observation in observations:
        url = str(observation.get("url") or observation.get("endpoint") or "").strip()
        endpoint = by_key.get(url) or by_key.get(normalize_url(url))
        if endpoint is None:
            continue
        identity_key = str(observation.get("identity_key") or "anonymous").strip().lower()
        headers = dict(observation.get("response_headers") or {})
        try:
            upsert_endpoint_observation(
                db,
                scan,
                endpoint,
                execution_context="anonymous" if identity_key in {"", "anonymous"} else "authenticated",
                source_tool=source_tool,
                status_code=int(observation["http_status"]) if observation.get("http_status") is not None else None,
                content_type=str(observation.get("content_type") or ""),
                body_fingerprint=str(observation.get("body_sha256") or ""),
                metadata={
                    "source": "api_skill_top20",
                    "api_skill_id": str(observation.get("skill_id") or ""),
                    "response_headers": headers,
                },
            )
            materialized += 1
        except ValueError:
            continue
    return materialized


def _fingerprint(rows: list[tuple[str, str, int | None, str | None]]) -> str:
    # Python cannot sort tuples that contain mixed ``None`` and ``int`` values
    # in the same position. Endpoint observations commonly have status_code=None
    # for static/crawler-only discoveries, so normalize every sortable component
    # before generating the deterministic inventory fingerprint.
    normalized = [
        tuple("" if value is None else str(value) for value in row)
        for row in rows
    ]
    payload = json.dumps(sorted(normalized), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def context_inventory_fingerprint(db: Session, scan_id: int, context_type: str) -> str:
    rows = (
        db.query(
            OffensiveEndpoint.normalized_url,
            EndpointObservation.method,
            EndpointObservation.status_code,
            EndpointObservation.body_fingerprint,
        )
        .join(EndpointObservation, EndpointObservation.endpoint_id == OffensiveEndpoint.id)
        .filter(
            OffensiveEndpoint.scan_job_id == int(scan_id),
            EndpointObservation.execution_context == normalize_execution_context(context_type),
        )
        .all()
    )
    return _fingerprint([(str(a), str(b), c, d) for a, b, c, d in rows])


def compute_external_internal_diff(db: Session, scan: ScanJob) -> dict[str, Any]:
    observations = (
        db.query(OffensiveEndpoint, EndpointObservation)
        .join(EndpointObservation, EndpointObservation.endpoint_id == OffensiveEndpoint.id)
        .filter(OffensiveEndpoint.scan_job_id == scan.id)
        .all()
    )
    by_context: dict[str, dict[tuple[str, str], EndpointObservation]] = {EXTERNAL: {}, INTERNAL: {}}

    def _observation_score(observation: EndpointObservation) -> tuple[int, str]:
        has_response = int(observation.status_code is not None) + int(bool(observation.body_fingerprint))
        has_redirect = int(bool(observation.redirect_location))
        freshness = observation.last_seen.isoformat() if observation.last_seen else ""
        return (has_response * 2 + has_redirect, freshness)

    for endpoint, observation in observations:
        context = normalize_execution_context(observation.execution_context)
        key = (str(endpoint.normalized_url), str(observation.method or endpoint.method or "GET").upper())
        current = by_context[context].get(key)
        if current is None or _observation_score(observation) >= _observation_score(current):
            by_context[context][key] = observation
    external_keys = set(by_context[EXTERNAL])
    internal_keys = set(by_context[INTERNAL])
    shared = external_keys & internal_keys
    changed = []
    equal = []
    for key in sorted(shared):
        left = by_context[EXTERNAL][key]
        right = by_context[INTERNAL][key]
        left_sig = (left.status_code, left.content_type or "", left.body_fingerprint or "", left.redirect_location or "")
        right_sig = (right.status_code, right.content_type or "", right.body_fingerprint or "", right.redirect_location or "")
        (changed if left_sig != right_sig else equal).append(key)
    result = {
        "external_only": [{"url": u, "method": m} for u, m in sorted(external_keys - internal_keys)],
        "internal_only": [{"url": u, "method": m} for u, m in sorted(internal_keys - external_keys)],
        "shared_changed": [{"url": u, "method": m} for u, m in changed],
        "shared_equal": [{"url": u, "method": m} for u, m in equal],
        "computed_at": datetime.now().isoformat(),
    }
    state = dict(scan.state_data or {})
    state["execution_context_diff"] = result
    scan.state_data = state
    for context_type in (EXTERNAL, INTERNAL):
        context = get_context(db, scan.id, context_type)
        if context:
            context.inventory_fingerprint = context_inventory_fingerprint(db, scan.id, context_type)
            context.updated_at = datetime.now()
            db.add(context)
    db.add(ScanLog(
        scan_job_id=scan.id,
        source="execution-context",
        level="INFO",
        message=(
            f"external_internal_diff external_only={len(result['external_only'])} "
            f"internal_only={len(result['internal_only'])} changed={len(result['shared_changed'])}"
        ),
    ))
    db.flush()
    return result


def reopen_auth_blocked_hypotheses(db: Session, scan: ScanJob) -> int:
    rows = (
        db.query(OffensiveHypothesis)
        .filter(
            OffensiveHypothesis.scan_job_id == scan.id,
            OffensiveHypothesis.status == "blocked_missing_auth",
        )
        .all()
    )
    reopened = 0
    for row in rows:
        required = {str(value) for value in list(row.required_identities or []) if str(value)}
        if len(required) > 1:
            row.status = "blocked_missing_second_identity"
            continue
        row.status = "open"
        row.execution_context = INTERNAL
        metadata = dict(row.hypothesis_metadata or {})
        metadata["reopened_after_internal_auth"] = datetime.now().isoformat()
        row.hypothesis_metadata = metadata
        row.updated_at = datetime.now()
        db.add(row)
        reopened += 1
    db.flush()
    return reopened


def processor_should_run(
    db: Session,
    scan: ScanJob,
    *,
    execution_context: str,
    processor_name: str,
    processor_version: str = "v1",
) -> tuple[bool, ProcessorCheckpoint, str]:
    context_type = normalize_execution_context(execution_context)
    fingerprint = context_inventory_fingerprint(db, scan.id, context_type)
    row = (
        db.query(ProcessorCheckpoint)
        .filter(
            ProcessorCheckpoint.scan_job_id == scan.id,
            ProcessorCheckpoint.execution_context == context_type,
            ProcessorCheckpoint.processor_name == processor_name,
            ProcessorCheckpoint.processor_version == processor_version,
            ProcessorCheckpoint.input_fingerprint == fingerprint,
        )
        .first()
    )
    if row is not None:
        return row.status != "completed", row, fingerprint
    # O inventário muda a cada observação → novo fingerprint → nova linha. As
    # linhas pending de fingerprints antigos ficam obsoletas NA HORA (seriam
    # convertidas em blocked_* na terminalização e o painel acusaria
    # "pré-condição ausente" de processador que já executou — scan #20).
    stale = (
        db.query(ProcessorCheckpoint)
        .filter(
            ProcessorCheckpoint.scan_job_id == scan.id,
            ProcessorCheckpoint.execution_context == context_type,
            ProcessorCheckpoint.processor_name == processor_name,
            ProcessorCheckpoint.processor_version == processor_version,
            ProcessorCheckpoint.status == "pending",
        )
        .all()
    )
    for old in stale:
        old.status = "superseded"
        old.updated_at = datetime.now()
        old.checkpoint_metadata = {
            **dict(old.checkpoint_metadata or {}),
            "blocked_reason": "superseded_by_new_fingerprint",
            "superseded_by_fingerprint": fingerprint,
            "superseded_at": datetime.now().isoformat(),
        }
        db.add(old)
    row = ProcessorCheckpoint(
        scan_job_id=scan.id,
        execution_context=context_type,
        processor_name=processor_name,
        processor_version=processor_version,
        input_fingerprint=fingerprint,
        status="pending",
    )
    db.add(row)
    db.flush()
    return True, row, fingerprint


def complete_processor_checkpoint(
    db: Session,
    checkpoint: ProcessorCheckpoint,
    result: dict[str, Any] | None = None,
) -> None:
    checkpoint.status = "completed"
    checkpoint.processed_at = datetime.now()
    checkpoint.updated_at = datetime.now()
    checkpoint.checkpoint_metadata = {**dict(checkpoint.checkpoint_metadata or {}), "result": dict(result or {})}
    db.add(checkpoint)
    db.flush()


# ─────────────────────────────────────────────────────────────────────────────
# M5 — pending não é estado terminal de processador
# ─────────────────────────────────────────────────────────────────────────────
# Checkpoints criados por processor_should_run ficavam "pending" para sempre
# quando a pré-condição nunca se satisfazia no scan (scan #17: bola-bfla
# pending×7 em scan external — exige contexto internal + sessão válida).
# O quality gate chama resolve_stale_pending_processor_checkpoints ao concluir:
# cada pendência vira blocked_* com razão e AÇÃO explícita para o operador,
# e o scan_quality credita a família como atribuída (não executada) em vez de
# acusar gap silencioso. Se o scan for estendido depois, processor_should_run
# reabre o checkpoint (status != completed → run=True) e o ciclo se repete.
PROCESSOR_BLOCK_REASONS: dict[str, tuple[str, str]] = {
    "bola-bfla": (
        "blocked_missing_auth",
        "Fornecer par de identidades válidas (usuário A/B) ou habilitar registro "
        "self-service no alvo; testes horizontais BOLA/BFLA exigem duas sessões reais.",
    ),
    "type-juggling-probe": (
        "blocked_no_parameterized_surface",
        "Nenhuma requisição parametrizada descoberta; ampliar descoberta de "
        "parâmetros (arjun, ffuf-params, paramspider) ou fornecer coleção de requests.",
    ),
    "user-enum-probe": (
        "blocked_no_parameterized_surface",
        "Nenhum formulário de login/registro/recuperação parametrizado descoberto; "
        "ampliar crawl autenticado ou indicar endpoints de autenticação.",
    ),
    "smuggling-probe": (
        "blocked_no_surface",
        "Nenhuma URL HTTP descoberta para sondagem CL.TE/TE.CL; verificar "
        "alcançabilidade/egress do runner para o alvo.",
    ),
}
_DEFAULT_PROCESSOR_BLOCK = (
    "blocked_precondition_absent",
    "Pré-condição do processador não satisfeita neste scan; revisar inventário "
    "descoberto e pré-requisitos da família correspondente.",
)


def block_processor_checkpoint(
    db: Session,
    checkpoint: ProcessorCheckpoint,
    *,
    reason: str,
    operator_action: str = "",
) -> None:
    checkpoint.status = str(reason)[:40]
    checkpoint.updated_at = datetime.now()
    checkpoint.checkpoint_metadata = {
        **dict(checkpoint.checkpoint_metadata or {}),
        "blocked_reason": str(reason),
        "operator_action": str(operator_action or ""),
        "blocked_at": datetime.now().isoformat(),
    }
    db.add(checkpoint)
    db.flush()


def resolve_stale_pending_processor_checkpoints(db: Session, scan: ScanJob) -> list[dict[str, str]]:
    """Converte checkpoints pending em blocked_* com razão/ação explícita.

    Chamado pelo quality gate na terminalização do scan. Retorna a lista do
    que foi resolvido (para log/auditoria).
    """
    rows = (
        db.query(ProcessorCheckpoint)
        .filter(
            ProcessorCheckpoint.scan_job_id == scan.id,
            ProcessorCheckpoint.status == "pending",
        )
        .order_by(ProcessorCheckpoint.id.asc())
        .all()
    )
    resolved: list[dict[str, str]] = []
    for row in rows:
        # Se o mesmo processador já completou em outro fingerprint, a linha
        # pending é obsoleta (inventário evoluiu), não um bloqueio real —
        # marcar superseded em vez de acusar pré-condição ausente no painel.
        completed_elsewhere = (
            db.query(ProcessorCheckpoint.id)
            .filter(
                ProcessorCheckpoint.scan_job_id == scan.id,
                ProcessorCheckpoint.execution_context == getattr(row, "execution_context", None),
                ProcessorCheckpoint.processor_name == row.processor_name,
                ProcessorCheckpoint.status == "completed",
            )
            .first()
        )
        if completed_elsewhere:
            block_processor_checkpoint(db, row, reason="superseded", operator_action="")
            resolved.append({"processor": str(row.processor_name or ""), "reason": "superseded_by_newer_run"})
            continue
        reason, action = PROCESSOR_BLOCK_REASONS.get(
            str(row.processor_name or ""), _DEFAULT_PROCESSOR_BLOCK
        )
        block_processor_checkpoint(db, row, reason=reason, operator_action=action)
        resolved.append({"processor": str(row.processor_name or ""), "reason": reason})
    return resolved


# ── Materialização de probes HTTP (curl-headers/httpx/curl) ─────────────────
# Pipeline nativo do gap "Rotas sem análise de headers": quando um work item
# de probe HTTP termina, extrai status+headers do resultado e upserta
# response_headers na EndpointObservation correspondente. Antes disto só o
# api-skill-top20 materializava headers — probes P06/P09 executavam, gravavam
# stdout e a evidência morria lá (scan #18: 58 rotas "sem headers" com probes
# executados). Falha terminal de rede vira evidência negativa (probe_terminal),
# não pendência.

_HTTP_PROBE_TOOLS = {"curl-headers", "httpx", "curl"}
_NETWORK_ERROR_TOKENS = (
    "name or service not known", "could not resolve", "temporary failure in name resolution",
    "timed out", "timeout", "connection refused", "no route to host", "network is unreachable",
    "server disconnected", "connection reset", "unexpected eof", "ssl_read", "failed to connect",
)


def _parse_raw_curl_headers(stdout: str) -> dict[str, Any]:
    """Extrai status + headers de uma saída crua `curl -I`/`-i` (possivelmente
    com cadeia de redirects: usa o ÚLTIMO bloco HTTP da saída)."""
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.upper().startswith("HTTP/"):
            parts = stripped.split(None, 2)
            status = None
            if len(parts) >= 2:
                try:
                    status = int(parts[1])
                except ValueError:
                    status = None
            current = {"status_code": status, "headers": {}}
            blocks.append(current)
            continue
        if current is None:
            continue
        if not stripped:
            continue
        if ":" in stripped:
            key, _, value = stripped.partition(":")
            current["headers"][key.strip()] = value.strip()
    return blocks[-1] if blocks else {}


def _http_probes_from_result(result: dict[str, Any], fallback_target: str) -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    parsed = result.get("parsed_result") if isinstance(result.get("parsed_result"), dict) else result
    for row in list(parsed.get("response_observations") or []):
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or row.get("endpoint") or row.get("target") or "").strip()
        if not url:
            continue
        probes.append({
            "url": url,
            "status_code": row.get("status_code") if row.get("status_code") is not None else row.get("http_status"),
            "headers": dict(row.get("headers") or row.get("response_headers") or {}),
        })
    stdout = str(result.get("stdout_full") or result.get("stdout_preview") or result.get("stdout") or "")
    if stdout:
        raw = _parse_raw_curl_headers(stdout)
        if raw.get("status_code") is not None and fallback_target:
            probes.append({"url": fallback_target, **raw})
        else:
            for line in stdout.splitlines():
                line = line.strip()
                if not (line.startswith("{") and line.endswith("}")):
                    continue
                try:
                    import json as _json

                    row = _json.loads(line)
                except Exception:
                    continue
                url = str(row.get("url") or "").strip()
                if not url:
                    continue
                header = row.get("header") if isinstance(row.get("header"), dict) else {}
                probes.append({
                    "url": url,
                    "status_code": row.get("status_code") or row.get("status-code"),
                    "headers": {str(k): str(v) for k, v in header.items()},
                })
    return probes


def materialize_http_probe_observations(db: Session, scan: ScanJob, item: Any) -> int:
    tool = str(getattr(item, "tool_name", "") or "").lower()
    if tool not in _HTTP_PROBE_TOOLS:
        return 0
    from app.services.offensive_inventory_service import normalize_url
    from app.services.surface_evidence_depth import _route_keys

    result = dict(getattr(item, "result", None) or {})
    target = str(getattr(item, "target", "") or "")
    if target.startswith("__batch__"):
        target = ""
    try:
        probe_context = context_from_item(item)
    except ValueError:
        # Itens de recovery carregam execution_context="recovery-N", fora do
        # contrato de context_from_item — o probe foi externo por definição.
        probe_context = "external"
    probes = _http_probes_from_result(result, target)
    terminal_status = str(getattr(item, "status", "") or "").lower()
    error_text = " ".join(
        str(value or "")
        for value in (getattr(item, "last_error", None), result.get("error"), result.get("stderr_preview"), result.get("stderr"))
    ).lower()
    network_terminal = any(token in error_text for token in _NETWORK_ERROR_TOKENS)
    # Broken glass do supervisor por estado impossível (ex.: probe HTTP contra
    # porta que não fala HTTP — commons:5060/SIP no scan #18) é evidência
    # terminal de aplicabilidade, não pendência: registra probe_terminal.
    impossible_terminal = terminal_status in {"blocked", "skipped"} and "impossible_state" in error_text
    if not probes and not (
        (terminal_status in {"failed", "timeout"} and network_terminal or impossible_terminal) and target
    ):
        return 0

    by_key: dict[str, OffensiveEndpoint] = {}
    endpoints = db.query(OffensiveEndpoint).filter(OffensiveEndpoint.scan_job_id == scan.id).all()
    for endpoint in endpoints:
        for key in (endpoint.url, endpoint.normalized_url, normalize_url(str(endpoint.url or ""))):
            if key:
                by_key.setdefault(str(key), endpoint)
        for key in _route_keys(endpoint.url) | _route_keys(endpoint.normalized_url):
            by_key.setdefault(key, endpoint)

    def _match(url: str) -> OffensiveEndpoint | None:
        endpoint = by_key.get(url) or by_key.get(normalize_url(url))
        if endpoint is not None:
            return endpoint
        for key in _route_keys(url):
            if key in by_key:
                return by_key[key]
        return None

    materialized = 0
    for probe in probes:
        endpoint = _match(str(probe["url"]))
        if endpoint is None:
            continue
        headers = dict(probe.get("headers") or {})
        status_code = probe.get("status_code")
        try:
            status_code = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_code = None
        upsert_endpoint_observation(
            db,
            scan,
            endpoint,
            execution_context=probe_context,
            source_tool=tool,
            status_code=status_code,
            content_type=str(headers.get("Content-Type") or headers.get("content-type") or ""),
            redirect_location=str(headers.get("Location") or headers.get("location") or ""),
            metadata={
                "source": "http_probe_materialization",
                "work_item_id": int(getattr(item, "id", 0) or 0),
                "response_headers": headers,
            },
        )
        materialized += 1
    if not probes and target:
        endpoint = _match(target)
        if endpoint is not None:
            upsert_endpoint_observation(
                db,
                scan,
                endpoint,
                execution_context=probe_context,
                source_tool=tool,
                metadata={
                    "source": "http_probe_materialization",
                    "work_item_id": int(getattr(item, "id", 0) or 0),
                    "probe_terminal": True,
                    "probe_error": error_text[:300],
                },
            )
            materialized += 1
    return materialized


def backfill_http_probe_observations(db: Session, scan: ScanJob) -> dict[str, int]:
    """Re-materializa probes HTTP históricos do scan.

    O hook de poll só cobre itens que terminam DEPOIS do deploy; itens
    curl-headers/httpx/curl concluídos antes guardam status+headers no stdout
    sem nunca virar observação. O quality gate chama este backfill antes de
    avaliar os gaps de superfície para que a evidência já coletada pelo fluxo
    conte — idempotente (upsert por endpoint+contexto).
    """
    from app.models.models import ScanWorkItem

    items = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan.id,
            ScanWorkItem.tool_name.in_(sorted(_HTTP_PROBE_TOOLS)),
            ScanWorkItem.status.in_(("completed", "done", "failed", "timeout", "blocked", "skipped")),
        )
        .all()
    )
    materialized = 0
    touched = 0
    for item in items:
        count = materialize_http_probe_observations(db, scan, item)
        if count:
            materialized += count
            touched += 1
    return {"items_scanned": len(items), "items_materialized": touched, "observations": materialized}
