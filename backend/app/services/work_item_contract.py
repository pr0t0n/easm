from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import ScanWorkItem
from app.services.kali_executor import profile_for_tool


CONTRACT_VERSION = "work-item-v2"
VALIDATION_SOURCES = {"evidence_gate_stage2", "validation_wire", "poc_validation"}


def canonical_work_item_profile(tool_name: str, profile: str | None = None) -> str:
    tool = str(tool_name or "").strip().lower()
    supplied = str(profile or "").strip()
    mapped = str(profile_for_tool(tool) or "").strip()
    if mapped and (not supplied or supplied.lower() == tool):
        return mapped
    return supplied or mapped or tool


def work_item_execution_target(target: str | None, metadata: dict[str, Any] | None = None) -> str:
    values = dict(metadata or {})
    explicit = str(values.get("execution_target") or "").strip()
    if explicit:
        return explicit.split("#easm-wire-", 1)[0]
    return str(target or "").strip().split("#easm-wire-", 1)[0]


def _lineage_contract(
    metadata: dict[str, Any],
    *,
    parent_work_item: ScanWorkItem | None,
    derivation_kind: str | None,
) -> dict[str, Any]:
    parent_metadata = dict(getattr(parent_work_item, "item_metadata", None) or {})
    parent_contract = dict(parent_metadata.get("work_item_contract") or {})
    current_contract = dict(metadata.get("work_item_contract") or {})
    base_contract = parent_contract if parent_work_item is not None else current_contract
    parent_depth = int(base_contract.get("derivation_depth") or 0)
    parent_validation_depth = int(base_contract.get("validation_depth") or 0)
    kind = str(
        derivation_kind
        or metadata.get("derivation_kind")
        or base_contract.get("derivation_kind")
        or "primary"
    ).strip().lower()
    if kind == "primary" and str(metadata.get("source") or "").lower() in VALIDATION_SOURCES:
        kind = "verification"
    validation_depth = parent_validation_depth + 1 if kind == "verification" and parent_work_item is not None else parent_validation_depth
    if kind == "verification" and validation_depth == 0:
        validation_depth = 1
    if validation_depth > 1:
        raise ValueError("recursive_validation_lineage")
    parent_id = int(getattr(parent_work_item, "id", 0) or metadata.get("parent_work_item_id") or 0)
    root_id = int(base_contract.get("lineage_root_work_item_id") or parent_id or 0)
    return {
        "version": CONTRACT_VERSION,
        "derivation_kind": kind,
        "derivation_depth": parent_depth + 1 if parent_id else int(metadata.get("derivation_depth") or 0),
        "validation_depth": validation_depth,
        "parent_work_item_id": parent_id or None,
        "lineage_root_work_item_id": root_id or None,
    }


def normalize_work_item_contract(item: ScanWorkItem) -> list[str]:
    changes: list[str] = []
    tool = str(item.tool_name or "").strip().lower()
    if item.tool_name != tool:
        item.tool_name = tool
        changes.append("tool_name")
    profile = canonical_work_item_profile(tool, item.profile)
    if item.profile != profile:
        item.profile = profile[:120]
        changes.append("profile")
    metadata = dict(item.item_metadata or {})
    execution_target = work_item_execution_target(item.target, metadata)
    if metadata.get("execution_target") != execution_target:
        metadata["execution_target"] = execution_target
        changes.append("execution_target")
    contract = dict(metadata.get("work_item_contract") or {})
    source = str(metadata.get("source") or "").lower()
    kind = str(contract.get("derivation_kind") or metadata.get("derivation_kind") or "primary").lower()
    if kind == "primary" and source in VALIDATION_SOURCES:
        kind = "verification"
    normalized_contract = {
        **contract,
        "version": CONTRACT_VERSION,
        "derivation_kind": kind,
        "derivation_depth": int(contract.get("derivation_depth") or metadata.get("derivation_depth") or 0),
        "validation_depth": max(
            int(contract.get("validation_depth") or 0),
            1 if kind == "verification" else 0,
        ),
        "parent_work_item_id": contract.get("parent_work_item_id") or metadata.get("parent_work_item_id"),
        "lineage_root_work_item_id": contract.get("lineage_root_work_item_id") or metadata.get("lineage_root_work_item_id"),
        "execution_target": execution_target,
        "tool_name": tool,
        "profile": profile,
    }
    if contract != normalized_contract:
        metadata["work_item_contract"] = normalized_contract
        changes.append("work_item_contract")
    if changes:
        item.item_metadata = metadata
        item.updated_at = datetime.now()
    return changes


def build_scan_work_item(
    *,
    parent_work_item: ScanWorkItem | None = None,
    derivation_kind: str | None = None,
    **values: Any,
) -> ScanWorkItem:
    metadata = dict(values.get("item_metadata") or {})
    metadata["work_item_contract"] = {
        **_lineage_contract(
            metadata,
            parent_work_item=parent_work_item,
            derivation_kind=derivation_kind,
        ),
        "execution_target": work_item_execution_target(values.get("target"), metadata),
    }
    values["item_metadata"] = metadata
    values["profile"] = canonical_work_item_profile(
        str(values.get("tool_name") or ""),
        values.get("profile"),
    )[:120]
    # Fragmento de URL (#/login etc.) não vai para ferramentas — quebra masscan/
    # nmap/httpx e corrompe o target (scan #9: alvo com '#/login' zerou o scan).
    # Só stripa fragmento de PATH ('#/'); marcadores internos (#easm-wire-,
    # #hypothesis-drain:) são contratos e ficam intactos.
    _raw_target = str(values.get("target") or "")
    if "#/" in _raw_target:
        _clean = _raw_target.split("#/", 1)[0].rstrip("/")
        if _clean:
            values["target"] = _clean
    item = ScanWorkItem(**values)
    normalize_work_item_contract(item)
    return item


def ensure_operator_audit_work_item(
    db: Session,
    job: Any,
    phase_id: str,
    tool_name: str,
    target: str,
    *,
    status: str,
    profile: str = "",
    skill_id: str = "",
    execution_key: str = "",
    engine: str = "operator_mcp_direct",
) -> bool:
    """Materializa ScanWorkItem de auditoria para execuções do caminho MCP direto.

    Fases executadas via runtime.run_phase / batch MCP (P01/P02 e qualquer fase
    fora da capacity_work_queue) rodam sem criar ScanWorkItem — sem esta
    materialização o ledger de trabalho (endpoint-map, quality gate, visão de
    fases na UI) não mostra evidência de que o recon aconteceu.
    Get-or-create pela constraint (scan, context, phase, tool, target): se a
    fila já materializou o item, a fila é autoritativa e nada é alterado.
    Savepoint isola falhas de corrida para não derrubar a transação chamadora.
    Retorna True quando uma linha nova foi criada.
    """
    target_v = str(target or "")[:500]
    tool_v = str(tool_name or "").strip().lower()[:120]
    if not target_v or not tool_v:
        return False
    try:
        existing = (
            db.query(ScanWorkItem.id)
            .filter(
                ScanWorkItem.scan_job_id == job.id,
                ScanWorkItem.execution_context == "external",
                ScanWorkItem.phase_id == str(phase_id or "")[:10],
                ScanWorkItem.tool_name == tool_v,
                ScanWorkItem.target == target_v,
            )
            .first()
        )
        if existing:
            return False
        terminal = {
            "success": "completed", "done": "completed", "completed": "completed",
            "failed": "failed", "error": "failed", "skipped": "skipped",
        }
        with db.begin_nested():
            db.add(build_scan_work_item(
                scan_job_id=job.id,
                execution_context="external",
                phase_id=str(phase_id or "")[:10],
                target=target_v,
                tool_name=tool_v,
                profile=str(profile or "")[:120],
                status=terminal.get(str(status or "").lower(), "completed"),
                attempts=1,
                finished_at=datetime.now(),
                item_metadata={
                    "engine": engine,
                    "execution_key": str(execution_key or ""),
                    "skill_id": str(skill_id or ""),
                    "audit_only": True,
                    "source": "operator_audit",
                },
            ))
        return True
    except Exception:  # noqa: BLE001 — auditoria nunca derruba o fluxo da fase
        return False


def normalize_scan_work_item_contracts(db: Session, scan_id: int) -> dict[str, int]:
    rows = db.query(ScanWorkItem).filter(ScanWorkItem.scan_job_id == int(scan_id)).all()
    normalized = 0
    invalidated = 0
    for item in rows:
        changes = normalize_work_item_contract(item)
        metadata = dict(item.item_metadata or {})
        recursive_legacy = (
            str(metadata.get("source") or "").lower() == "evidence_gate_stage2"
            and "#easm-wire-" in str(item.target or "")
        )
        if recursive_legacy and item.status in {"queued", "retry", "dispatched", "running", "failed"}:
            previous = {"status": item.status, "error": item.last_error, "result": dict(item.result or {})}
            item.status = "skipped"
            item.lease_until = None
            item.finished_at = item.finished_at or datetime.now()
            item.last_error = "invalidated:recursive_validation_lineage"
            item.result = {
                "status": "skipped",
                "reason": "recursive_validation_lineage",
                "invalidated_previous_state": previous,
                "finished_at": item.finished_at.isoformat(),
            }
            metadata = dict(item.item_metadata or {})
            metadata["contract_invalidation"] = {
                "reason": "recursive_validation_lineage",
                "at": datetime.now().isoformat(),
            }
            item.item_metadata = metadata
            invalidated += 1
            changes.append("invalidated")
        if changes:
            normalized += 1
            db.add(item)
    return {"normalized": normalized, "invalidated": invalidated}
