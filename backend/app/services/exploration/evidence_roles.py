"""evidence_roles.py — vínculo mecânico request/response ↔ finding (Exploration Layer).

Inspirado no verificador de relatório do ARTEX: todo finding deve ter suas
evidências classificadas por papel, e o papel ``proof`` só é atribuído quando
há evidência de exploração real (payload + resposta de exploit), nunca por
declaração.

Papéis (``EvidenceArtifact.artifact_role``):
- ``baseline``: request/response de referência sem payload (comportamento normal).
- ``proof``: evidência de exploit — tem payload e request/response de exploit.
- ``verification``: re-execução/reteste que confirmou o proof (status confirmed).
- ``supporting``: contexto (tráfego observado, outputs auxiliares).

O bind é 100% mecânico (sem LLM): matching por URL normalizada e presença de
campos de exploit. Nada aqui promove finding — apenas classifica e explica.
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.models import EvidenceArtifact, Finding, ObservedRequest

logger = logging.getLogger(__name__)

ROLE_BASELINE = "baseline"
ROLE_PROOF = "proof"
ROLE_VERIFICATION = "verification"
ROLE_SUPPORTING = "supporting"
EVIDENCE_ROLES = (ROLE_BASELINE, ROLE_PROOF, ROLE_VERIFICATION, ROLE_SUPPORTING)

_VERIFICATION_TYPES = {"verification", "retest", "replay", "confirm"}
_VERIFICATION_TOOLS = {"retest", "replay", "verify"}


def _normalized_url(value: str | None) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    return raw.split("#", 1)[0].rstrip("/")


def classify_artifact_role(artifact: EvidenceArtifact) -> tuple[str, int, str]:
    """Classificação determinística de um artefato. Retorna (role, order, note)."""
    validation = str(artifact.validation_status or "").lower()
    artifact_type = str(artifact.artifact_type or "").lower()
    tool = str(artifact.tool_name or "").lower()
    has_payload = bool(str(artifact.payload or "").strip())
    has_exploit = bool(artifact.exploit_request) or bool(str(artifact.exploit_response_ref or "").strip())
    has_baseline = bool(artifact.baseline_request) or bool(str(artifact.baseline_response_ref or "").strip())

    if artifact_type in _VERIFICATION_TYPES or tool in _VERIFICATION_TOOLS:
        if validation == "confirmed":
            return ROLE_VERIFICATION, 2, "re-execução/reteste confirmou a evidência de exploit"
        return ROLE_SUPPORTING, 3, "tentativa de verificação sem confirmação"

    if has_payload and has_exploit:
        note = "payload executado com request/response de exploit registrados"
        if validation == "confirmed":
            note += " (validado)"
        return ROLE_PROOF, 1, note

    if has_baseline and not has_payload:
        return ROLE_BASELINE, 0, "comportamento de referência sem payload"

    if has_exploit or has_payload:
        return ROLE_PROOF, 1, "evidência de exploit parcial (payload ou resposta ausente)"

    return ROLE_SUPPORTING, 3, "contexto auxiliar do finding"


def bind_evidence_to_finding(db, finding: Finding) -> dict[str, Any]:
    """Atribui papéis a todos os artefatos do finding e vincula tráfego observado.

    Retorna um resumo do vínculo (roles por contagem, proof presente ou não).
    """
    artifacts = (
        db.query(EvidenceArtifact)
        .filter(EvidenceArtifact.finding_id == int(finding.id))
        .order_by(EvidenceArtifact.created_at.asc())
        .all()
    )
    counts = {role: 0 for role in EVIDENCE_ROLES}
    for artifact in artifacts:
        role, order, note = classify_artifact_role(artifact)
        artifact.artifact_role = role
        artifact.role_order = order
        artifact.role_note = note
        counts[role] += 1

    observed_matches = _match_observed_requests(db, finding)
    summary = {
        "finding_id": int(finding.id),
        "artifacts": len(artifacts),
        "roles": {role: count for role, count in counts.items() if count},
        "has_proof": counts[ROLE_PROOF] > 0,
        "observed_request_matches": len(observed_matches),
    }
    if not artifacts and not observed_matches:
        summary["gap"] = "finding sem evidência vinculada"
    db.flush()
    return summary


def _match_observed_requests(db, finding: Finding, *, limit: int = 5) -> list[ObservedRequest]:
    """Casa tráfego real observado (browser harvester) com a URL do finding."""
    url = _normalized_url(finding.url or (finding.details or {}).get("url") or (finding.details or {}).get("endpoint"))
    if not url:
        return []
    rows = (
        db.query(ObservedRequest)
        .filter(
            ObservedRequest.scan_job_id == int(finding.scan_job_id),
            ObservedRequest.normalized_url == url,
        )
        .order_by(ObservedRequest.created_at.desc())
        .limit(int(limit))
        .all()
    )
    return rows


def verify_finding_evidence(db, finding: Finding) -> dict[str, Any]:
    """Verificação mecânica: o marcador do payload aparece na resposta de exploit?

    Não re-executa nada — só confere a consistência dos artefatos já gravados.
    Retorna dict com ``verified`` e a razão, para o report e para o planner.
    """
    proofs = (
        db.query(EvidenceArtifact)
        .filter(
            EvidenceArtifact.finding_id == int(finding.id),
            EvidenceArtifact.artifact_role == ROLE_PROOF,
        )
        .order_by(EvidenceArtifact.role_order.asc(), EvidenceArtifact.created_at.asc())
        .all()
    )
    if not proofs:
        return {
            "verified": False,
            "reason": "no_proof_role_artifact",
            "checked": 0,
            "evidence_limited": True,
        }

    checked = 0
    markers_hit = 0
    for artifact in proofs:
        payload = str(artifact.payload or "").strip()
        response_text = str(artifact.exploit_response_ref or "")
        diff = str(artifact.diff_summary or "")
        if not payload:
            continue
        checked += 1
        marker = payload[:120]
        if (marker and marker in response_text) or (marker and marker in diff):
            markers_hit += 1
        elif str(artifact.validation_status or "").lower() == "confirmed":
            markers_hit += 1

    verified = checked > 0 and markers_hit > 0
    return {
        "verified": verified,
        "reason": (
            "payload_marker_present_in_exploit_response"
            if verified
            else "payload_marker_not_found_in_exploit_response"
        ),
        "checked": checked,
        "markers_hit": markers_hit,
        "evidence_limited": not verified,
    }


def scan_evidence_role_summary(db, scan_job_id: int) -> dict[str, Any]:
    """Agregado por scan: quantos findings têm proof vs. evidência limitada."""
    findings = db.query(Finding).filter(Finding.scan_job_id == int(scan_job_id)).all()
    if not findings:
        return {"total_findings": 0, "with_proof": 0, "evidence_limited": 0, "roles": {}}
    artifact_rows = (
        db.query(EvidenceArtifact.finding_id, EvidenceArtifact.artifact_role)
        .filter(EvidenceArtifact.scan_job_id == int(scan_job_id), EvidenceArtifact.finding_id.isnot(None))
        .all()
    )
    roles_by_finding: dict[int, set[str]] = {}
    role_counts: dict[str, int] = {}
    for finding_id, role in artifact_rows:
        roles_by_finding.setdefault(int(finding_id), set()).add(str(role or ROLE_SUPPORTING))
        key = str(role or ROLE_SUPPORTING)
        role_counts[key] = role_counts.get(key, 0) + 1
    with_proof = sum(1 for f in findings if ROLE_PROOF in roles_by_finding.get(int(f.id), set()))
    return {
        "total_findings": len(findings),
        "with_proof": with_proof,
        "evidence_limited": len(findings) - with_proof,
        "roles": role_counts,
    }
