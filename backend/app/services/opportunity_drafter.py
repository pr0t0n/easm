"""opportunity_drafter.py — M7: LLM drafter em modo shadow para candidates.

Base: docs/PLANO_PROFUNDIDADE_TESTES_2026-11-24.md (M7). Candidates/hypothesis
sem validator determinístico são o elo fraco do funil: ninguém propõe o
próximo passo. O drafter pergunta ao JEV (via decision_port — mesma porta do
Estágio 6) QUAL técnica de validação aplicar, usando os validators do pack da
família como opções fechadas.

Regras duras (shadow):
- O drafter NUNCA altera status/severidade do finding nem emite work item.
  O rascunho É o JevDecision persistido (question_id=candidate_validation_draft,
  context.finding_id) — auditável e medível.
- Ativação real (draft → work item) só depois de concordância shadow ≥ 0.85,
  medida por measure_drafter_concordance contra o veredito determinístico final.
- JEV indisponível → decision_port cai no rule determinístico (source="rule")
  e o rascunho é descartado (só rascunhos source=jev contam para calibração).
"""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

DRAFT_QUESTION_ID = "candidate_validation_draft"
_ACTIVATION_CONCORDANCE = 0.85
_MIN_SAMPLES_FOR_ACTIVATION = 20


def _candidate_findings_without_draft(db, job, *, limit: int) -> list[Any]:
    from app.models.models import Finding, JevDecision

    # context é JSONB — extrair finding_id em Python
    drafted_ids: set[int] = set()
    rows = (
        db.query(JevDecision.context)
        .filter(
            JevDecision.scan_job_id == job.id,
            JevDecision.question_id == DRAFT_QUESTION_ID,
        )
        .all()
    )
    for (ctx,) in rows:
        fid = (dict(ctx or {}).get("finding_id") or 0)
        if fid:
            drafted_ids.add(int(fid))

    findings = (
        db.query(Finding)
        .filter(Finding.scan_job_id == job.id)
        .order_by(Finding.id.asc())
        .limit(400)
        .all()
    )
    out = []
    for finding in findings:
        if int(finding.id) in drafted_ids:
            continue
        if getattr(finding, "is_false_positive", False):
            continue
        details = dict(getattr(finding, "details", None) or {})
        status = str(details.get("verification_status") or "").lower()
        if status not in {"candidate", "hypothesis"}:
            continue
        out.append(finding)
        if len(out) >= int(limit):
            break
    return out


def _validation_options(family: str) -> list[str]:
    """Opções fechadas: tools dos validators do pack + saídas honestas."""
    options: list[str] = []
    try:
        from app.services.operational_skills import get_operational_skill

        pack = get_operational_skill(None, family)
        for validator in list(pack.get("validators") or []):
            tool = str((validator or {}).get("tool") or "").strip()
            if tool and tool not in options:
                options.append(tool)
    except Exception:  # noqa: BLE001 — pack ausente não bloqueia o rascunho
        pass
    for fallback in ("manual_review", "sem_validador_aplicavel"):
        if fallback not in options:
            options.append(fallback)
    return options[:8]


def draft_validation_for_candidates(db, job, *, limit: int = 8) -> dict[str, Any]:
    """Rascunha técnica de validação para candidates sem validator (shadow)."""
    from app.services.decision_port import decide
    from app.services.test_families import canonical_family_id

    drafted = 0
    skipped = 0
    for finding in _candidate_findings_without_draft(db, job, limit=limit):
        details = dict(getattr(finding, "details", None) or {})
        family = canonical_family_id(
            details.get("vuln_family") or details.get("category") or ""
        )
        options = _validation_options(family)
        try:
            result = decide(
                question_id=DRAFT_QUESTION_ID,
                kind="choice",
                question=(
                    "Which validation technique should be applied to confirm or refute "
                    "this candidate finding? Pick the most specific applicable validator; "
                    "'manual_review' if only a human can validate; 'sem_validador_aplicavel' "
                    "if no technique applies."
                ),
                options=options,
                state={
                    "title": str(getattr(finding, "title", "") or "")[:200],
                    "severity": str(getattr(finding, "severity", "") or ""),
                    "family": family,
                    "verification_status": str(details.get("verification_status") or ""),
                    "evidence": str(details.get("evidence") or "")[:300],
                },
                scan_id=int(job.id),
                context={
                    "finding_id": int(finding.id),
                    "stage": "opportunity_draft",
                    "shadow": True,
                },
            )
        except Exception as exc:  # noqa: BLE001 — shadow nunca bloqueia o gate
            logger.debug("opportunity_drafter decide failed: %s", exc)
            skipped += 1
            continue
        if result.get("source") == "jev":
            drafted += 1
        else:
            skipped += 1
    return {"drafted": drafted, "skipped": skipped}


def measure_drafter_concordance(db, job) -> dict[str, Any]:
    """Concordância shadow×determinístico para a pergunta do drafter.

    Amostra: findings com rascunho JEV e veredito determinístico final
    (verification_status fora de candidate/hypothesis). Concordante quando:
      - finding confirmado e o rascunho apontou um validator da família; ou
      - finding refutado/FP e o rascunho disse sem_validador_aplicavel/manual_review.
    Atualiza jev_question_calibration (fonte da decisão de ativar ≥ 0.85).
    """
    from app.models.models import Finding, JevDecision, JevQuestionCalibration

    rows = (
        db.query(JevDecision)
        .filter(
            JevDecision.scan_job_id == job.id,
            JevDecision.question_id == DRAFT_QUESTION_ID,
            JevDecision.source == "jev",
        )
        .order_by(JevDecision.id.asc())
        .limit(500)
        .all()
    )
    finding_by_id = {
        int(f.id): f
        for f in db.query(Finding).filter(Finding.scan_job_id == job.id).all()
    }
    samples = 0
    hits = 0
    for row in rows:
        ctx = dict(row.context or {})
        finding = finding_by_id.get(int(ctx.get("finding_id") or 0))
        if finding is None:
            continue
        details = dict(getattr(finding, "details", None) or {})
        final_status = str(details.get("verification_status") or "").lower()
        if final_status in {"candidate", "hypothesis", ""}:
            continue  # sem veredito determinístico ainda — não é amostra
        draft = str(dict(row.answer or {}).get("value") or "")
        if not draft:
            continue
        samples += 1
        confirmed = final_status in {"confirmed", "verified"}
        if confirmed and draft not in {"manual_review", "sem_validador_aplicavel"}:
            hits += 1
        elif not confirmed and draft in {"manual_review", "sem_validador_aplicavel"}:
            hits += 1
    concordance = round(hits / samples, 4) if samples else 0.0

    calibration = (
        db.query(JevQuestionCalibration)
        .filter(JevQuestionCalibration.question_id == DRAFT_QUESTION_ID)
        .first()
    )
    if calibration is None:
        calibration = JevQuestionCalibration(question_id=DRAFT_QUESTION_ID)
    calibration.concordance = concordance
    calibration.samples = int(calibration.samples or 0) + samples
    db.add(calibration)
    db.flush()

    active = concordance >= _ACTIVATION_CONCORDANCE and int(calibration.samples or 0) >= _MIN_SAMPLES_FOR_ACTIVATION
    return {
        "samples": samples,
        "concordance": concordance,
        "activation_ready": active,
        "activation_threshold": _ACTIVATION_CONCORDANCE,
    }


_NON_EXECUTABLE_DRAFTS = {"manual_review", "sem_validador_aplicavel", ""}


def drafter_activation_ready(db) -> dict[str, Any]:
    """Gate de ativação: concordância shadow ≥ 0.85 com ≥ 20 amostras."""
    from app.models.models import JevQuestionCalibration

    row = (
        db.query(JevQuestionCalibration)
        .filter(JevQuestionCalibration.question_id == DRAFT_QUESTION_ID)
        .first()
    )
    concordance = float(row.concordance or 0.0) if row else 0.0
    samples = int(row.samples or 0) if row else 0
    return {
        "ready": bool(concordance >= _ACTIVATION_CONCORDANCE and samples >= _MIN_SAMPLES_FOR_ACTIVATION),
        "concordance": concordance,
        "samples": samples,
        "threshold": _ACTIVATION_CONCORDANCE,
        "min_samples": _MIN_SAMPLES_FOR_ACTIVATION,
    }


def seed_drafted_work_items(db, job, *, limit: int = 8) -> dict[str, Any]:
    """Ativação calibrada: draft JEV de candidate vira work item de validação.

    Só executa quando drafter_activation_ready (concordância ≥ 0.85, ≥ 20
    amostras). Cada item carrega opportunity.rule_id = "draft:<decision_id>" —
    o outcome PoC retroalimenta record_outcome(dimension="opportunity_rule"),
    então a precisão do drafter ativado continua sendo medida. Abaixo do gate:
    retorna ready=False sem tocar a fila.
    """
    gate = drafter_activation_ready(db)
    if not gate["ready"]:
        return {"activated": False, "seeded": 0, **gate}

    from app.models.models import Finding, JevDecision, ScanWorkItem
    from app.services.kali_executor import TOOL_TO_PROFILE
    from app.services.scan_work_queue import _tool_profile, apply_phase_tool_metadata, resource_class_for_tool
    from app.services.work_item_contract import build_scan_work_item

    rows = (
        db.query(JevDecision)
        .filter(
            JevDecision.scan_job_id == job.id,
            JevDecision.question_id == DRAFT_QUESTION_ID,
            JevDecision.source == "jev",
        )
        .order_by(JevDecision.id.asc())
        .limit(200)
        .all()
    )
    finding_by_id = {
        int(f.id): f
        for f in db.query(Finding).filter(Finding.scan_job_id == job.id).all()
    }
    seeded = 0
    skipped = 0
    for row in rows:
        if seeded >= int(limit):
            break
        answer = dict(row.answer or {})
        tool = str(answer.get("value") or "").strip()
        if tool in _NON_EXECUTABLE_DRAFTS or tool not in TOOL_TO_PROFILE:
            skipped += 1
            continue
        if float(row.probability or 0.0) < float(row.threshold or 0.0):
            skipped += 1
            continue
        ctx = dict(row.context or {})
        finding = finding_by_id.get(int(ctx.get("finding_id") or 0))
        if finding is None:
            skipped += 1
            continue
        details = dict(getattr(finding, "details", None) or {})
        status = str(details.get("verification_status") or "").lower()
        if status not in {"candidate", "hypothesis"}:
            continue  # já resolvido pelo caminho determinístico
        target = str(getattr(finding, "url", "") or "").strip()
        if not target.startswith("http"):
            skipped += 1
            continue
        already = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.tool_name == tool[:120],
            ScanWorkItem.target == target[:500],
        ).first()
        if already:
            continue
        meta = {
            "source": "opportunity_drafter",
            "opportunity": {
                "rule_id": f"draft:{int(row.id)}",
                "note": "draft JEV calibrado (shadow→ativo)",
                "probability": float(row.probability or 0.0),
            },
            "verifies_finding_id": int(finding.id),
            "verifies_title": str(getattr(finding, "title", "") or "")[:120],
        }
        item = build_scan_work_item(
            derivation_kind="opportunity_draft",
            scan_job_id=job.id,
            phase_id="P09",
            target=target[:500],
            tool_name=tool[:120],
            profile=_tool_profile(tool)[:120],
            resource_class=resource_class_for_tool(tool),
            priority=90,
            status="queued",
            max_attempts=1,
            item_metadata=apply_phase_tool_metadata(meta, "P09", tool[:120], source="opportunity_drafter"),
            created_at=__import__("datetime").datetime.now(),
            updated_at=__import__("datetime").datetime.now(),
        )
        try:
            from sqlalchemy.exc import IntegrityError

            with db.begin_nested():
                db.add(item)
                db.flush()
            seeded += 1
        except IntegrityError:
            continue
    return {"activated": True, "seeded": seeded, "skipped": skipped, **gate}
