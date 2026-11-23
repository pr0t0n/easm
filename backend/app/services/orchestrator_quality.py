"""Quality Orchestrator — o FP-firewall executável + retroalimentação.

Fecha o loop de qualidade da plataforma:
  P1 evaluate_evidence_bar: a evidence_bar do pack vira EXECUTÁVEL — nenhum
    finding promove a confirmed sem evidência forte da sua família. Resultado
    gravado em bar_result (auditoria de cada decisão).
  P2 retrofeed_scan: precision por família alimenta os packs; FP events
    geram policy_proposals (mudança de policy é proposta — aprovada, nunca
    auto-escrita); packs fracos agendam deep-fetch H1.
  P3 JEV shadow: Noul 'evidence_bar_satisfied' arbitra borderline e Score
    'fp_likelihood' pontua na criação — só registram (shadow) até calibração.
  P4 calibrate_jev_thresholds: concordância jev×rule por question_id (coluna
    shadow) recomenda limiares; anti-regressão aplicada no beat.
"""
from __future__ import annotations

from typing import Any


# ─────────────────────────────────────────────────────────────
# P1 — evidence_bar executável
# ─────────────────────────────────────────────────────────────

def evaluate_evidence_bar(db: Any, family: str, dossier: dict[str, Any]) -> dict[str, Any]:
    """Avalia a evidence_bar do pack contra o dossiê. Retorna:
    {strong_met: [], weak_met: [], none: bool, satisfied: bool, bar: {...}}"""
    from app.services.operational_skills import get_operational_skill

    pack = get_operational_skill(db, family)
    bar = dict(pack.get("evidence_bar") or {})
    strong = [str(s) for s in list(bar.get("strong") or [])]
    weak = [str(w) for w in list(bar.get("weak") or [])]

    blob_parts: list[str] = []
    for art in list(dossier.get("evidence") or []):
        if isinstance(art, dict):
            blob_parts.append(str(art.get("diff_summary") or ""))
            blob_parts.append(str(art.get("workspace_ref") or ""))
    det = dict((dossier.get("finding") or {}).get("details") or {})
    for k in ("evidence", "poc_outcome", "stdout", "http_headers_raw", "response"):
        blob_parts.append(str(det.get(k) or ""))
    for art in list(dossier.get("evidence") or []):
        if isinstance(art, dict) and str(art.get("validation_status") or "") == "confirmed":
            blob_parts.append("confirmed_artifact")
    blob = " ".join(blob_parts).lower()

    def _hits(items: list[str]) -> list[str]:
        out = []
        for item in items:
            tokens = [t for t in item.lower().split() if len(t) >= 5][:4]
            if tokens and any(t in blob for t in tokens):
                out.append(item)
        return out

    strong_met = _hits(strong)
    weak_met = _hits(weak)
    has_confirmed_artifact = "confirmed_artifact" in blob
    satisfied = bool(strong_met) or has_confirmed_artifact
    return {
        "family": family,
        "strong_met": strong_met,
        "weak_met": weak_met,
        "has_confirmed_artifact": has_confirmed_artifact,
        "satisfied": satisfied,
        "policy": bar.get("policy") or "",
    }


def apply_bar_to_verdict(decision: dict[str, Any], bar_result: dict[str, Any]) -> dict[str, Any]:
    """FP-firewall: confirmed exige barra satisfeita. Sem evidência forte da
    família, rebaixa para hypothesis — com a razão registrada."""
    if str(decision.get("verdict") or "") == "confirmed" and not bar_result.get("satisfied"):
        return {
            **decision,
            "verdict": "hypothesis",
            "reason_code": "evidence_bar_not_met",
            "confidence": min(float(decision.get("confidence") or 0.5), 0.6),
        }
    return decision


# ─────────────────────────────────────────────────────────────
# P2 — retro-feed pós-scan
# ─────────────────────────────────────────────────────────────

def retrofeed_scan(db: Any, scan_id: int) -> dict[str, Any]:
    """Precision por família → packs; FP events → policy_proposals; fracos → deep-fetch."""
    from collections import defaultdict

    from app.models.models import FamilySkillPack, Finding, PolicyProposal

    findings = db.query(Finding).filter(Finding.scan_job_id == int(scan_id)).all()
    by_family: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    from app.services.vuln_family import classify_family
    for f in findings:
        _det = dict(f.details or {})
        fam = str(_det.get("vuln_family") or "").strip().lower() or classify_family(
            title=str(f.title or ""), tool=str(f.tool or "")
        )
        st = str(f.verification_status or "candidate").lower()
        by_family[fam][st] += 1
        # FP event: marcado como falso positivo após ter sido confirmed
        if st in {"refuted", "not_applicable"} and f.is_false_positive:
            by_family[fam]["fp_events"] += 1

    updated = []
    for fam, counts in by_family.items():
        confirmed = counts.get("confirmed", 0)
        refuted = counts.get("refuted", 0)
        fp_events = counts.get("fp_events", 0)
        validated = confirmed + refuted
        if validated < 2:
            continue
        precision = round(confirmed / validated, 3)
        pack = db.query(FamilySkillPack).filter(FamilySkillPack.family == fam).first()
        if pack is None:
            continue
        pack.outcomes_validated = int(pack.outcomes_validated or 0) + validated
        pack.fp_events = int(pack.fp_events or 0) + fp_events
        prior = float(pack.precision or 0.0)
        n = max(1, pack.outcomes_validated)
        pack.precision = round((prior * (n - validated) + precision * validated) / n, 3)
        updated.append({"family": fam, "precision": pack.precision, "fp_events": pack.fp_events})

        # pack fraco → proposta de aprofundamento (deep-fetch H1 / revisão)
        if pack.outcomes_validated >= 5 and pack.precision < 0.8 and pack.h1_depth == 0:
            exists = (
                db.query(PolicyProposal)
                .filter(PolicyProposal.family == fam, PolicyProposal.status == "pending",
                        PolicyProposal.kind == "deepen_pack")
                .first()
            )
            if not exists:
                db.add(PolicyProposal(
                    family=fam,
                    kind="deepen_pack",
                    current_value="",
                    proposed_value=f"deep-fetch H1 + revisão operacional (precision={pack.precision}, {pack.outcomes_validated} validados)",
                    reason=f"pack abaixo da precision mínima (0.8): FPs prováveis na família {fam}",
                    status="pending",
                ))
    db.flush()

    # agenda deep-fetch se houver propostas pendentes dessa natureza
    scheduled = 0
    try:
        pending = db.query(PolicyProposal).filter(
            PolicyProposal.kind == "deepen_pack", PolicyProposal.status == "pending",
        ).count()
        if pending:
            from app.workers.tasks import skill_packs_h1_deep_fetch
            skill_packs_h1_deep_fetch.apply_async(kwargs={"limit": 25}, queue="worker.unit.reporting")
            scheduled = 1
    except Exception:
        pass
    return {"families_updated": len(updated), "packs": updated, "deep_fetch_scheduled": scheduled}


# ─────────────────────────────────────────────────────────────
# P4 — calibração de limiares JEV (anti-regressão)
# ─────────────────────────────────────────────────────────────

def calibrate_jev_thresholds(db: Any, *, min_samples: int = 20) -> dict[str, Any]:
    """Concordância jev × rule (coluna shadow) por question_id → limiar recomendado.
    Anti-regressão: limiar só sobe/desce em passos de 0.05 e nunca abaixo de 0.3."""
    from app.models.models import JevDecision, JevQuestionCalibration

    rows = (
        db.query(JevDecision.question_id, JevDecision.shadow, JevDecision.source)
        .filter(JevDecision.shadow.isnot(None))
        .order_by(JevDecision.id.asc())
        .limit(5000)
        .all()
    )
    by_qid: dict[str, dict[str, Any]] = {}
    for qid, shadow, source in rows:
        sh = dict(shadow or {})
        jev = sh.get("jev")
        rule = sh.get("rule")
        if not isinstance(jev, dict) or not isinstance(rule, dict):
            continue
        agg = by_qid.setdefault(qid, {"agree": 0, "n": 0, "below": 0})
        agg["n"] += 1
        if jev.get("value") == rule.get("value"):
            agg["agree"] += 1
        if source == "rule":
            agg["below"] += 1

    out = {}
    for qid, agg in by_qid.items():
        if agg["n"] < min_samples:
            continue
        concordance = round(agg["agree"] / agg["n"], 3)
        row = db.query(JevQuestionCalibration).filter(JevQuestionCalibration.question_id == qid).first()
        current = float(row.recommended_threshold) if row else 0.6
        recommended = current
        if concordance >= 0.85 and agg["below"] / agg["n"] > 0.5:
            recommended = max(0.3, round(current - 0.05, 2))   # JEV acerta e é rejeitado → limiar desce
        elif concordance < 0.6:
            recommended = min(0.95, round(current + 0.05, 2))  # discordância → limiar sobe
        if row is None:
            row = JevQuestionCalibration(question_id=qid, recommended_threshold=recommended)
            db.add(row)
        else:
            row.recommended_threshold = recommended
        row.concordance = concordance
        row.samples = agg["n"]
        from datetime import datetime
        row.updated_at = datetime.now()
        out[qid] = {"concordance": concordance, "threshold": recommended, "samples": agg["n"]}
    db.flush()
    return out
