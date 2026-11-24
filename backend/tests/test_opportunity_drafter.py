"""M7 — LLM drafter shadow: rascunha validação para candidates, nunca age."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from app.services.opportunity_drafter import (
    _validation_options,
    draft_validation_for_candidates,
    measure_drafter_concordance,
)


def _finding(fid, status, family="xss", fp=False):
    return SimpleNamespace(
        id=fid,
        is_false_positive=fp,
        title=f"Finding {fid}",
        severity="medium",
        details={"verification_status": status, "vuln_family": family, "evidence": "payload refletido"},
    )


def _db_with(findings, draft_ctxs=(), jev_rows=(), calibration=None):
    from app.models.models import Finding, JevDecision, JevQuestionCalibration

    db = MagicMock()

    def _query(entity):
        m = MagicMock()
        if entity is Finding:
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = findings
            m.filter.return_value.all.return_value = findings
        elif entity is JevDecision.context:
            m.filter.return_value.all.return_value = [(c,) for c in draft_ctxs]
        elif entity is JevDecision:
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = list(jev_rows)
        elif entity is JevQuestionCalibration:
            m.filter.return_value.first.return_value = calibration
        return m

    db.query.side_effect = _query
    return db


def test_draft_so_para_candidate_sem_rascunho(monkeypatch):
    chamadas = []
    monkeypatch.setattr(
        "app.services.decision_port.decide",
        lambda **kw: chamadas.append(kw) or {"value": "dalfox", "probability": 0.9, "source": "jev"},
    )
    findings = [
        _finding(1, "candidate"),           # rascunha
        _finding(2, "candidate"),           # já tem rascunho → skip
        _finding(3, "confirmed"),           # veredito final → skip
        _finding(4, "hypothesis", fp=True), # FP → skip
    ]
    db = _db_with(findings, draft_ctxs=[{"finding_id": 2}])

    out = draft_validation_for_candidates(db, SimpleNamespace(id=17))

    assert out == {"drafted": 1, "skipped": 0}
    assert len(chamadas) == 1
    assert chamadas[0]["question_id"] == "candidate_validation_draft"
    assert chamadas[0]["context"]["finding_id"] == 1
    assert chamadas[0]["context"]["shadow"] is True
    # opções fechadas incluem saídas honestas
    assert "manual_review" in chamadas[0]["options"]
    assert "sem_validador_aplicavel" in chamadas[0]["options"]


def test_draft_descarta_resposta_rule(monkeypatch):
    monkeypatch.setattr(
        "app.services.decision_port.decide",
        lambda **kw: {"value": "manual_review", "probability": 0.0, "source": "rule"},
    )
    db = _db_with([_finding(1, "candidate")])

    out = draft_validation_for_candidates(db, SimpleNamespace(id=17))

    assert out == {"drafted": 0, "skipped": 1}


def test_concordancia_compara_rascunho_com_veredito_final():
    jev_rows = [
        # confirmado + rascunho apontou validator → concorda
        SimpleNamespace(context={"finding_id": 1}, answer={"value": "dalfox"}),
        # refutado + rascunho disse sem validador → concorda
        SimpleNamespace(context={"finding_id": 2}, answer={"value": "sem_validador_aplicavel"}),
        # confirmado + rascunho disse manual_review → discorda
        SimpleNamespace(context={"finding_id": 3}, answer={"value": "manual_review"}),
        # candidate ainda → não é amostra
        SimpleNamespace(context={"finding_id": 4}, answer={"value": "dalfox"}),
    ]
    calibration = SimpleNamespace(question_id="candidate_validation_draft", samples=0, concordance=0.0)
    findings = [
        _finding(1, "confirmed"),
        _finding(2, "refuted"),
        _finding(3, "confirmed"),
        _finding(4, "candidate"),
    ]
    db = _db_with(findings, jev_rows=jev_rows, calibration=calibration)

    out = measure_drafter_concordance(db, SimpleNamespace(id=17))

    assert out["samples"] == 3
    assert out["concordance"] == round(2 / 3, 4)
    assert out["activation_ready"] is False  # amostras < 20
    assert calibration.samples == 3
    db.add.assert_called_with(calibration)


def test_validation_options_vem_do_pack(monkeypatch):
    monkeypatch.setattr(
        "app.services.operational_skills.get_operational_skill",
        lambda _db, _fam: {"validators": [
            {"stage": 1, "tool": "nuclei-xss"},
            {"stage": 2, "tool": "dalfox"},
        ]},
    )

    assert _validation_options("xss") == ["nuclei-xss", "dalfox", "manual_review", "sem_validador_aplicavel"]


# ── Ativação calibrada (shadow → ativo) ──────────────────────────────────────

def test_ativacao_bloqueada_abaixo_do_gate():
    from app.models.models import JevQuestionCalibration
    from app.services.opportunity_drafter import seed_drafted_work_items

    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = SimpleNamespace(
        concordance=0.6, samples=50
    )

    out = seed_drafted_work_items(db, SimpleNamespace(id=17))

    assert out["activated"] is False
    assert out["seeded"] == 0
    assert out["ready"] is False
    db.add.assert_not_called()


def test_ativacao_emite_work_item_quando_calibrada(monkeypatch):
    from contextlib import nullcontext

    from app.models.models import Finding, JevDecision, JevQuestionCalibration, ScanWorkItem
    from app.services.opportunity_drafter import seed_drafted_work_items

    calibration = SimpleNamespace(concordance=0.9, samples=25)
    jev_row = SimpleNamespace(
        id=55,
        answer={"value": "nuclei-xss"},
        probability=0.92,
        threshold=0.6,
        context={"finding_id": 7},
    )
    finding = SimpleNamespace(
        id=7,
        title="XSS refletido em /search",
        url="https://alvo.example.com/search?q=x",
        details={"verification_status": "candidate"},
    )

    def _query(entity):
        m = MagicMock()
        if entity is JevQuestionCalibration:
            m.filter.return_value.first.return_value = calibration
        elif entity is JevDecision:
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = [jev_row]
        elif entity is Finding:
            m.filter.return_value.all.return_value = [finding]
        elif entity is ScanWorkItem.id:
            m.filter.return_value.first.return_value = None  # sem duplicata na fila
        return m

    db = MagicMock()
    db.query.side_effect = _query
    db.begin_nested.return_value = nullcontext()
    monkeypatch.setattr("app.services.scan_work_queue._tool_profile", lambda tool: "nuclei_xss")

    out = seed_drafted_work_items(db, SimpleNamespace(id=17))

    assert out["activated"] is True
    assert out["seeded"] == 1
    created = db.add.call_args.args[0]
    assert created.tool_name == "nuclei-xss"
    assert created.item_metadata["opportunity"]["rule_id"] == "draft:55"
    assert created.item_metadata["verifies_finding_id"] == 7


def test_ativacao_ignora_draft_nao_executavel(monkeypatch):
    from app.models.models import Finding, JevDecision, JevQuestionCalibration
    from app.services.opportunity_drafter import seed_drafted_work_items

    calibration = SimpleNamespace(concordance=0.95, samples=30)
    jev_row = SimpleNamespace(
        id=56,
        answer={"value": "manual_review"},   # não-executável
        probability=0.95,
        threshold=0.6,
        context={"finding_id": 7},
    )
    finding = SimpleNamespace(id=7, title="x", url="https://a.example.com/", details={"verification_status": "candidate"})

    def _query(entity):
        m = MagicMock()
        if entity is JevQuestionCalibration:
            m.filter.return_value.first.return_value = calibration
        elif entity is JevDecision:
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = [jev_row]
        elif entity is Finding:
            m.filter.return_value.all.return_value = [finding]
        return m

    db = MagicMock()
    db.query.side_effect = _query

    out = seed_drafted_work_items(db, SimpleNamespace(id=17))

    assert out["activated"] is True
    assert out["seeded"] == 0
    assert out["skipped"] == 1
    db.add.assert_not_called()
