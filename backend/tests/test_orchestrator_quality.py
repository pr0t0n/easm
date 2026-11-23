"""Testes do Quality Orchestrator (P1 barra executável, P2 retro-feed, P4 calibração)."""
from __future__ import annotations

from unittest.mock import MagicMock


def _db_no_pack():
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None
    return db


def test_bar_downgrades_confirmed_without_strong_evidence():
    from app.services.orchestrator_quality import apply_bar_to_verdict

    decision = {"verdict": "confirmed", "reason_code": "positive_reproduction", "confidence": 0.9}
    bar = {"satisfied": False, "strong_met": [], "weak_met": ["delta de tamanho isolado"]}
    out = apply_bar_to_verdict(decision, bar)
    assert out["verdict"] == "hypothesis"
    assert out["reason_code"] == "evidence_bar_not_met"


def test_bar_keeps_confirmed_with_strong_evidence():
    from app.services.orchestrator_quality import apply_bar_to_verdict

    decision = {"verdict": "confirmed", "reason_code": "x", "confidence": 0.9}
    bar = {"satisfied": True, "strong_met": ["registros na resposta"], "weak_met": []}
    out = apply_bar_to_verdict(decision, bar)
    assert out["verdict"] == "confirmed"


def test_evaluate_bar_hits_strong_keywords():
    from app.services.orchestrator_quality import evaluate_evidence_bar

    db = _db_no_pack()
    dossier = {
        "finding": {"details": {"vuln_family": "nosql_injection"}},
        "evidence": [
            {"validation_status": "confirmed", "diff_summary": "resposta com REGISTROS json campos dados"},
        ],
    }
    res = evaluate_evidence_bar(db, "nosql_injection", dossier)
    assert res["satisfied"] is True


def test_evaluate_bar_unsatisfied_on_weak_only():
    from app.services.orchestrator_quality import evaluate_evidence_bar

    db = _db_no_pack()
    dossier = {
        "finding": {"details": {}},
        "evidence": [{"validation_status": "candidate", "diff_summary": "apenas delta de tamanho isolado"}],
    }
    res = evaluate_evidence_bar(db, "nosql_injection", dossier)
    assert res["satisfied"] is False


def test_calibration_lowers_threshold_on_high_concordance():
    from app.services.orchestrator_quality import calibrate_jev_thresholds

    db = MagicMock()
    shadow = {"jev": {"value": 6}, "rule": {"value": 6}}
    rows = [("wire_validation_priority", shadow, "rule")] * 30  # concordância 1.0, 100% fallback
    db.query.return_value.filter.return_value.order_by.return_value.limit.return_value.all.return_value = rows
    calib_row = MagicMock(recommended_threshold=0.6, concordance=0.0, samples=0)
    db.query.return_value.filter.return_value.first.return_value = calib_row

    out = calibrate_jev_thresholds(db, min_samples=20)
    assert "wire_validation_priority" in out
    assert out["wire_validation_priority"]["threshold"] == 0.55  # desceu 0.05
    assert calib_row.recommended_threshold == 0.55


def test_calibration_raises_threshold_on_low_concordance():
    from app.services.orchestrator_quality import calibrate_jev_thresholds

    db = MagicMock()
    rows = [("q", {"jev": {"value": 9}, "rule": {"value": 2}}, "jev")] * 30  # discordância total
    db.query.return_value.filter.return_value.order_by.return_value.limit.return_value.all.return_value = rows
    calib_row = MagicMock(recommended_threshold=0.6, concordance=0.0, samples=0)
    db.query.return_value.filter.return_value.first.return_value = calib_row

    out = calibrate_jev_thresholds(db, min_samples=20)
    assert out["q"]["threshold"] == 0.65  # subiu 0.05


def test_calibration_never_below_floor():
    from app.services.orchestrator_quality import calibrate_jev_thresholds

    db = MagicMock()
    shadow = {"jev": {"value": 6}, "rule": {"value": 6}}
    rows = [("q", shadow, "rule")] * 30
    db.query.return_value.filter.return_value.order_by.return_value.limit.return_value.all.return_value = rows
    calib_row = MagicMock(recommended_threshold=0.3, concordance=0.0, samples=0)  # já no piso
    db.query.return_value.filter.return_value.first.return_value = calib_row

    calibrate_jev_thresholds(db, min_samples=20)
    assert calib_row.recommended_threshold == 0.3  # nunca abaixo de 0.3
