"""Resolução da engine de decisão do scan.

O pipeline faseado P01–P22 não existe mais: scans web rodam SEMPRE no motor
"exploration" (o grafo dirige: goals → intents → facts). "operator" só
permanece para o fluxo BAS interno (execution_plan == "internal_then_external"),
que executa work items do agente — não fases P.
"""
from __future__ import annotations

from types import SimpleNamespace

from app.workers.tasks import _resolve_scan_engine


def test_default_is_exploration():
    assert _resolve_scan_engine(SimpleNamespace(state_data={})) == "exploration"


def test_missing_state_data_is_exploration():
    assert _resolve_scan_engine(SimpleNamespace(state_data=None)) == "exploration"


def test_legacy_engine_override_is_ignored():
    # state_data["scan_engine"] legado não reabilita o pipeline faseado.
    job = SimpleNamespace(state_data={"scan_engine": "langgraph"})
    assert _resolve_scan_engine(job) == "exploration"
    job = SimpleNamespace(state_data={"scan_engine": "operator"})
    assert _resolve_scan_engine(job) == "exploration"


def test_internal_bas_plan_stays_operator():
    job = SimpleNamespace(state_data={"execution_plan": "internal_then_external"})
    assert _resolve_scan_engine(job) == "operator"


def test_external_only_plan_is_exploration():
    job = SimpleNamespace(state_data={"execution_plan": "external_only"})
    assert _resolve_scan_engine(job) == "exploration"
