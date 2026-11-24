"""M5 — checkpoints de processador nunca terminam em "pending".

Scan #17: bola-bfla ficou pending×7 (scan external, pré-condição internal).
O quality gate resolve pendências em blocked_* com razão + ação explícita.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

from app.services.execution_context_service import (
    block_processor_checkpoint,
    resolve_stale_pending_processor_checkpoints,
)
from app.services.scan_quality import _processor_block_details


def test_block_processor_checkpoint_registra_razao_e_acao():
    db = MagicMock()
    checkpoint = SimpleNamespace(
        status="pending",
        updated_at=None,
        checkpoint_metadata={"result": {"ran": False}},
    )

    block_processor_checkpoint(
        db, checkpoint, reason="blocked_missing_auth", operator_action="fornecer par A/B"
    )

    assert checkpoint.status == "blocked_missing_auth"
    meta = checkpoint.checkpoint_metadata
    assert meta["blocked_reason"] == "blocked_missing_auth"
    assert meta["operator_action"] == "fornecer par A/B"
    assert meta["result"] == {"ran": False}  # preserva metadata anterior
    db.add.assert_called_once_with(checkpoint)


def test_resolve_stale_pending_converte_com_razao_por_processador():
    bola = SimpleNamespace(
        processor_name="bola-bfla", status="pending", checkpoint_metadata={}, updated_at=None
    )
    smuggling = SimpleNamespace(
        processor_name="smuggling-probe", status="pending", checkpoint_metadata={}, updated_at=None
    )
    desconhecido = SimpleNamespace(
        processor_name="x-custom", status="pending", checkpoint_metadata={}, updated_at=None
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.order_by.return_value.all.return_value = [
        bola, smuggling, desconhecido,
    ]

    resolved = resolve_stale_pending_processor_checkpoints(db, SimpleNamespace(id=17))

    assert bola.status == "blocked_missing_auth"
    assert "identidades" in bola.checkpoint_metadata["operator_action"]
    assert smuggling.status == "blocked_no_surface"
    assert desconhecido.status == "blocked_precondition_absent"
    assert [r["processor"] for r in resolved] == ["bola-bfla", "smuggling-probe", "x-custom"]


def test_processor_block_details_expoe_familia_e_acao():
    row = SimpleNamespace(
        processor_name="bola-bfla",
        status="blocked_missing_auth",
        checkpoint_metadata={
            "blocked_reason": "blocked_missing_auth",
            "operator_action": "fornecer par A/B",
        },
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.order_by.return_value.limit.return_value.all.return_value = [row]

    details = _processor_block_details(db, SimpleNamespace(id=17))

    assert details == [{
        "processor": "bola-bfla",
        "family": "bola_bfla",
        "status": "blocked_missing_auth",
        "reason": "blocked_missing_auth",
        "operator_action": "fornecer par A/B",
    }]
