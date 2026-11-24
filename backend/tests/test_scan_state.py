"""M6 — escrita resiliente no state_data (retry em contenção de lock)."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from sqlalchemy.exc import OperationalError

from app.services.scan_state import (
    is_lock_contention_error,
    patch_scan_state_with_retry,
    run_with_lock_retry,
)


def _lock_error(msg: str = "LockNotAvailable: canceling statement due to lock timeout"):
    return OperationalError("UPDATE scan_jobs ...", {}, Exception(msg))


def test_is_lock_contention_error_detecta_variantes():
    assert is_lock_contention_error(_lock_error())
    assert is_lock_contention_error(_lock_error("DeadlockDetected: deadlock detected"))
    assert is_lock_contention_error(_lock_error("could not obtain lock on relation"))
    assert not is_lock_contention_error(_lock_error("duplicate key value violates unique constraint"))
    assert not is_lock_contention_error(ValueError("lock timeout"))  # não é OperationalError


def test_retry_refaz_operacao_ate_sucesso():
    db = MagicMock()
    chamadas = {"n": 0}

    def _op():
        chamadas["n"] += 1
        if chamadas["n"] < 3:
            raise _lock_error()
        return "ok"

    resultado = run_with_lock_retry(db, _op, attempts=4, sleeper=lambda _s: None)

    assert resultado == "ok"
    assert chamadas["n"] == 3
    assert db.rollback.call_count == 2  # rollback entre tentativas


def test_erro_nao_lock_sobe_imediatamente():
    db = MagicMock()

    def _op():
        raise OperationalError("INSERT ...", {}, Exception("duplicate key value"))

    with pytest.raises(OperationalError):
        run_with_lock_retry(db, _op, attempts=4, sleeper=lambda _s: None)
    db.rollback.assert_not_called()


def test_tentativas_esgotadas_propagam_ultimo_erro():
    db = MagicMock()

    def _op():
        raise _lock_error()

    with pytest.raises(OperationalError):
        run_with_lock_retry(db, _op, attempts=2, sleeper=lambda _s: None)


def test_patch_scan_state_mescla_sobre_estado_fresco():
    job = SimpleNamespace(id=5, state_data={"a": 1, "ledger": {"x": 1}})
    db = MagicMock()
    db.query.return_value.filter.return_value.populate_existing.return_value.with_for_update.return_value.first.return_value = job

    locked = patch_scan_state_with_retry(db, 5, {"b": 2}, attempts=1)

    assert locked is job
    assert job.state_data == {"a": 1, "b": 2, "ledger": {"x": 1}}
    db.flush.assert_called_once()


def test_patch_scan_state_scan_inexistente_retorna_none():
    db = MagicMock()
    db.query.return_value.filter.return_value.populate_existing.return_value.with_for_update.return_value.first.return_value = None

    assert patch_scan_state_with_retry(db, 999, {"b": 2}, attempts=1) is None


# ── M6 full: shards físicos do ledger de postprocessors ──────────────────────

def test_set_shard_insere_quando_inexistente():
    db = MagicMock()
    db.query.side_effect = lambda entity: MagicMock(
        **{"filter.return_value.first.return_value": None}
    )

    from app.services.scan_state import set_shard

    set_shard(db, 7, "postprocessor_ledger:zap:https://x", {"status": "running"})

    created = db.add.call_args.args[0]
    assert created.scan_job_id == 7
    assert created.shard_key == "postprocessor_ledger:zap:https://x"
    assert created.value == {"status": "running"}


def test_get_postprocessor_ledger_shard_sobrepoe_legado():
    from app.services import scan_state
    from app.services.scan_state import get_postprocessor_ledger

    db = MagicMock()
    # shard rows: (shard_key, value)
    shard_rows = [
        ("postprocessor_ledger:zap:https://a", {"status": "completed", "target": "https://a"}),
        ("postprocessor_ledger:zap:https://b", {"status": "running", "target": "https://b"}),
    ]
    db.query.return_value.filter.return_value.order_by.return_value.all.return_value = shard_rows

    legacy_state = {"postprocessor_ledger": {
        "zap:https://a": {"status": "running"},   # stale — shard vence
        "zap:https://old": {"status": "failed"},  # só no legado — preservado
    }}

    ledger = get_postprocessor_ledger(db, 7, legacy_state)

    assert ledger["zap:https://a"]["status"] == "completed"
    assert ledger["zap:https://b"]["status"] == "running"
    assert ledger["zap:https://old"]["status"] == "failed"


def test_put_postprocessor_status_grava_entrada_e_done_sem_lock_de_scan():
    from app.models.models import ScanJob, ScanStateShard
    from app.services import scan_state

    escritas = []
    db = MagicMock()

    def _query(entity):
        m = MagicMock()
        if entity is ScanJob.id:
            m.filter.return_value.first.return_value = (1,)  # scan existe
        elif entity is ScanStateShard.value:
            m.filter.return_value.first.return_value = None  # sem entrada anterior
        return m

    db.query.side_effect = _query

    original_set = scan_state.set_shard
    scan_state.set_shard = lambda _db, sid, key, value: escritas.append((key, value))
    try:
        entry = scan_state.put_postprocessor_status(
            db, 7, "zap", "https://a", "completed", item_id=42, done=True
        )
    finally:
        scan_state.set_shard = original_set

    assert dict(escritas)["postprocessor_ledger:zap:https://a"]["status"] == "completed"
    assert dict(escritas)["postprocessor_ledger:zap:https://a"]["item_id"] == 42
    assert "postprocessor_done:zap:https://a" in dict(escritas)
    assert entry["status"] == "completed"


def test_put_postprocessor_status_scan_inexistente_retorna_none():
    from app.services.scan_state import put_postprocessor_status

    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None

    assert put_postprocessor_status(db, 999, "zap", "https://a", "running") is None
