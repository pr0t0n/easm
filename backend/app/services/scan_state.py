"""scan_state.py — M6: escrita resiliente no state_data do scan.

Incidente real (scan #17): updates longos em ``scan_jobs.state_data``
(~665 KB) perdiam commits por lock timeout/deadlock — o pós-processamento T1
das sondas RAW foi engolido e precisou de replay manual.

Estratégia entregue aqui (núcleo do M6):

1. ``run_with_lock_retry`` — wrapper que detecta falhas de lock
   (LockNotAvailable / deadlock / serialization) e refaz a operação inteira
   com backoff exponencial. A operação DEVE ser idempotente e re-ler o estado
   fresco a cada tentativa (o wrapper faz rollback entre tentativas).
2. ``patch_scan_state_with_retry`` — read-merge-write de chaves de topo do
   state_data sob ``SELECT ... FOR UPDATE`` com retry: a merge acontece sempre
   sobre o estado FRESCO da linha locada, então writers concorrentes nunca se
   sobrescrevem e timeouts viram nova tentativa em vez de update perdido.

Sharding físico do JSONB (tabela por domínio) fica como evolução futura: os
leitores do state_data estão espalhados (ledger de postprocessors é lido em
8+ pontos) e dividir a fonte de verdade sem migrar todos os leitores cria
divergência silenciosa — pior que o problema original.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable, TypeVar

from sqlalchemy.exc import DBAPIError, OperationalError

logger = logging.getLogger(__name__)

T = TypeVar("T")

_LOCK_ERROR_TOKENS = (
    "locknotavailable",
    "lock not available",
    "deadlockdetected",
    "deadlock detected",
    "serializationfailure",
    "could not obtain lock",
    "canceling statement due to lock timeout",
    "lock timeout",
)


def is_lock_contention_error(exc: BaseException) -> bool:
    """True se o erro é contenção de lock transitória (vale retry).

    Restrito a erros de banco (SQLAlchemy DBError e subclasses, incl.
    OperationalError/DBAPIError): uma mensagem "lock timeout" vinda de outra
    camada (ex.: ValueError de aplicação) não é evidência de contenção no BD.
    """
    if not isinstance(exc, (DBAPIError, OperationalError)):
        return False
    text = f"{type(exc).__name__} {exc}".lower()
    return any(token in text for token in _LOCK_ERROR_TOKENS)


def run_with_lock_retry(
    db,
    operation: Callable[[], T],
    *,
    attempts: int = 4,
    base_backoff_seconds: float = 0.25,
    sleeper: Callable[[float], None] = time.sleep,
) -> T:
    """Executa ``operation`` com retry em contenção de lock.

    Entre tentativas faz rollback da sessão (libera locks parciais) e aguarda
    backoff exponencial (0.25s, 0.5s, 1s...). Erros que não são de lock sobem
    imediatamente.
    """
    last_exc: BaseException | None = None
    for attempt in range(max(1, int(attempts))):
        try:
            return operation()
        except OperationalError as exc:
            if not is_lock_contention_error(exc):
                raise
            last_exc = exc
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
            backoff = float(base_backoff_seconds) * (2 ** attempt)
            logger.warning(
                "lock_contention_retry attempt=%d/%d backoff=%.2fs error=%s",
                attempt + 1,
                attempts,
                backoff,
                str(exc)[:200],
            )
            sleeper(backoff)
    assert last_exc is not None
    raise last_exc


def patch_scan_state_with_retry(
    db,
    scan_id: int,
    patch: dict[str, Any],
    *,
    attempts: int = 4,
) -> Any:
    """Mescla ``patch`` nas chaves de topo do state_data com lock + retry.

    Retorna a linha ScanJob locada (ou None se o scan não existe). A linha
    permanece locada na transação do caller — o commit é responsabilidade dele.
    """
    from app.models.models import ScanJob

    def _op():
        locked_job = (
            db.query(ScanJob)
            .filter(ScanJob.id == int(scan_id))
            .populate_existing()
            .with_for_update()
            .first()
        )
        if locked_job is None:
            return None
        current = dict(locked_job.state_data or {})
        current.update(dict(patch or {}))
        locked_job.state_data = current
        try:
            from sqlalchemy.orm.attributes import flag_modified

            flag_modified(locked_job, "state_data")
        except Exception:  # noqa: BLE001 — fakes de teste não são instrumentados
            pass
        db.flush()
        return locked_job

    return run_with_lock_retry(db, _op, attempts=attempts)


# ─────────────────────────────────────────────────────────────────────────────
# M6 full — shards físicos para chaves quentes (ledger de postprocessors)
# ─────────────────────────────────────────────────────────────────────────────
# O ledger de postprocessors era lido/escrito dentro do state_data (~665 KB)
# sob lock da linha scan_jobs em CADA flip de status — a causa dos lock
# timeouts do scan #17. Agora cada entrada é uma linha em scan_state_shards:
# upsert atômico sem tocar a hot row. Leitores usam get_postprocessor_ledger,
# que sobrepõe os shards ao ledger legado do state_data (shard vence), então
# scans antigos continuam legíveis sem backfill.
POSTPROCESSOR_LEDGER_PREFIX = "postprocessor_ledger:"
POSTPROCESSOR_DONE_PREFIX = "postprocessor_done:"


def set_shard(db, scan_id: int, key: str, value: Any) -> None:
    """Upsert de uma chave de estado quente (uma linha por chave)."""
    from datetime import datetime as _dt

    from app.models.models import ScanStateShard

    def _op():
        existing = (
            db.query(ScanStateShard)
            .filter(
                ScanStateShard.scan_job_id == int(scan_id),
                ScanStateShard.shard_key == str(key)[:240],
            )
            .first()
        )
        if existing is None:
            existing = ScanStateShard(scan_job_id=int(scan_id), shard_key=str(key)[:240])
        existing.value = value if isinstance(value, (dict, list)) else {"value": value}
        existing.updated_at = _dt.now()
        db.add(existing)
        db.flush()

    run_with_lock_retry(db, _op)


def get_shard(db, scan_id: int, key: str, default: Any = None) -> Any:
    from app.models.models import ScanStateShard

    row = (
        db.query(ScanStateShard.value)
        .filter(
            ScanStateShard.scan_job_id == int(scan_id),
            ScanStateShard.shard_key == str(key)[:240],
        )
        .first()
    )
    if row is None:
        return default
    value = row[0]
    if isinstance(value, dict) and set(value.keys()) == {"value"}:
        return value["value"]
    return value


def get_shards_with_prefix(db, scan_id: int, prefix: str) -> dict[str, Any]:
    """Todas as chaves com o prefixo, como {sufixo: valor}."""
    from app.models.models import ScanStateShard

    rows = (
        db.query(ScanStateShard.shard_key, ScanStateShard.value)
        .filter(
            ScanStateShard.scan_job_id == int(scan_id),
            ScanStateShard.shard_key.like(f"{prefix}%"),
        )
        .order_by(ScanStateShard.shard_key.asc())
        .all()
    )
    return {str(key)[len(prefix):]: value for key, value in rows}


def get_postprocessor_ledger(db, scan_id: int, state: dict[str, Any] | None = None) -> dict[str, Any]:
    """Ledger completo: legado do state_data coberto pelos shards (shard vence)."""
    ledger: dict[str, Any] = {}
    if state is None:
        try:
            from app.models.models import ScanJob

            row = db.query(ScanJob.state_data).filter(ScanJob.id == int(scan_id)).first()
            state = dict(row[0] or {}) if row else {}
        except Exception:  # noqa: BLE001
            state = {}
    legacy = dict((state or {}).get("postprocessor_ledger") or {})
    ledger.update(legacy)
    for suffix, value in get_shards_with_prefix(db, scan_id, POSTPROCESSOR_LEDGER_PREFIX).items():
        ledger[suffix] = value
    return ledger


def is_postprocessor_done(
    db, scan_id: int, kind: str, target: str, state: dict[str, Any] | None = None
) -> bool:
    key = f"{kind}:{target}"
    if get_shard(db, scan_id, f"{POSTPROCESSOR_DONE_PREFIX}{key}", None):
        return True
    if state is None:
        try:
            from app.models.models import ScanJob

            row = db.query(ScanJob.state_data).filter(ScanJob.id == int(scan_id)).first()
            state = dict(row[0] or {}) if row else {}
        except Exception:  # noqa: BLE001
            state = {}
    return bool((state or {}).get(f"{POSTPROCESSOR_DONE_PREFIX}{key}"))


def put_postprocessor_status(
    db,
    scan_id: int,
    kind: str,
    target: str,
    status: str,
    *,
    item_id: int | None = None,
    error: str = "",
    done: bool = False,
) -> dict[str, Any] | None:
    """Escreve o status do postprocessor SEM tocar a linha scan_jobs.

    Substitui o read-modify-write do state_data: a entrada é um shard
    independente. Retorna a entrada gravada, ou None se o scan não existe.
    """
    from datetime import datetime as _dt

    from app.models.models import ScanJob

    exists = db.query(ScanJob.id).filter(ScanJob.id == int(scan_id)).first()
    if not exists:
        return None
    key = f"{kind}:{target}"
    previous = get_shard(db, scan_id, f"{POSTPROCESSOR_LEDGER_PREFIX}{key}", None)
    entry = {
        **dict(previous or {}),
        "kind": str(kind),
        "target": str(target),
        "item_id": int(item_id) if item_id is not None else (previous or {}).get("item_id"),
        "status": str(status),
        "error": str(error or "")[:500] or None,
        "updated_at": _dt.now().isoformat(),
    }
    set_shard(db, scan_id, f"{POSTPROCESSOR_LEDGER_PREFIX}{key}", entry)
    if done:
        set_shard(db, scan_id, f"{POSTPROCESSOR_DONE_PREFIX}{key}", {"done": True})
    return entry


def delete_shard(db, scan_id: int, key: str) -> bool:
    from app.models.models import ScanStateShard

    deleted = (
        db.query(ScanStateShard)
        .filter(
            ScanStateShard.scan_job_id == int(scan_id),
            ScanStateShard.shard_key == str(key)[:240],
        )
        .delete()
    )
    db.flush()
    return bool(deleted)
