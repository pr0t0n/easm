"""admission.py — controle de admissão de intents do grafo de exploração.

Toda intenção (do planner LLM ou do materializador determinístico) passa por
aqui antes de virar ``ScanIntent``. É o equivalente mecânico ao "dedupe +
verifier gate" do ARTEX: o planner propõe, a admissão decide.

Regras (todas mecânicas, nenhuma decisão delegada ao LLM):
- H2  mesma assinatura ``open``/``running``      → rejeita (``duplicate_open``)
- H3  mesma assinatura ``done``                  → só admite com delta de mecanismo
- H4  mesma assinatura ``exhausted``             → 1 continue; ``blocked`` → ≤2 retries
- Loop mesma assinatura ≥ MAX_SAME_SIGNATURE      → rejeita permanente (``loop_detected``)
- Dedup semântico (embedding 384-dim, cosine ≥ SEMANTIC_DUP_THRESHOLD sobre o
  resumo de intents recentes da mesma família) — degrada graciosamente para o
  dedup por assinatura quando o fastembed não está disponível.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
from typing import Any

from app.models.models import ScanIntent

logger = logging.getLogger(__name__)

MAX_CONTINUE = 1
MAX_RETRY = 2
MAX_SAME_SIGNATURE = 3
SEMANTIC_DUP_THRESHOLD = 0.92
SEMANTIC_WINDOW = 50


def normalize_surface(surface: dict | None) -> dict[str, Any]:
    """Forma canônica da superfície-alvo de um intent."""
    data = dict(surface or {})
    url = str(data.get("url") or "").split("#", 1)[0].rstrip("/").lower()
    method = str(data.get("method") or "GET").upper()
    param = str(data.get("param") or data.get("parameter") or "").strip().lower()
    out: dict[str, Any] = {}
    if url:
        out["url"] = url
    if method:
        out["method"] = method
    if param:
        out["param"] = param
    for key in ("context", "auth"):
        if data.get(key):
            out[key] = str(data[key])[:120]
    return out


def intent_signature(family_id: str | None, surface: dict | None) -> str:
    """Assinatura estável: normalize(family_id, surface, method, param)."""
    canonical = {
        "family": str(family_id or "").strip().lower(),
        "surface": normalize_surface(surface),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()


def mechanism_key(family_id: str | None, surface: dict | None, mechanism: str | None = None) -> str:
    """Chave do mecanismo/técnica usada — done só reabre com delta aqui."""
    norm = normalize_surface(surface)
    base_url = str(norm.get("url") or "").split("?", 1)[0]
    mech = str(mechanism or "").strip().lower()
    blob = json.dumps(
        {"family": str(family_id or "").lower(), "base": base_url, "mechanism": mech},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _semantic_duplicate(db, scan_job_id: int, family_id: str | None, summary: str) -> bool:
    """Dedup por embedding — falha graciosa (retorna False) se indisponível."""
    try:
        from app.services.embedding_service import embed_text, is_available
    except Exception:
        return False
    try:
        if not is_available():
            return False
        vector = embed_text(summary)
        if not vector:
            return False
        rows = (
            db.query(ScanIntent)
            .filter(
                ScanIntent.scan_job_id == int(scan_job_id),
                ScanIntent.family_id == (str(family_id)[:60] if family_id else None),
            )
            .order_by(ScanIntent.created_at.desc())
            .limit(SEMANTIC_WINDOW)
            .all()
        )
        for row in rows:
            other = embed_text(str(row.summary or ""))
            if other and _cosine(vector, other) >= SEMANTIC_DUP_THRESHOLD:
                return True
    except Exception:  # noqa: BLE001 — dedup semântico nunca derruba a admissão
        logger.debug("semantic dedup unavailable", exc_info=True)
    return False


def _canonical_family_ids() -> set[str]:
    """Famílias válidas conhecidas — fail-open se o catálogo não importar."""
    try:
        from app.services.test_families import CANONICAL_FAMILY_IDS

        return {str(f).lower() for f in CANONICAL_FAMILY_IDS}
    except Exception:  # noqa: BLE001
        return set()


def admit_intents(
    db,
    scan_job_id: int,
    intents: list[dict[str, Any]],
    *,
    owner: str = "planner",
    planner_round: int | None = None,
    max_admit: int | None = None,
) -> tuple[list[ScanIntent], list[dict[str, Any]]]:
    """Filtra e persiste intents. Retorna (admitidos, rejeitados com razão)."""
    admitted: list[ScanIntent] = []
    rejected: list[dict[str, Any]] = []
    seen_in_batch: set[str] = set()

    for raw in intents:
        if max_admit is not None and len(admitted) >= int(max_admit):
            rejected.append({"summary": str(raw.get("summary") or "")[:200], "reason": "round_quota"})
            continue

        family_id = str(raw.get("family_id") or "").strip().lower() or None
        surface = normalize_surface(raw.get("surface") or {})
        signature = intent_signature(family_id, surface)
        mech_key = mechanism_key(family_id, surface, raw.get("mechanism"))
        summary = str(raw.get("summary") or "").strip()[:2000]
        if not summary:
            rejected.append({"summary": "", "reason": "empty_summary"})
            continue

        canonical = _canonical_family_ids()
        if family_id and canonical and family_id not in canonical:
            rejected.append({"summary": summary[:200], "reason": "invalid_family"})
            continue

        if signature in seen_in_batch:
            rejected.append({"summary": summary[:200], "reason": "duplicate_in_batch"})
            continue
        seen_in_batch.add(signature)

        same_signature = (
            db.query(ScanIntent)
            .filter(ScanIntent.scan_job_id == int(scan_job_id), ScanIntent.signature == signature)
            .order_by(ScanIntent.created_at.desc())
            .all()
        )

        if len(same_signature) >= MAX_SAME_SIGNATURE:
            rejected.append({"summary": summary[:200], "reason": "loop_detected"})
            continue

        active = [row for row in same_signature if row.state in {"open", "running", "paused"}]
        if active:
            rejected.append({"summary": summary[:200], "reason": "duplicate_open"})
            continue

        done = [row for row in same_signature if row.state == "done"]
        if done and all(row.mechanism_key == mech_key for row in done):
            rejected.append({"summary": summary[:200], "reason": "duplicate_done_same_mechanism"})
            continue

        continue_count = 0
        retry_count = 0
        exhausted = [row for row in same_signature if row.state == "exhausted"]
        if exhausted:
            latest = exhausted[0]
            if int(latest.continue_count or 0) >= MAX_CONTINUE:
                rejected.append({"summary": summary[:200], "reason": "continue_quota_exhausted"})
                continue
            continue_count = int(latest.continue_count or 0) + 1

        blocked = [row for row in same_signature if row.state == "blocked"]
        if blocked:
            total_retries = sum(int(row.retry_count or 0) for row in blocked)
            if total_retries >= MAX_RETRY:
                rejected.append({"summary": summary[:200], "reason": "retry_quota_exhausted"})
                continue
            retry_count = total_retries + 1

        if _semantic_duplicate(db, scan_job_id, family_id, summary):
            rejected.append({"summary": summary[:200], "reason": "semantic_duplicate"})
            continue

        intent = ScanIntent(
            scan_job_id=int(scan_job_id),
            goal_id=(int(raw["goal_id"]) if raw.get("goal_id") else None),
            summary=summary,
            family_id=family_id,
            surface=surface,
            asset_ids=list(raw.get("asset_ids") or []),
            parent_ids=list(raw.get("parent_ids") or []),
            state="open",
            owner=str(owner or "planner")[:60],
            signature=signature,
            mechanism_key=mech_key,
            continue_count=continue_count,
            retry_count=retry_count,
            planner_round=(int(planner_round) if planner_round is not None else None),
            fact_ids=list(raw.get("fact_ids") or []),
        )
        metadata = raw.get("metadata")
        if isinstance(metadata, dict):
            intent.intent_metadata = dict(metadata)
        db.add(intent)
        db.flush()
        admitted.append(intent)

    return admitted, rejected
