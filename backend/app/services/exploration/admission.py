"""admission.py — controle de admissão de intents do grafo de exploração.

Toda intenção (do planner LLM ou do materializador determinístico) passa por
aqui antes de virar ``ScanIntent``. É o equivalente mecânico ao "dedupe +
verifier gate" do ARTEX: o planner propõe, a admissão decide.

Regras (todas mecânicas, nenhuma decisão delegada ao LLM):
- H2  mesma assinatura ``open``/``running``      → rejeita (``duplicate_open``)
- H3  mesma assinatura ``done``                  → só admite com delta de mecanismo
- H4  mesma assinatura ``exhausted``             → 1 continue; ``blocked`` → ≤2 retries
- Loop mesma assinatura ≥ MAX_SAME_SIGNATURE      → rejeita permanente (``loop_detected``)
- Quota de família: 1 intent por família por rodada, exceto cadeia serial
  (``depends_on_fact_ids``) — impede o planner pequeno de travar numa família
  enquanto as demais goals morrem de fome (``family_quota_round``).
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

# Tools executadas pelo próprio grafo (não pelo kali-runner): passam na
# admissão sem profile Kali — a validação real delas é interna ao executor.
EXECUTOR_LOCAL_TOOLS = {"agentic-probe"}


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


def intent_signature(family_id: str | None, surface: dict | None, *, tool: str | None = None) -> str:
    """Assinatura estável: normalize(family_id, surface, method, param[, tool]).

    Intents de ação direta (kali_action) incluem a tool na assinatura — a mesma
    superfície com ferramentas diferentes NÃO é duplicata (são mecanismos
    diferentes cavando o mesmo fio, exatamente o depth-first desejado).
    """
    canonical = {
        "family": str(family_id or "").strip().lower(),
        "surface": normalize_surface(surface),
    }
    if tool:
        canonical["tool"] = str(tool).strip().lower()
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


def _allowed_target_hosts(db, scan_job_id: int) -> set[str]:
    """Hosts autorizados para ações diretas, derivados do target_query do scan.

    Rede de UX da admissão — a guarda REAL é o kali_runner, que fail-closed
    rejeita job fora do authorized_scope. Fail-open quando o job não é
    resolvível (testes/unit sem banco).
    """
    try:
        from urllib.parse import urlparse

        from app.models.models import ScanJob

        job = db.query(ScanJob).filter(ScanJob.id == int(scan_job_id)).first()
        if job is None:
            return set()
        hosts: set[str] = set()
        for token in str(job.target_query or "").replace(",", " ").split():
            token = token.strip()
            if not token:
                continue
            parsed = urlparse(token if "://" in token else f"http://{token}")
            host = (parsed.hostname or "").lower()
            if host:
                hosts.add(host)
                # domínio raiz cobre subdomínios descobertos no recon
                parts = host.split(".")
                if len(parts) > 2:
                    hosts.add(".".join(parts[-2:]))
        # hosts externos que a própria aplicação declara (harvest JS/runtime):
        # arquitetura do alvo — o escopo real foi expandido em scan_scope,
        # e a admissão precisa aceitar intents contra eles.
        try:
            from app.models.models import OffensiveAsset

            for row in db.query(OffensiveAsset).filter(
                OffensiveAsset.scan_job_id == int(scan_job_id)
            ).all():
                if str(getattr(row, "asset_type", "") or "") != "related_external":
                    continue
                ext_host = str(getattr(row, "host", "") or "").strip().lower()
                if ext_host:
                    hosts.add(ext_host)
        except Exception:  # noqa: BLE001 — sem tabela: escopo fica no target_query
            pass
        return hosts
    except Exception:  # noqa: BLE001
        return set()


def _target_in_scope(db, scan_job_id: int, target: str) -> bool:
    from urllib.parse import urlparse

    host = (urlparse(str(target or "")).hostname or "").lower()
    if not host:
        return False
    allowed = _allowed_target_hosts(db, scan_job_id)
    if not allowed:
        return True  # fail-open: o runner fail-closed decide de verdade
    if host in allowed:
        return True
    return any(host.endswith(f".{root}") for root in allowed)


def validate_action(db, scan_job_id: int, raw: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Valida/normaliza a ação concreta do intent (fluxo ARTEX-LLM).

    O planner decide O QUE rodar; a admissão só garante a mecânica:
    tool existe no catálogo Kali, alvo está no escopo autorizado, args são
    strings curtas (o guardrail destrutivo roda depois, no execute_via_kali).
    Retorna (action_normalizada, None) ou (None, razão_da_rejeição).
    Intent SEM ação (recon/legado) passa com (None, None).
    """
    action = raw.get("action")
    if not isinstance(action, dict) or not action:
        return None, None
    tool = str(action.get("tool") or "").strip().lower()
    target = str(action.get("target") or "").strip()
    if not tool or not target:
        return None, "action_incomplete"
    if tool not in EXECUTOR_LOCAL_TOOLS:
        try:
            from app.services.kali_executor import profile_for_tool

            if not profile_for_tool(tool):
                return None, "unknown_tool"
        except Exception:  # noqa: BLE001 — catálogo indisponível: fail-open
            pass
    if not _target_in_scope(db, scan_job_id, target):
        return None, "target_out_of_scope"
    raw_args = action.get("args")
    # O LLM não inventa flags: o perfil da ferramenta no runner já codifica a
    # invocação correta — flags alucinadas quebram a execução ("flag provided
    # but not defined"). Passam só valores posicionais (wordlist, payload…).
    args = [
        str(a)[:120]
        for a in (raw_args if isinstance(raw_args, list) else [])
        if not str(a).strip().startswith("-")
    ][:8]
    normalized: dict[str, Any] = {"tool": tool, "target": target[:2000], "args": args}
    # Técnica metodológica (visão ARTEX): o planner declara QUAL teste WSTG /
    # CWE / técnica ATT&CK o intent exercita. Id inexistente no pack não mata
    # o intent — a técnica é contabilidade de metodologia, não execução;
    # id desconhecido simplesmente não é registrado (LLM pequeno alucina ids).
    technique = str(action.get("technique") or "").strip().upper()
    if technique:
        try:
            from app.services.security_taxonomy import lookup as taxonomy_lookup

            for source in ("wstg", "cwe", "attack"):
                if taxonomy_lookup(source, technique):
                    normalized["technique"] = technique
                    break
        except Exception:  # noqa: BLE001 — taxonomia indisponível: registra como veio
            normalized["technique"] = technique
    return normalized, None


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
    families_in_batch: set[str] = set()

    for raw in intents:
        if max_admit is not None and len(admitted) >= int(max_admit):
            rejected.append({"summary": str(raw.get("summary") or "")[:200], "reason": "round_quota"})
            continue

        action, action_error = validate_action(db, scan_job_id, raw)
        if action_error:
            rejected.append({"summary": str(raw.get("summary") or "")[:200], "reason": action_error})
            continue

        family_id = str(raw.get("family_id") or "").strip().lower() or None

        # Quota de família por rodada: no máximo 1 intent por família, EXCETO
        # cadeia serial (depends_on_fact_ids) reagindo a sinal fresco. Sem isso
        # o LLM pequeno trava numa família e as demais morrem de fome.
        if family_id and family_id in families_in_batch and not list(raw.get("depends_on_fact_ids") or []):
            rejected.append({"summary": str(raw.get("summary") or "")[:200], "reason": "family_quota_round"})
            continue
        surface = normalize_surface(raw.get("surface") or {})
        action_tool = str(action.get("tool")) if action else None
        signature = intent_signature(family_id, surface, tool=action_tool)
        mechanism = str(raw.get("mechanism") or "") or (action_tool or "")
        mech_key = mechanism_key(family_id, surface, mechanism)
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

        if _semantic_duplicate(db, scan_job_id, family_id, summary) and not (
            continue_count or retry_count or list(raw.get("depends_on_fact_ids") or [])
        ):
            # Dedup semântico barra TRABALHO NOVO duplicado — retry de blocked,
            # continue de exhausted e cadeia serial reagindo a fact fresco são
            # caminhos legítimos já limitados por quota própria; não devem
            # morrer aqui.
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
        if action:
            merged = dict(intent.intent_metadata or {})
            merged["type"] = "kali_action"
            merged["action"] = action
            intent.intent_metadata = merged
        db.add(intent)
        db.flush()
        admitted.append(intent)
        if family_id:
            families_in_batch.add(family_id)

    return admitted, rejected
