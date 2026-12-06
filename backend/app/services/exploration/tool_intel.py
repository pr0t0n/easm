"""tool_intel.py — o toolset do planner com visão de RAG.

Antes o planner recebia um dicionário estático tool → descrição de uma linha.
Agora cada ferramenta carrega o que a plataforma SABE sobre ela:

- ``familias_que_serve``: invertido dos livros H1 das famílias com goal aberto
  (quais goals aquela tool ajuda a fechar);
- ``tecnicas_h1``: técnicas rankeadas pelos relatórios HackerOne que citam a
  ferramenta (posição na lista = rank — quanto menor, mais vezes funcionou);
- ``sinal_de_prova``: o que separa "rodou" de "provou" naquela família;
- ``proximo_elo``: a cadeia de profundidade mecânica (DEPTH_CHAIN) — o planner
  vê a escada inteira em vez de descobrir degrau a degrau;
- ``provas_plataforma``: quantos findings aquela tool já produziu na
  plataforma (todos os scans) — ferramenta que nunca provou nada perde
  prioridade para uma com histórico.

Continua sendo CONHECIMENTO, não contrato: quem decide é o planner, quem
arbitra é a admissão. Tudo aqui degrada gracioso — sem livro/stats, o campo
simplesmente não aparece.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import func

from app.models.models import Finding

logger = logging.getLogger(__name__)

MAX_TECHNIQUES_PER_TOOL = 3
MAX_FAMILIES_PER_TOOL = 6


def _books_for_open_families(db, scan_job_id: int) -> dict[str, dict[str, Any]]:
    """Livros H1 das famílias com goal aberto: family → playbook."""
    try:
        from app.services.exploration.goals import open_goals
        from app.services.skill_book_service import get_skill_book
    except Exception:  # noqa: BLE001
        return {}
    books: dict[str, dict[str, Any]] = {}
    for goal in open_goals(db, scan_job_id):
        family = str(getattr(goal, "vuln_class", "") or "")
        if not family or family in books:
            continue
        try:
            book = get_skill_book(db, family)
        except Exception:  # noqa: BLE001
            continue
        playbook = dict((book or {}).get("playbook") or {})
        if playbook:
            books[family] = playbook
    return books


def _tool_stats_platform(db) -> dict[str, int]:
    """Findings persistidos por ferramenta exploration, plataforma inteira."""
    try:
        rows = (
            db.query(Finding.tool, func.count(Finding.id))
            .filter(Finding.tool.like("exploration:%"))
            .group_by(Finding.tool)
            .all()
        )
        return {str(tool).split(":", 1)[1]: int(count) for tool, count in rows if tool}
    except Exception:  # noqa: BLE001
        return {}


def _depth_chain() -> dict[str, str]:
    try:
        from app.services.exploration.executor import DEPTH_CHAIN

        return dict(DEPTH_CHAIN)
    except Exception:  # noqa: BLE001
        return {}


def enriched_tool_catalog(db, scan_job_id: int) -> dict[str, dict[str, Any]]:
    """Catálogo tool → conhecimento RAG para o situational do planner."""
    from app.services.exploration.planner import PLANNER_TOOL_CATALOG

    books = _books_for_open_families(db, scan_job_id)
    stats = _tool_stats_platform(db)
    chain = _depth_chain()

    # Inverte family → tools do livro em tool → (famílias, técnicas, rank).
    tool_families: dict[str, list[str]] = {}
    tool_techniques: dict[str, list[str]] = {}
    tool_proof_signal: dict[str, str] = {}
    tool_rank: dict[str, int] = {}
    for family, playbook in books.items():
        tools = [str(t) for t in (playbook.get("tools") or [])]
        techniques = [
            str(t.get("name"))
            for t in (playbook.get("techniques") or [])
            if isinstance(t, dict) and t.get("name")
        ]
        proof_signal = str(dict(playbook.get("proof") or {}).get("signal") or "")[:160]
        for rank, tool in enumerate(tools, start=1):
            fams = tool_families.setdefault(tool, [])
            if family not in fams and len(fams) < MAX_FAMILIES_PER_TOOL:
                fams.append(family)
            if rank < tool_rank.get(tool, 1_000):
                tool_rank[tool] = rank
            if proof_signal and tool not in tool_proof_signal:
                tool_proof_signal[tool] = proof_signal
            techs = tool_techniques.setdefault(tool, [])
            for name in techniques:
                if name not in techs and len(techs) < MAX_TECHNIQUES_PER_TOOL:
                    techs.append(name)

    catalog: dict[str, dict[str, Any]] = {}
    for tool, description in PLANNER_TOOL_CATALOG.items():
        entry: dict[str, Any] = {"descricao": description}
        if tool_families.get(tool):
            entry["familias_que_serve"] = tool_families[tool]
        if tool_rank.get(tool):
            entry["rank_h1"] = tool_rank[tool]
        if tool_techniques.get(tool):
            entry["tecnicas_h1"] = tool_techniques[tool]
        if tool_proof_signal.get(tool):
            entry["sinal_de_prova"] = tool_proof_signal[tool]
        if chain.get(tool):
            entry["proximo_elo"] = chain[tool]
        if stats.get(tool):
            entry["provas_plataforma"] = stats[tool]
        catalog[tool] = entry
    return catalog
