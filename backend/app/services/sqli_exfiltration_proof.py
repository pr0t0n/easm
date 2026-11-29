"""SQLi Exfiltration Proof — mapeamento de schema via SQLMap no Kali, guiado
pelo skill book consolidado (RAG).

Por que existe: a cadeia "SQL Injection → Database Exfiltration" exige prova de
mapeamento do schema (tag database_schema_mapped em exploit_chain). Essa prova
deve ser executada pela FERRAMENTA canônica (sqlmap --tables, read-only, dentro
do guardrail) rodando no Kali runner — não reimplementada em Python — e
parametrizada pelo conhecimento consolidado no skill book da família sqli.

Fluxo:
  1. resolve a superfície injetável (resolve_sqli_surface — inventário ofensivo);
  2. carrega o skill book da família sqli (fonte de verdade do aprendizado) e
     registra a proveniência (guided_by_skill_book) + técnica dominante;
  3. despacha o profile kali `sqlmap_schema_enum` (--tables --exclude-sysdbs,
     parâmetro alvo via extra_args — flags de conteúdo bloqueadas pelo guardrail);
  4. faz parse das tabelas do stdout do sqlmap e persiste finding
     kind=sqli_schema_mapped com details.tables estruturado;
  5. fallback: se o runner falhar/não confirmar, cai no probe python
     (run_sqli_deep_for_scan) e marca engine=python_fallback.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

KALI_TOOL = "sqlmap-schema-enum"
BOOK_FAMILY = "sqli"

_SQLMAP_TABLE_ROW = re.compile(r"^\|\s*([A-Za-z0-9_\-]{2,128})\s*\|$")
_SQLMAP_TABLES_HEADER = re.compile(r"^\[(\d+) tables?\]$", re.IGNORECASE)


def parse_sqlmap_tables(stdout: str) -> list[str]:
    """Extrai nomes de tabelas do output do `sqlmap --tables`.

    Formato típico:
        Database: SQLite_masterdb
        [19 tables]
        +------------------+
        | Users            |
        | Products         |
        +------------------+
    """
    tables: list[str] = []
    in_block = False
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if _SQLMAP_TABLES_HEADER.match(line):
            in_block = True
            continue
        if in_block and line.startswith("Database:"):
            in_block = True
            continue
        match = _SQLMAP_TABLE_ROW.match(line)
        if match:
            name = match.group(1)
            if name not in tables:
                tables.append(name)
    return tables


def _load_sqli_skill_book(db: Session) -> dict[str, Any]:
    """Lê o livro consolidado da família sqli (RAG source of truth)."""
    try:
        from app.services.skill_book_service import get_skill_book_markdown

        book = get_skill_book_markdown(db, BOOK_FAMILY)
        if book:
            return {
                "family": BOOK_FAMILY,
                "learning_id": book.get("learning_id"),
                "total_reports": int((book.get("stats") or {}).get("total_reports") or 0),
                "markdown": book.get("markdown") or "",
            }
    except Exception:  # noqa: BLE001
        pass
    return {}


def _book_technique_hint(book: dict[str, Any]) -> str:
    """Técnica dominante segundo o livro — union vira --technique=U no sqlmap."""
    markdown = str(book.get("markdown") or "").lower()
    if "union" in markdown:
        return "U"
    return ""


def run_sqli_exfiltration_proof_for_scan(db: Session, job: Any, *, execution_context: str = "external") -> dict[str, Any]:
    """Prova de mapeamento de schema via sqlmap no Kali (com fallback python)."""
    from app.services.sqli_deep_probe import resolve_sqli_surface

    login_url, search_url, param = resolve_sqli_surface(db, job)
    result: dict[str, Any] = {
        "engine": "kali_sqlmap",
        "skipped": False,
        "login_url": login_url,
        "search_url": search_url,
        "param": param,
    }
    if not search_url or not param:
        result.update({"skipped": True, "reason": "no_sqli_surface"})
        return result

    book = _load_sqli_skill_book(db)
    result["guided_by_skill_book"] = {
        "family": BOOK_FAMILY,
        "learning_id": book.get("learning_id"),
        "total_reports": book.get("total_reports") or 0,
    }

    technique = _book_technique_hint(book)
    target_url = f"{search_url}?{param}=test"
    extra_args = ["-p", param]
    if technique:
        extra_args.append(f"--technique={technique}")

    try:
        from app.services.kali_executor import execute_via_kali

        kali_res = execute_via_kali(
            KALI_TOOL,
            target_url,
            scan_id=getattr(job, "id", None),
            extra_args=extra_args,
            max_wait=1800,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("sqli_exfiltration_proof: kali dispatch failed: %s", exc)
        kali_res = {"status": "failed", "stdout": "", "stderr": str(exc)}

    result["kali_status"] = str(kali_res.get("status") or "unknown")
    result["kali_command"] = str(kali_res.get("command") or "")[:500]
    tables = parse_sqlmap_tables(str(kali_res.get("stdout") or ""))

    if tables and str(kali_res.get("status")) == "executed":
        result["tables"] = tables
        result["findings_created"] = _persist_schema_finding(
            db, job, search_url, param, tables, book, execution_context,
            evidence=(
                f"Schema mapeado via SQLMap (Kali, --tables --exclude-sysdbs) no parâmetro `{param}`: "
                f"{len(tables)} tabelas enumeradas ({', '.join(tables[:10])}). "
                f"Mapeamento de estrutura permitido pelo guardrail; nenhum dado de linha extraído. "
                f"Prova da cadeia SQL Injection → Database Exfiltration."
            ),
        )
        return result

    # Fallback: runner indisponível ou não confirmou — probe python faz o
    # UNION/schema mapping manual e registra o engine usado.
    logger.info(
        "sqli_exfiltration_proof: kali schema enum sem tabelas (status=%s) — fallback python",
        result["kali_status"],
    )
    from app.services.sqli_deep_probe import run_sqli_deep_for_scan

    fallback = run_sqli_deep_for_scan(db, job, execution_context=execution_context)
    fallback["engine"] = "python_fallback"
    fallback["kali_status"] = result["kali_status"]
    fallback["guided_by_skill_book"] = result["guided_by_skill_book"]
    return fallback


def _persist_schema_finding(
    db: Session,
    job: Any,
    endpoint: str,
    param: str,
    tables: list[str],
    book: dict[str, Any],
    execution_context: str,
    *,
    evidence: str,
) -> int:
    raw = [{
        "title": f"SQLi profunda (sqli_schema_mapped): {endpoint[:100]}",
        "severity": "high",
        "risk_score": 8,
        "details": {
            "tool": "sqlmap",
            "asset": endpoint,
            "matched_at": endpoint,
            "kind": "sqli_schema_mapped",
            "tables": tables[:50],
            "target_param": param,
            "evidence": evidence,
            "owasp_category": "A03:2021 Injection",
            "verification_status": "confirmed",
            "vuln_family": "sql_injection",
            "execution_context": str(execution_context or "external"),
            "discovery_method": "sqlmap --tables via Kali runner, guiado pelo skill book consolidado",
            "guided_by_skill_book": {
                "family": BOOK_FAMILY,
                "learning_id": book.get("learning_id"),
                "total_reports": book.get("total_reports") or 0,
            },
        },
    }]
    try:
        from app.services.findings_extractor import persist_finding_dicts

        return int(persist_finding_dicts(
            db, job, raw, default_tool="sqlmap",
            default_target=str(getattr(job, "target_query", "") or ""), source_item=None,
        ) or 0)
    except Exception:  # noqa: BLE001
        logger.exception("sqli_exfiltration_proof: persist failed")
        return 0
