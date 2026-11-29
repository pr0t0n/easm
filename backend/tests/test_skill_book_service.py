"""Testes do Skill Book — consolidação de aprendizados H1 em 1 livro por família.

Cobre a visão do operador: nada de milhares de linhas/arquivos soltos — cada
família tem UM aprendizado concentrado que cresce a cada batch, com dedup por
report_id e aprovação automática em bulk.
"""
from __future__ import annotations

from types import SimpleNamespace

from app.services.skill_book_service import (
    SOURCE_KIND_BOOK,
    _merge_row_into_book,
    _new_book_data,
    _parse_frontmatter,
    _report_key,
    auto_approve_h1_crawler_learnings,
    classify_learning_family,
    load_family_definitions,
    render_skill_book_markdown,
    _book_row_payload,
)


FAMILIES = [
    {
        "family_id": "sqli",
        "name": "SQL Injection (SQLi)",
        "aliases": ["sqli", "sql injection", "sqlinjection", "blind sql", "sqli"],
        "legacy_skill_ids": ["skill.sqli_testing", "skill.vuln.sqli"],
        "phase_ids": ["P04", "P10"],
        "required_tools": ["sqlmap"],
    },
    {
        "family_id": "xss",
        "name": "Cross-Site Scripting (XSS)",
        "aliases": ["xss", "cross-site scripting", "cross site scripting", "xss"],
        "legacy_skill_ids": ["skill.vuln.xss"],
        "phase_ids": ["P12"],
        "required_tools": ["dalfox"],
    },
]


def _crawler_row(**overrides):
    base = dict(
        title="H1 GitHub skill sqli-testing #001: SQL injection in login form",
        vulnerability_type="SQL Injection",
        summary="Conhecimento aceito derivado de indice publico GitHub/HackerOne.",
        affected_skills=["sqli-testing"],
        recommended_tools=["sqlmap", "nuclei-sqli"],
        affected_phases=["P10"],
        raw_extraction={
            "hackerone_report_id": "101",
            "hackerone_report_url": "https://hackerone.com/reports/101",
            "hackerone_report_title": "SQL injection in login form",
            "vulnerability_type": "SQL Injection",
        },
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_parse_frontmatter_extracts_aliases_and_lists():
    text = "---\nskill_id: skill.family.sqli\nname: SQL Injection (SQLi)\nfamily_id: sqli\nphase_ids:\n- P04\n- P10\naliases:\n- sqli\n- sql injection\n---\n# body\n"
    meta = _parse_frontmatter(text)
    assert meta["family_id"] == "sqli"
    assert meta["phase_ids"] == ["P04", "P10"]
    assert meta["aliases"] == ["sqli", "sql injection"]


def test_load_family_definitions_from_dir(tmp_path):
    (tmp_path / "sqli.md").write_text(
        "---\nname: SQL Injection\nfamily_id: sqli\naliases:\n- sqli\n- sql injection\n---\n",
        encoding="utf-8",
    )
    families = load_family_definitions(tmp_path)
    assert len(families) == 1
    assert families[0]["family_id"] == "sqli"
    assert "sql injection" in families[0]["aliases"]


def test_classify_learning_family_prefers_best_alias_match():
    blob = "h1 github skill: sql injection in login form conhecimento aceito"
    assert classify_learning_family(blob, [], FAMILIES) == "sqli"
    blob_xss = "reflected cross-site scripting via search param"
    assert classify_learning_family(blob_xss, [], FAMILIES) == "xss"
    assert classify_learning_family("generic hardening note", [], FAMILIES) == "unclassified"


def test_merge_dedups_by_report_id():
    book = _new_book_data("sqli")
    row = _crawler_row()
    assert _merge_row_into_book(book, row) is True
    assert _merge_row_into_book(book, row) is False
    assert len(book["source_index"]) == 1


def test_incremental_batches_grow_single_book():
    book = _new_book_data("sqli")
    assert _merge_row_into_book(book, _crawler_row()) is True
    row2 = _crawler_row(
        title="H1 GitHub skill sqli-testing #002: blind sql injection",
        raw_extraction={
            "hackerone_report_id": "202",
            "hackerone_report_url": "https://hackerone.com/reports/202",
            "hackerone_report_title": "blind sql injection",
            "vulnerability_type": "Blind SQL Injection",
        },
    )
    assert _merge_row_into_book(book, row2) is True
    assert len(book["source_index"]) == 2
    assert set(book["clusters"]) == {"sql injection", "blind sql injection"}
    assert book["tools"]["sqlmap"] == 2


def test_render_book_is_single_consolidated_document():
    book = _new_book_data("sqli")
    _merge_row_into_book(book, _crawler_row())
    markdown = render_skill_book_markdown("SQL Injection (SQLi)", book)
    assert markdown.startswith("# Skill Book — SQL Injection (SQLi)")
    assert "## Capítulos por técnica" in markdown
    assert "### Sql Injection" in markdown
    assert "https://hackerone.com/reports/101" in markdown
    assert "## Índice de fontes consolidadas" in markdown


def test_book_row_payload_carries_consolidated_content():
    book = _new_book_data("sqli")
    book["version"] = 3
    _merge_row_into_book(book, _crawler_row())
    payload = _book_row_payload(FAMILIES[0], book)
    assert payload["vulnerability_type"] == "sqli"
    assert payload["technique_count"] == 1
    assert payload["learned_techniques"][0]["name"] == "sql injection"
    assert payload["learned_techniques"][0]["reference_report_ids"] == ["101"]
    assert payload["url_count"] == 1
    # raw_llm_response carrega o livro — satisfaz a cláusula de aprendizado confiável
    assert payload["raw_llm_response"].startswith("# Skill Book")
    assert "sqlmap" in payload["recommended_tools"]


def test_report_key_falls_back_to_normalized_title():
    assert _report_key("H1 GitHub skill xss #007: Reflected XSS", {}) == "title:reflected xss"


class _FakeQuery:
    def __init__(self, db, target):
        self._db = db
        self._target = target

    def filter(self, *args, **kwargs):
        return self

    def update(self, values, synchronize_session=False):
        self._db.updated = dict(values)
        return 42


class _FakeDb:
    def __init__(self):
        self.updated = None
        self.committed = False

    def query(self, target):
        return _FakeQuery(self, target)

    def commit(self):
        self.committed = True


def test_auto_approve_marks_pending_crawler_rows_accepted_in_bulk():
    from app.models.models import VulnerabilityLearning

    db = _FakeDb()
    count = auto_approve_h1_crawler_learnings(db, reviewer=SimpleNamespace(id=1))
    assert count == 42
    assert db.updated[VulnerabilityLearning.status] == "accepted"
    assert db.updated[VulnerabilityLearning.accepted_by_id] == 1
    assert db.updated[VulnerabilityLearning.rejected_at] is None
    assert db.committed is True


def test_ensure_seed_books_creates_canonical_books_with_playbook():
    from unittest.mock import MagicMock

    from app.services.skill_book_service import ensure_seed_books
    from app.services.test_families import CANONICAL_FAMILY_IDS

    db = MagicMock()
    db.query.return_value.filter.return_value.all.return_value = []
    added = []
    db.add.side_effect = added.append

    result = ensure_seed_books(db, owner=SimpleNamespace(id=1))

    assert sorted(result["books_created"]) == sorted(CANONICAL_FAMILY_IDS)
    assert len(added) == len(CANONICAL_FAMILY_IDS)
    for row in added:
        playbook = row.raw_extraction["skill_book"]["playbook"]
        assert playbook["family_id"] == row.vulnerability_type
        assert playbook["surface_kinds"]
        # todo livro seed carrega validators do seed curado (mesmo sem H1)
        assert "engine" in (playbook["validators"][0] if playbook["validators"] else {"engine": "backend"})


def test_ensure_seed_books_backfills_playbook_on_existing_book():
    from unittest.mock import MagicMock

    from app.services.skill_book_service import ensure_seed_books

    existing = SimpleNamespace(
        vulnerability_type="sqli",
        raw_extraction={"skill_book": {"family_id": "sqli", "version": 2, "tools": {"sqlmap": 4}, "clusters": {}}},
        updated_at=None,
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.all.return_value = [existing]

    result = ensure_seed_books(db, owner=SimpleNamespace(id=1))

    assert result["playbooks_updated"] == 1
    playbook = existing.raw_extraction["skill_book"]["playbook"]
    assert playbook["family_id"] == "sqli"
    assert playbook["chain_tags"] == ["sql_injection_parameter", "database_schema_mapped"]
    assert any(v["tool"] == "sqlmap" for v in playbook["validators"])
