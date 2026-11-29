"""SQLi Exfiltration Proof — prova de schema via SQLMap no Kali, guiada pelo
skill book, com fallback python. A cadeia SQLi → Database Exfiltration exige
esse mapeamento (tag database_schema_mapped)."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from app.services.sqli_exfiltration_proof import (
    parse_sqlmap_tables,
    run_sqli_exfiltration_proof_for_scan,
    _book_technique_hint,
)


SQLMAP_STDOUT = """
[12:00:00] [INFO] testing connection to the target URL
Database: SQLite_masterdb
[19 tables]
+---------------------+
| Users               |
| Products            |
| BasketItems         |
| Captchas            |
+---------------------+
[12:05:00] [INFO] fetched data logged to text files under '/root/.sqlmap/output'
"""


def test_parse_sqlmap_tables_extracts_names():
    tables = parse_sqlmap_tables(SQLMAP_STDOUT)
    assert tables == ["Users", "Products", "BasketItems", "Captchas"]


def test_parse_sqlmap_tables_empty_on_no_mapping():
    assert parse_sqlmap_tables("sqlmap identified no injectable parameter") == []


def test_book_technique_hint_prefers_union_when_book_mentions_it():
    assert _book_technique_hint({"markdown": "### Union Based Sql Injection"}) == "U"
    assert _book_technique_hint({"markdown": "boolean blind only"}) == ""


class _FakeQuery:
    def __init__(self, rows):
        self._rows = rows

    def filter(self, *a, **k):
        return self

    def order_by(self, *a, **k):
        return self

    def limit(self, *a, **k):
        return self

    def all(self):
        return list(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None


def _db_with_endpoints(endpoints):
    from app.models.models import OffensiveEndpoint

    class _Db:
        def query(self, model, *rest):
            if model is OffensiveEndpoint:
                return _FakeQuery(endpoints)
            return _FakeQuery([])

    return _Db()


def _job():
    return SimpleNamespace(id=99, target_query="http://juiceshop.easm.local:3000")


def _search_endpoint():
    return SimpleNamespace(
        id=1,
        url="http://juiceshop.easm.local:3000/rest/products/search?q=apple",
        method="GET",
    )


def test_kali_engine_persists_schema_finding_with_tables():
    db = _db_with_endpoints([_search_endpoint()])
    kali_result = {"status": "executed", "stdout": SQLMAP_STDOUT, "command": "sqlmap -u ..."}

    with patch("app.services.kali_executor.execute_via_kali", return_value=kali_result) as mock_kali, \
         patch("app.services.sqli_exfiltration_proof._persist_schema_finding", return_value=1) as mock_persist, \
         patch("app.services.sqli_exfiltration_proof._load_sqli_skill_book", return_value={"learning_id": 1, "total_reports": 149, "markdown": "union based"}):
        result = run_sqli_exfiltration_proof_for_scan(db, _job())

    assert result["engine"] == "kali_sqlmap"
    assert result["tables"] == ["Users", "Products", "BasketItems", "Captchas"]
    assert result["findings_created"] == 1
    assert result["guided_by_skill_book"]["total_reports"] == 149
    # parâmetro resolvido vai para o sqlmap via extra_args
    kwargs = mock_kali.call_args.kwargs
    assert kwargs["extra_args"][:2] == ["-p", "q"]
    assert "--technique=U" in kwargs["extra_args"]
    # finding persistido carrega as tabelas estruturadas
    persist_args = mock_persist.call_args.args
    assert persist_args[4] == ["Users", "Products", "BasketItems", "Captchas"]


def test_kali_failure_falls_back_to_python_probe():
    db = _db_with_endpoints([_search_endpoint()])

    with patch("app.services.kali_executor.execute_via_kali", side_effect=RuntimeError("runner down")), \
         patch("app.services.sqli_exfiltration_proof._load_sqli_skill_book", return_value={}), \
         patch("app.services.sqli_deep_probe.run_sqli_deep_for_scan", return_value={"skipped": False, "findings_created": 2}) as mock_fallback:
        result = run_sqli_exfiltration_proof_for_scan(db, _job())

    assert result["engine"] == "python_fallback"
    assert result["kali_status"] == "failed"
    assert result["findings_created"] == 2
    mock_fallback.assert_called_once()


def test_no_surface_skips_without_dispatch():
    db = _db_with_endpoints([])
    with patch("app.services.kali_executor.execute_via_kali") as mock_kali:
        result = run_sqli_exfiltration_proof_for_scan(db, _job())
    assert result["skipped"] is True
    assert result["reason"] == "no_sqli_surface"
    mock_kali.assert_not_called()
