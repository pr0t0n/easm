"""Testes da engine genérica guiada pelos skill books (family_test_runner).

Garante o contrato estrutural: nada de estratégia hardcoded — o playbook do
livro (validators + surface_kinds + prova) dirige o dispatch Kali, e finding
só é promovido com prova parseada mecanicamente do stdout da ferramenta.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.services import family_test_runner as runner
from app.services.skill_book_service import _build_family_playbook, _new_book_data


# ── Playbook ─────────────────────────────────────────────────────────────────

def test_playbook_carries_seed_validators_and_h1_ranking():
    book = _new_book_data("sqli")
    book["version"] = 4
    book["tools"] = {"sqlmap": 9, "nuclei-sqli": 3}
    book["clusters"] = {
        "union-based": {"reports": [{"id": "1", "title": "t", "url": ""}], "tools": {"sqlmap": 9}, "phases": ["P10"], "skills": []}
    }
    playbook = _build_family_playbook("sqli", book)

    assert playbook["family_id"] == "sqli"
    assert playbook["chain_tags"] == ["sql_injection_parameter", "database_schema_mapped"]
    assert "parameterized_get" in playbook["surface_kinds"]
    # validators do seed curado com engine resolvida
    engines = {v["tool"]: v["engine"] for v in playbook["validators"]}
    assert engines["nuclei-sqli"] == "kali"
    assert engines["sqlmap"] == "kali"
    # ranking H1 presente, seed primeiro
    assert playbook["tools"][0] == "nuclei-sqli"
    assert "sqlmap" in playbook["tools"]
    assert playbook["techniques"][0]["name"] == "union-based"
    assert playbook["proof"]["signal"]
    assert playbook["evidence_bar"]["strong"]


def test_playbook_seed_only_family_without_h1_reports():
    # Família canônica sem relatórios H1 ainda: playbook sai do seed puro.
    playbook = _build_family_playbook("xss", _new_book_data("xss"))
    assert playbook["family_id"] == "xss"
    assert any(v["tool"] == "dalfox" and v["engine"] == "kali" for v in playbook["validators"])
    assert playbook["tools"][0] == "dalfox"
    assert playbook["chain_tags"] == ["xss_found"]


def test_playbook_unknown_family_uses_defaults():
    playbook = _build_family_playbook("unclassified", _new_book_data("unclassified"))
    assert playbook["surface_kinds"] == ["parameterized_get", "post_form"]
    assert playbook["validators"] == []
    assert playbook["chain_tags"] == []


# ── Parsers de prova ─────────────────────────────────────────────────────────

def test_parse_nuclei_jsonl_extracts_template_matches():
    stdout = "\n".join([
        "INF] loading templates",
        json.dumps({"template-id": "xss-reflected", "matched-at": "http://t/search?q=x", "info": {"severity": "high", "name": "Reflected XSS"}}),
        "{not json",
    ])
    proofs = runner.parse_nuclei_jsonl(stdout)
    assert proofs == [{
        "template": "xss-reflected",
        "matched_at": "http://t/search?q=x",
        "severity": "high",
        "name": "Reflected XSS",
    }]


def test_parse_dalfox_poc_only_counts_execution_poc():
    stdout = "[I] scanning\n[POC][G][GET] http://t/search?q=<svg>\n[V] verified"
    proofs = runner.parse_dalfox_poc(stdout)
    assert len(proofs) == 1
    assert "http://t/search" in proofs[0]["matched_at"]


def test_parse_oob_callback_detects_interactions():
    stdout = "no interaction yet\n[info] DNS interaction received from 1.2.3.4"
    proofs = runner.parse_oob_callback(stdout)
    assert len(proofs) == 1


def test_parse_sqlmap_tables_reuses_schema_parser():
    stdout = "Database: SQLite\n[3 tables]\n+-------+\n| Users |\n| Items |\n+-------+"
    proofs = runner.parse_sqlmap_tables(stdout)
    assert {p["matched_at"] for p in proofs} == {"Users", "Items"}


def test_parser_name_mapping():
    assert runner.parser_name_for_tool("nuclei-xxe") == "nuclei_jsonl"
    assert runner.parser_name_for_tool("dalfox") == "dalfox_poc"
    assert runner.parser_name_for_tool("sqlmap-schema-enum") == "sqlmap_tables"
    assert runner.parser_name_for_tool("interactsh-client") == "oob_callback"
    assert runner.parser_name_for_tool("jwt_tool") == ""


# ── Resolução de superfícies ─────────────────────────────────────────────────

class _FakeEndpoint:
    def __init__(self, url, method="GET", content_type="text/html"):
        self.url = url
        self.method = method
        self.content_type = content_type


def _patch_endpoints(monkeypatch, endpoints):
    monkeypatch.setattr(runner, "_endpoint_rows", lambda db, job: endpoints)


def test_resolve_surfaces_maps_playbook_kinds(monkeypatch):
    _patch_endpoints(monkeypatch, [
        _FakeEndpoint("http://t/search?q=1"),
        _FakeEndpoint("http://t/login", method="POST"),
        _FakeEndpoint("http://t/proxy?url=http://x"),
        _FakeEndpoint("http://t/api/users/42"),
        _FakeEndpoint("http://t/admin/panel"),
    ])
    job = SimpleNamespace(id=1, target_query="http://t")
    surfaces = runner.resolve_surfaces(
        None, job, ["parameterized_get", "post_form", "url_params", "object_id_endpoints", "admin_paths"],
    )
    by_kind = {}
    for s in surfaces:
        by_kind.setdefault(s["kind"], []).append(s["url"])
    assert "http://t/search?q=1" in by_kind["parameterized_get"]
    assert by_kind["post_form"] == ["http://t/login"]
    assert "http://t/proxy?url=http://x" in by_kind["url_params"]
    assert "http://t/api/users/42" in by_kind["object_id_endpoints"]
    assert "http://t/admin/panel" in by_kind["admin_paths"]


# ── Runner ───────────────────────────────────────────────────────────────────

def _book(playbook):
    return {
        "family_id": playbook.get("family_id", "xss"),
        "learning_id": 77,
        "version": 3,
        "total_reports": 652,
        "playbook": playbook,
        "markdown": "# book",
        "tools": [],
    }


def test_runner_skips_without_skill_book(monkeypatch):
    import app.services.skill_book_service as sbs

    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: None)
    result = runner.run_family_guided_test(None, SimpleNamespace(id=1, target_query="http://t"), "xss")
    assert result["skipped"] is True
    assert result["reason"] == "no_skill_book"


def test_runner_skips_without_kali_validators(monkeypatch):
    import app.services.skill_book_service as sbs

    playbook = _build_family_playbook("nosql_injection", _new_book_data("nosql_injection"))
    assert all(v["engine"] == "backend" for v in playbook["validators"])  # probe builtin
    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: _book(playbook))
    result = runner.run_family_guided_test(None, SimpleNamespace(id=1, target_query="http://t"), "nosql_injection")
    assert result["skipped"] is True
    assert result["reason"] == "no_kali_validators"


def test_runner_dispatches_playbook_validators_and_persists_proven_finding(monkeypatch):
    import app.services.findings_extractor as fx
    import app.services.kali_executor as kx
    import app.services.skill_book_service as sbs

    playbook = _build_family_playbook("xss", _new_book_data("xss"))
    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: _book(playbook))
    _patch_endpoints(monkeypatch, [_FakeEndpoint("http://t/search?q=1")])

    dispatched = []

    def fake_kali(tool, target, **kwargs):
        dispatched.append((tool, target, kwargs))
        if tool == "dalfox":
            return {"status": "executed", "command": "dalfox url ...", "stdout": f"[POC][G][GET] {target}<svg/onload=alert(1)>"}
        return {"status": "executed", "command": "probe", "stdout": "no signal"}

    monkeypatch.setattr(kx, "execute_via_kali", fake_kali)

    persisted = []

    def fake_persist(db, job, raw, **kwargs):
        persisted.extend(raw)
        return len(raw)

    monkeypatch.setattr(fx, "persist_finding_dicts", fake_persist)

    result = runner.run_family_guided_test(None, SimpleNamespace(id=1, target_query="http://t"), "xss")

    assert result["skipped"] is False
    assert result["guided_by_skill_book"]["total_reports"] == 652
    assert any(tool == "dalfox" for tool, _, _ in dispatched)
    assert result["findings_created"] == 1
    finding = persisted[0]
    assert finding["details"]["kind"] == "skillbook_xss_confirmed"
    assert finding["details"]["guided_by_skill_book"]["learning_id"] == 77
    assert finding["details"]["chain_tags"] == ["xss_found"]
    assert "[POC]" in finding["details"]["evidence"]


def test_runner_does_not_promote_without_parser_proof(monkeypatch):
    import app.services.findings_extractor as fx
    import app.services.kali_executor as kx
    import app.services.skill_book_service as sbs

    playbook = _build_family_playbook("xss", _new_book_data("xss"))
    # força só o validator dalfox, stdout sem PoC → nada promovido
    playbook["validators"] = [v for v in playbook["validators"] if v["tool"] == "dalfox"]
    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: _book(playbook))
    _patch_endpoints(monkeypatch, [_FakeEndpoint("http://t/search?q=1")])
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {"status": "executed", "command": "dalfox", "stdout": "clean"},
    )
    monkeypatch.setattr(
        fx, "persist_finding_dicts",
        lambda *a, **k: pytest.fail("não pode persistir finding sem prova parseada"),
    )
    result = runner.run_family_guided_test(None, SimpleNamespace(id=1, target_query="http://t"), "xss")
    assert result["findings_created"] == 0
    assert result["validators_run"][0]["proofs"] == 0


def test_dedicated_engine_routes_sqli(monkeypatch):
    called = {}

    class _FakeModule:
        @staticmethod
        def run_sqli_exfiltration_proof_for_scan(db, job, *, execution_context="external"):
            called["hit"] = True
            return {"engine": "kali_sqlmap"}

    import sys

    monkeypatch.setitem(sys.modules, "app.services.sqli_exfiltration_proof", _FakeModule)
    result = runner.run_guided_family_or_dedicated(None, SimpleNamespace(id=1), "sqli")
    assert result["engine"] == "kali_sqlmap"
    assert called["hit"] is True


def test_runner_budget_exhaustion_stops_dispatch_and_marks_exhausted(monkeypatch):
    import app.services.kali_executor as kx
    import app.services.skill_book_service as sbs

    playbook = _build_family_playbook("xss", _new_book_data("xss"))
    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: _book(playbook))
    _patch_endpoints(monkeypatch, [
        _FakeEndpoint("http://t/search?q=1"),
        _FakeEndpoint("http://t/comments?id=4"),
    ])

    dispatched = []

    def fake_kali(tool, target, **kwargs):
        dispatched.append(kwargs.get("max_wait"))
        return {"status": "executed", "command": "probe", "stdout": "clean"}

    monkeypatch.setattr(kx, "execute_via_kali", fake_kali)

    # budget=0: esgota imediatamente — o check acontece antes de cada dispatch.
    result = runner.run_family_guided_test(
        None, SimpleNamespace(id=1, target_query="http://t"), "xss",
        max_wait=240, budget_seconds=0,
    )
    assert result["exhausted"] is True
    assert result["reason"] == "intent_budget_exhausted"
    assert dispatched == []  # nenhum validator foi despachado após estourar


def test_runner_passes_max_wait_to_kali_dispatch(monkeypatch):
    import app.services.kali_executor as kx
    import app.services.skill_book_service as sbs

    playbook = _build_family_playbook("xss", _new_book_data("xss"))
    monkeypatch.setattr(sbs, "get_skill_book", lambda db, family_id: _book(playbook))
    _patch_endpoints(monkeypatch, [_FakeEndpoint("http://t/search?q=1")])

    waits = []
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: waits.append(kwargs.get("max_wait")) or {"status": "executed", "command": "probe", "stdout": "clean"},
    )
    runner.run_family_guided_test(
        None, SimpleNamespace(id=1, target_query="http://t"), "xss", max_wait=240,
    )
    assert waits and all(w == 240 for w in waits)


def test_classify_result_maps_budget_exhaustion_to_exhausted():
    from app.services.exploration.executor import classify_result

    terminal, reason = classify_result({
        "exhausted": True,
        "reason": "intent_budget_exhausted",
        "validators_run": [{"status": "executed"}],
    })
    assert terminal == "exhausted"
    assert reason == "intent_budget_exhausted"
