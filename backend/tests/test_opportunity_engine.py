"""Motor de Oportunidade — smell rules e emissão de follow-ups.

Base: docs/PLANO_PROFUNDIDADE_TESTES_2026-11-24.md (Pilar 1 — seguir o plano
E o cheiro). Regras usam apenas profiles existentes no kali-runner.
"""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import MagicMock

from app.services.opportunity_engine import evaluate_finding, seed_opportunity_work_items


def _finding(**values):
    defaults = {"id": 9, "title": "Portas abertas detectadas", "url": None, "details": {}}
    defaults.update(values)
    return SimpleNamespace(**defaults)


def _source_item(**values):
    defaults = {
        "target": "alvo.example.com",
        "phase_id": "P09",
        "priority": 100,
        "item_metadata": {},
    }
    defaults.update(values)
    return SimpleNamespace(**defaults)


def test_tcpwrapped_gera_sonda_raw_por_porta():
    opps = evaluate_finding(
        "Portas inconclusivas (tcpwrapped): alvo.example.com (2 portas)",
        {
            "asset": "alvo.example.com",
            "open_ports": [
                {"port": 2000, "proto": "tcp", "service": "tcpwrapped"},
                {"port": 5060, "proto": "tcp", "service": "tcpwrapped"},
            ],
        },
        None,
    )

    assert [o["tool"] for o in opps] == ["nc-probe", "nc-probe"]
    assert sorted(o["target"] for o in opps) == ["alvo.example.com:2000", "alvo.example.com:5060"]


def test_ssh_exposto_gera_auditoria_ssh():
    opps = evaluate_finding(
        "Portas abertas detectadas: alvo.example.com (1 porta)",
        {"asset": "alvo.example.com", "open_ports": [{"port": 22, "proto": "tcp", "service": "ssh"}]},
        None,
    )

    assert [o["tool"] for o in opps] == ["nmap-ssh-audit"]
    assert opps[0]["target"] == "alvo.example.com:22"


def test_tls_em_porta_nao_padrao_gera_ssl_vuln_mas_443_nao():
    opps = evaluate_finding(
        "Portas abertas detectadas: alvo.example.com (2 portas)",
        {
            "asset": "alvo.example.com",
            "open_ports": [
                {"port": 443, "proto": "tcp", "service": "https"},
                {"port": 8443, "proto": "tcp", "service": "https"},
            ],
        },
        None,
    )

    assert [o["target"] for o in opps] == ["alvo.example.com:8443"]


def test_cors_wildcard_na_evidencia_gera_nuclei_cors():
    opps = evaluate_finding(
        "Host HTTP ativo: https://alvo.example.com [200]",
        {"asset": "alvo.example.com", "evidence": "Access-Control-Allow-Origin: *"},
        "https://alvo.example.com",
    )

    assert any(o["tool"] == "nuclei-cors" and o["target"] == "https://alvo.example.com" for o in opps)


def test_finding_sem_cheiro_nao_gera_oportunidade():
    opps = evaluate_finding(
        "E-mails corporativos expostos publicamente: 3 encontrados",
        {"asset": "alvo.example.com", "evidence": "contato@alvo.example.com"},
        None,
    )

    assert opps == []


def test_seed_emite_itens_com_dedup_e_sem_recursao(monkeypatch):
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None
    db.begin_nested.return_value = nullcontext()
    monkeypatch.setattr("app.services.scan_work_queue._tool_profile", lambda tool: "nc_probe")

    finding = _finding(
        details={
            "asset": "alvo.example.com",
            "open_ports": [{"port": 2000, "proto": "tcp", "service": "tcpwrapped"}],
        }
    )
    seeded = seed_opportunity_work_items(db, SimpleNamespace(id=3), _source_item(), finding)

    assert seeded == 1
    created = db.add.call_args.args[0]
    assert created.tool_name == "nc-probe"
    assert created.target == "alvo.example.com:2000"
    assert created.item_metadata["opportunity"]["rule_id"] == "tcpwrapped-raw-probe"


def test_seed_nao_recorre_em_item_de_followup():
    db = MagicMock()
    finding = _finding(
        details={
            "asset": "alvo.example.com",
            "open_ports": [{"port": 2000, "proto": "tcp", "service": "tcpwrapped"}],
        }
    )

    seeded = seed_opportunity_work_items(
        db, SimpleNamespace(id=3), _source_item(item_metadata={"verifies_finding_id": 9}), finding
    )

    assert seeded == 0
    db.add.assert_not_called()


def test_pack_smell_rules_ativam_somente_com_tool_valida(monkeypatch):
    from app.services import operational_skills, opportunity_engine

    def _fake_pack(_db, family):
        if family == "ssrf":
            return {"smell_rules": [
                {"id": "ssrf-meta", "when_text": r"169\.254\.169\.254", "tool": "nuclei-ssrf", "target_kind": "url"},
                {"id": "bad-tool", "when_text": "qualquer", "tool": "tool-inexistente", "target_kind": "url"},
                {"id": "bad-regex", "when_text": "([", "tool": "nuclei-ssrf", "target_kind": "url"},
            ]}
        return {"smell_rules": []}

    monkeypatch.setattr(operational_skills, "get_operational_skill", _fake_pack)
    opportunity_engine._PACK_RULES_CACHE["at"] = 0.0

    rules = opportunity_engine._pack_smell_rules(MagicMock())

    assert [r["id"] for r in rules] == ["pack:ssrf:ssrf-meta"]

    opps = evaluate_finding(
        "Conteúdo interno refletido",
        {"asset": "alvo.example.com", "evidence": "resposta contém 169.254.169.254"},
        "https://alvo.example.com/fetch",
        extra_rules=rules,
    )

    assert [o["tool"] for o in opps] == ["nuclei-ssrf"]
    assert opps[0]["rule_id"] == "pack:ssrf:ssrf-meta"


def test_seed_usa_regra_de_pack_do_conhecimento(monkeypatch):
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None
    db.begin_nested.return_value = nullcontext()
    monkeypatch.setattr("app.services.scan_work_queue._tool_profile", lambda tool: "nuclei_ssrf")
    monkeypatch.setattr(
        "app.services.opportunity_engine._pack_smell_rules",
        lambda _db: [{
            "id": "pack:ssrf:ssrf-url-param",
            "when_text": __import__("re").compile(r"[?&]url=https?://"),
            "tool": "nuclei-ssrf",
            "target_kind": "url",
            "max_items": 1,
        }],
    )

    finding = _finding(
        title="Endpoint com parâmetro de URL remota",
        url="https://alvo.example.com/fetch",
        details={"asset": "alvo.example.com", "evidence": "GET /fetch?url=https://example.com 200"},
    )
    seeded = seed_opportunity_work_items(db, SimpleNamespace(id=3), _source_item(), finding)

    assert seeded == 1
    created = db.add.call_args.args[0]
    assert created.tool_name == "nuclei-ssrf"
    assert created.item_metadata["opportunity"]["rule_id"] == "pack:ssrf:ssrf-url-param"


def test_seed_dedup_por_cluster_ip_de_borda(monkeypatch):
    from app.models.models import Finding

    cluster_rows = [
        ({"network": {"resolved_ip": "177.15.70.178", "host": "a.alvo.example.com"}},),
        ({"network": {"resolved_ip": "177.15.70.178", "host": "b.alvo.example.com"}},),
    ]

    def _query(entity):
        m = MagicMock()
        if entity is Finding.details:
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = cluster_rows
        else:
            m.filter.return_value.first.return_value = None
            m.filter.return_value.order_by.return_value.limit.return_value.all.return_value = [("b.alvo.example.com:2000",)]
        return m

    db = MagicMock()
    db.query.side_effect = _query
    db.begin_nested.return_value = nullcontext()
    monkeypatch.setattr("app.services.scan_work_queue._tool_profile", lambda tool: "nc_probe")
    monkeypatch.setattr("app.services.opportunity_engine._pack_smell_rules", lambda _db: [])

    finding = _finding(
        details={
            "asset": "a.alvo.example.com",
            "open_ports": [{"port": 2000, "proto": "tcp", "service": "tcpwrapped"}],
        }
    )
    seeded = seed_opportunity_work_items(db, SimpleNamespace(id=3), _source_item(), finding)

    # b.alvo.example.com:2000 já tem sonda e resolve para o MESMO IP de borda:
    # a sonda de a.alvo.example.com:2000 é redundante para o cluster.
    assert seeded == 0
    db.add.assert_not_called()
