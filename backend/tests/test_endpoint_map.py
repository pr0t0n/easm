"""Endpoint map: lista de endpoints com análise/descobertas/decisões + grafo.

Cobre a exigência de evidência: o usuário precisa VER que o JS s.js expôs o
endpoint, que o endpoint tem parâmetro com risk_hint, que um segredo virou
credencial e que o work item P06/curl-headers executou (decisão registrada).
"""
from __future__ import annotations

from types import SimpleNamespace

from app.services.endpoint_map_service import compose_endpoint_map


def _scan20_fixture():
    js = SimpleNamespace(
        id=61, url="https://example.com/s.js", analysis_status="parsed",
        js_metadata={"secrets_count": 1, "params": ["q"], "eval_sinks": []},
    )
    endpoint = SimpleNamespace(
        id=7514, url="https://example.com/api/user", normalized_url="https://example.com/api/user",
        method="GET", status_code=200, source_tool="js_analyzer",
        discovered_from="https://example.com/s.js", tags=["api"],
        endpoint_metadata={"source_js_asset_id": 61},
    )
    observation = SimpleNamespace(
        endpoint_id=7514, status_code=200,
        observation_metadata={"response_headers": {"Server": "ECS"}},
    )
    parameter = SimpleNamespace(
        id=88, endpoint_id=7514, name="id", location="query",
        risk_hint="object_reference", source_js_asset_id=61,
    )
    secret_finding = SimpleNamespace(
        id=301, title="Segredo hardcoded em JS (aws_key): s.js", severity="high",
        verification_status="confirmed", url="",
        details={"asset": "https://example.com/s.js", "vuln_family": "secrets",
                 "evidence": "aws_key: AKIA..."},
    )
    ep_finding = SimpleNamespace(
        id=302, title="Header de segurança ausente: x-frame-options", severity="medium",
        verification_status="inconclusive", url="https://example.com/api/user",
        details={},
    )
    item = SimpleNamespace(
        id=26502, target="https://example.com/api/user", phase_id="P06",
        tool_name="curl-headers", status="completed", last_error=None,
        item_metadata={"engine": "endpoint_followup"},
    )
    return js, endpoint, observation, parameter, [secret_finding, ep_finding], item


def test_endpoint_map_lista_status_decisoes_e_descobertas():
    js, endpoint, observation, parameter, findings, item = _scan20_fixture()

    result = compose_endpoint_map([endpoint], [observation], [parameter], [js], findings, [item])

    row = result["endpoints"][0]
    assert row["url"] == "https://example.com/api/user"
    assert row["analysis"]["has_headers"] is True
    assert row["analysis"]["tested"] is True
    assert row["analysis"]["decisions"][0]["tool"] == "curl-headers"
    assert row["analysis"]["decisions"][0]["engine"] == "endpoint_followup"
    assert row["parameters"][0]["risk_hint"] == "object_reference"
    assert row["findings"][0]["severity"] == "medium"
    assert row["source_js_asset_id"] == 61
    assert result["summary"]["credentials"] == 1
    assert result["summary"]["decisions"] == 1


def test_endpoint_map_grafo_liga_js_endpoint_param_credencial_finding():
    js, endpoint, observation, parameter, findings, item = _scan20_fixture()

    result = compose_endpoint_map([endpoint], [observation], [parameter], [js], findings, [item])

    nodes = {node["id"]: node for node in result["graph"]["nodes"]}
    edges = {(edge["from"], edge["to"], edge["kind"]) for edge in result["graph"]["edges"]}
    assert nodes["js:61"]["type"] == "js"
    assert nodes["js:61"]["secrets_count"] == 1
    assert nodes["ep:7514"]["tested"] is True
    assert nodes["param:88"]["risk_hint"] == "object_reference"
    assert nodes["cred:301"]["type"] == "credential"
    assert nodes["finding:302"]["severity"] == "medium"
    assert ("js:61", "ep:7514", "discovered_from") in edges
    assert ("ep:7514", "param:88", "has_parameter") in edges
    assert ("js:61", "param:88", "declared_in") in edges
    assert ("js:61", "cred:301", "exposes_secret") in edges
    assert ("ep:7514", "finding:302", "finding_on") in edges


def test_build_recon_summary_conta_descobertos_vivos_e_ferramentas():
    from app.services.endpoint_map_service import _build_recon_summary

    job = SimpleNamespace(
        id=20,
        state_data={
            "subdomain_coverage": {"total_discovered": 23102, "dns_resolved": 2, "dns_dead": 23100},
            "dns_resolved_targets": ["example.com", "www.example.com"],
            "http_live_targets": ["https://example.com", "https://www.example.com"],
            "lista_ativos": ["a.example.com"] * 23102,
        },
    )
    work_items = [
        SimpleNamespace(phase_id="P01", tool_name="subfinder"),
        SimpleNamespace(phase_id="P01", tool_name="amass"),
        SimpleNamespace(phase_id="P02", tool_name="naabu"),
        SimpleNamespace(phase_id="P03", tool_name="ffuf"),
    ]

    recon = _build_recon_summary(job, work_items)

    assert recon["subdomains_discovered"] == 23102
    assert recon["subdomains_alive"] == 2
    assert recon["subdomains_dead"] == 23100
    assert recon["alive_hosts"] == ["example.com", "www.example.com"]
    assert recon["p01_tools"] == ["amass", "subfinder"]
    assert recon["p02_tools"] == ["naabu"]
    assert recon["p01_executions"] == 2
    assert recon["p02_executions"] == 1


def _logic_fixture():
    login_ep = SimpleNamespace(
        id=9001, url="https://example.com/rest/user/login",
        normalized_url="https://example.com/rest/user/login",
        method="POST", status_code=200, source_tool="katana",
        discovered_from="", tags=[], endpoint_metadata={},
    )
    register_ep = SimpleNamespace(
        id=9002, url="https://example.com/api/Users",
        normalized_url="https://example.com/api/Users",
        method="POST", status_code=201, source_tool="katana",
        discovered_from="", tags=[], endpoint_metadata={},
    )
    unrelated_ep = SimpleNamespace(
        id=9003, url="https://example.com/rest/products/search",
        normalized_url="https://example.com/rest/products/search",
        method="GET", status_code=200, source_tool="katana",
        discovered_from="", tags=[], endpoint_metadata={},
    )
    login_finding = SimpleNamespace(
        id=401, title="Login sem rate limit", severity="high",
        verification_status="confirmed", url="https://example.com/rest/user/login",
        details={"test_type": "rate_limit_absent"},
    )
    auth_item = SimpleNamespace(
        id=31001, target="https://example.com/rest/user/login", phase_id="P14",
        tool_name="auth-boundary", status="completed", last_error=None,
        item_metadata={"engine": "business_logic"},
    )
    identity = SimpleNamespace(
        identity_key="user_a", role="customer", auth_type="jwt",
        status="active", session_valid=True, last_error=None,
    )
    session = SimpleNamespace(
        session_key="user_a", auth_type="jwt", status="valid",
        last_validated_at=None, last_error=None,
    )
    return [login_ep, register_ep, unrelated_ep], [login_finding], [auth_item], [identity], [session]


def test_logic_flows_autenticacao_e_criacao_de_usuario():
    endpoints, findings, items, identities, sessions = _logic_fixture()

    result = compose_endpoint_map(endpoints, [], [], [], findings, items, identities, sessions)

    logic = result["logic"]
    auth = logic["auth"]
    assert auth["status"] == "exercised"
    assert {ep["id"] for ep in auth["endpoints"]} == {9001}
    assert auth["tests"][0]["phase_id"] == "P14"
    assert auth["findings"][0]["id"] == 401
    assert auth["identities"][0]["identity_key"] == "user_a"
    assert auth["identities"][0]["session_valid"] is True
    assert auth["sessions"][0]["session_key"] == "user_a"

    user_creation = logic["user_creation"]
    assert user_creation["status"] == "detected"
    assert {ep["id"] for ep in user_creation["endpoints"]} == {9002}
    assert user_creation["findings"] == []


def test_logic_flows_ausente_sem_endpoints_nem_testes():
    result = compose_endpoint_map([], [], [], [], [], [])

    assert result["logic"]["auth"]["status"] == "absent"
    assert result["logic"]["user_creation"]["status"] == "absent"
    assert result["logic"]["auth"]["identities"] == []


def _extra_flows_fixture():
    def ep(eid, url, method="GET"):
        return SimpleNamespace(
            id=eid, url=url, normalized_url=url, method=method, status_code=200,
            source_tool="katana", discovered_from="", tags=[], endpoint_metadata={},
        )

    reset_ep = ep(9101, "https://example.com/rest/user/reset-password")
    upload_ep = ep(9102, "https://example.com/rest/file-upload", "POST")
    basket_ep = ep(9103, "https://example.com/rest/basket/1")
    admin_ep = ep(9104, "https://example.com/administration")
    checkout_ep = ep(9105, "https://example.com/api/checkout", "POST")
    basket_param = SimpleNamespace(
        id=500, endpoint_id=9103, name="id", location="path",
        risk_hint="object_reference", source_js_asset_id=None,
    )
    upload_item = SimpleNamespace(
        id=32001, target="https://example.com/rest/file-upload", phase_id="P15",
        tool_name="file-upload-probe", status="completed", last_error=None,
        item_metadata={},
    )
    idor_item = SimpleNamespace(
        id=32002, target="https://example.com/rest/basket/1", phase_id="P13",
        tool_name="idor-check", status="completed", last_error=None,
        item_metadata={},
    )
    endpoints = [reset_ep, upload_ep, basket_ep, admin_ep, checkout_ep]
    return endpoints, [basket_param], [upload_item, idor_item]


def test_logic_flows_novos_fluxos_de_negocio():
    endpoints, params, items = _extra_flows_fixture()

    result = compose_endpoint_map(endpoints, [], params, [], [], items)
    logic = result["logic"]

    password_reset = logic["password_reset"]
    assert password_reset["status"] == "detected"
    assert {e["id"] for e in password_reset["endpoints"]} == {9101}

    file_upload = logic["file_upload"]
    assert file_upload["status"] == "exercised"
    assert {e["id"] for e in file_upload["endpoints"]} == {9102}
    assert any(t["phase_id"] == "P15" for t in file_upload["tests"])

    idor = logic["idor_bola"]
    assert idor["status"] == "exercised"
    assert {e["id"] for e in idor["endpoints"]} == {9103}
    assert any(t["tool"] == "idor-check" for t in idor["tests"])

    admin = logic["admin_access"]
    assert admin["status"] == "detected"
    assert {e["id"] for e in admin["endpoints"]} == {9104}

    payments = logic["payments"]
    # basket/1 casa no padrão e tem work item P13 concluído → fluxo exercitado
    assert payments["status"] == "exercised"
    assert {e["id"] for e in payments["endpoints"]} == {9103, 9105}

    assert logic["graphql"]["status"] == "absent"


def test_logic_flows_reset_nao_vaza_para_auth():
    endpoints, params, items = _extra_flows_fixture()

    result = compose_endpoint_map(endpoints, [], params, [], [], items)

    auth_ids = {e["id"] for e in result["logic"]["auth"]["endpoints"]}
    assert 9101 not in auth_ids


def test_consumption_fios_de_validacao_e_aproveitamento():
    tested_ep = SimpleNamespace(
        id=9201, url="https://example.com/api/user",
        normalized_url="https://example.com/api/user",
        method="GET", status_code=200, source_tool="katana",
        discovered_from="", tags=[], endpoint_metadata={},
    )
    dead_ep = SimpleNamespace(
        id=9202, url="https://example.com/api/orphan",
        normalized_url="https://example.com/api/orphan",
        method="GET", status_code=200, source_tool="katana",
        discovered_from="", tags=[], endpoint_metadata={},
    )
    finding_ok = SimpleNamespace(
        id=601, title="XSS refletido", severity="high",
        verification_status="candidate", url="https://example.com/api/user", details={},
    )
    finding_orphan = SimpleNamespace(
        id=602, title="Header ausente", severity="low",
        verification_status="candidate", url="https://example.com/api/user", details={},
    )
    probe_item = SimpleNamespace(
        id=33001, target="https://example.com/api/user", phase_id="P09",
        tool_name="dalfox", status="completed", last_error=None, item_metadata={},
    )
    validation_item = SimpleNamespace(
        id=33002, target="https://example.com/api/user", phase_id="P12",
        tool_name="dalfox-confirm", status="completed", last_error=None,
        item_metadata={"verifies_finding_id": 601},
    )
    pending_wire = SimpleNamespace(
        id=33003, target="https://example.com", phase_id="P21",
        tool_name="nuclei", status="queued", last_error=None,
        item_metadata={"input_bindings": {"finding_id": 602}},
    )

    result = compose_endpoint_map(
        [tested_ep, dead_ep], [], [], [], [finding_ok, finding_orphan],
        [probe_item, validation_item, pending_wire],
    )

    rows = {row["id"]: row for row in result["endpoints"]}
    findings = {f["id"]: f for f in rows[9201]["findings"]}
    assert findings[601]["validation_state"] == "validated"
    assert findings[601]["validated_by"][0]["tool"] == "dalfox-confirm"
    assert findings[602]["validation_state"] == "wired"

    util = result["consumption"]["utilization"]
    assert util["endpoints_total"] == 2
    assert util["endpoints_tested"] == 1
    assert util["findings_linked"] == 2
    assert util["findings_validated"] == 1
    assert util["findings_wired"] == 2
    assert util["dead_end_endpoints"] == 1
    assert util["dead_end_sample"] == [9202]
    assert util["param_consumption_tracked"] is False
