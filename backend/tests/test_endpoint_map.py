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
