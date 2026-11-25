"""Drenagem nativa de gaps de qualidade pelo fluxo (fase + cheiro).

Regressão do scan #18: gaps de superfície/profundidade ficavam eternamente
visíveis porque nada os convertia em trabalho executável — a correção NÃO pode
ser escrita ad-hoc no banco, tem que sair work item da fila padrão, executado
pelo dispatcher, materializado pelo pipeline e reavaliado pelo gate.
"""

from __future__ import annotations

from types import SimpleNamespace

from app.services.execution_context_service import (
    _parse_raw_curl_headers,
    materialize_http_probe_observations,
)
from app.services.scan_quality import _schedule_quality_gap_drain_items


class _Row:
    """Imita sqlalchemy Row: acesso por atributo e por índice."""

    def __init__(self, **values):
        self._values = values
        self._keys = list(values)

    def __getattr__(self, name):
        try:
            return self._values[name]
        except KeyError:
            raise AttributeError(name)

    def __getitem__(self, index):
        return self._values[self._keys[index]]


class _Query:
    def __init__(self, rows):
        self._rows = list(rows)

    def filter(self, *args, **kwargs):
        return self

    def all(self):
        return list(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None

    def __iter__(self):
        return iter(self._rows)


class _DB:
    def __init__(self, endpoints=(), existing_items=()):
        self._endpoints = list(endpoints)
        self._existing = list(existing_items)
        self.added = []

    def query(self, *models):
        names = " ".join(str(getattr(m, "__name__", m)) for m in models)
        if "OffensiveEndpoint" in names:
            return _Query(self._endpoints)
        if "ScanWorkItem" in names:
            return _Query(self._existing)
        return _Query([])

    def add(self, row):
        self.added.append(row)

    def flush(self):
        pass


def test_parse_raw_curl_headers_usa_ultimo_bloco_da_cadeia_de_redirect():
    stdout = (
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://alvo/login\r\n\r\n"
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\n\r\n"
    )
    parsed = _parse_raw_curl_headers(stdout)
    assert parsed["status_code"] == 200
    assert parsed["headers"]["X-Frame-Options"] == "DENY"
    assert "Location" not in parsed["headers"]


def test_materialize_http_probe_observations_curl_headers_casa_por_rota_logica(monkeypatch):
    """Endpoint inventariado sem prefixo de diretório virtual; probe executado
    com o prefixo — o match por rota lógica liga os dois (mesma correção do
    snapshot de superfície)."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(
        id=7462,
        url="https://rbac141.anac.gov.br/api/Ciac/DownloadEspecificacao%3FidHistoricoProcesso%3D12266",
        normalized_url="",
        method="GET",
        status_code=None,
        content_type="",
    )
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=999,
        tool_name="curl-headers",
        status="completed",
        target="https://rbac141.anac.gov.br/RBAC141/api/Ciac/DownloadEspecificacao%3FidHistoricoProcesso%3D12266",
        last_error=None,
        execution_context="external",
        item_metadata={},
        result={
            "stdout_full": (
                "HTTP/1.1 302 Found\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                "Location: /rbac141/ciac/pesquisar\r\n\r\n"
            )
        },
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["endpoint"] is endpoint
    assert upserted[0]["status_code"] == 302
    assert upserted[0]["metadata"]["response_headers"]["Location"] == "/rbac141/ciac/pesquisar"
    assert upserted[0]["redirect_location"] == "/rbac141/ciac/pesquisar"


def test_materialize_http_probe_observations_falha_terminal_de_rede(monkeypatch):
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7347, url="http://avanac.anac.gov.br", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=998,
        tool_name="curl-headers",
        status="failed",
        target="http://avanac.anac.gov.br",
        last_error="curl: (6) Could not resolve host: avanac.anac.gov.br",
        execution_context="external",
        item_metadata={},
        result={"error": "could not resolve host"},
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["metadata"]["probe_terminal"] is True
    assert "resolve" in upserted[0]["metadata"]["probe_error"]


def test_quality_gap_drain_converte_gaps_em_work_items_da_fila_padrao():
    endpoints = [
        _Row(id=7480, url="https://rbac141.anac.gov.br/rbac141/ciac/pesquisar?AspxAutoDetectCookieSupport=1"),
        _Row(id=7347, url="http://avanac.anac.gov.br"),
    ]
    db = _DB(endpoints=endpoints)
    job = SimpleNamespace(
        id=18,
        state_data={"object_reference_endpoints": ["https://alvo/api/BasketItems/1"]},
    )
    quality = {
        "gaps": [
            {"area": "surface_endpoint_execution", "endpoint_ids": [7480]},
            {"area": "surface_header_analysis", "endpoint_ids": [7347]},
            {"area": "test_depth", "title": "Profundidade agressiva incompleta: p13_cross_identity_object_attribution_verified"},
        ]
    }

    result = _schedule_quality_gap_drain_items(db, job, quality)

    assert result["scheduled"] == 3
    items = [row for row in db.added if row.__class__.__name__ == "ScanWorkItem"]
    assert len(items) == 3
    by_tool = {item.tool_name: item for item in items}
    assert by_tool["httpx"].phase_id == "P09"
    assert by_tool["httpx"].target.startswith("https://rbac141.anac.gov.br/rbac141/ciac/pesquisar")
    assert by_tool["curl-headers"].phase_id == "P06"
    assert by_tool["bl-test"].phase_id == "P13"
    assert by_tool["bl-test"].target == "https://alvo/api/BasketItems/1"
    for item in items:
        meta = dict(item.item_metadata or {})
        assert meta["quality_gap_drain"] is True
        assert meta["engine"] == "quality_gap_drain"
        assert item.status == "queued"


def test_quality_gap_drain_dedup_nao_reenfileira_item_ja_executado():
    endpoints = [_Row(id=7480, url="https://alvo/pesquisar?x=1")]
    existing = [SimpleNamespace(id=1, status="completed")]
    db = _DB(endpoints=endpoints, existing_items=existing)
    job = SimpleNamespace(id=18, state_data={})
    quality = {"gaps": [{"area": "surface_endpoint_execution", "endpoint_ids": [7480]}]}

    result = _schedule_quality_gap_drain_items(db, job, quality)

    assert result["scheduled"] == 0
    assert result["skipped"] == 1


def test_quality_gap_drain_reenfileira_in_place_item_terminal_malsucedido():
    """A constraint uq_scan_work_items_scan_phase_tool_target proíbe segunda
    linha com a mesma chave — item skipped/failed é requeue in place, não
    INSERT duplicado (IntegrityError no redrive do scan #18)."""
    endpoints = [_Row(id=7361, url="https://educator.anac.gov.br/TSPD/abc?type=5")]
    existing = SimpleNamespace(
        id=26216,
        status="skipped",
        attempts=1,
        last_error="superseded_by_replan:1",
        lease_until=None,
        started_at=None,
        finished_at=None,
        item_metadata={"anterior": True},
        updated_at=None,
    )
    db = _DB(endpoints=endpoints, existing_items=[existing])
    job = SimpleNamespace(id=18, state_data={})
    quality = {"gaps": [{"area": "surface_header_analysis", "endpoint_ids": [7361]}]}

    result = _schedule_quality_gap_drain_items(db, job, quality)

    assert result["scheduled"] == 1
    assert result["skipped"] == 0
    assert existing.status == "queued"
    assert existing.attempts == 0
    assert existing.last_error is None
    meta = dict(existing.item_metadata or {})
    assert meta["quality_gap_drain"] is True
    assert meta["drain_requeue_of_status"] == "skipped"
    assert meta["anterior"] is True
    # nenhuma linha nova: o requeue aconteceu na linha existente
    assert not [row for row in db.added if row.__class__.__name__ == "ScanWorkItem"]


def test_quality_gap_drain_ignora_gaps_nao_drenaveis():
    db = _DB()
    job = SimpleNamespace(id=18, state_data={})
    quality = {"gaps": [{"area": "execution_control_plane", "detail": "x"}]}

    result = _schedule_quality_gap_drain_items(db, job, quality)

    assert result == {"scheduled": 0, "skipped": 0}


def test_materialize_http_probe_observations_broken_glass_impossible_state(monkeypatch):
    """Broken glass por estado impossível (probe HTTP em porta não-HTTP) é
    evidência terminal de aplicabilidade — vira probe_terminal, não pendência."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7350, url="http://commons.anac.gov.br:5060", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=997,
        tool_name="httpx",
        status="blocked",
        target="http://commons.anac.gov.br:5060",
        last_error="supervisor_broken_glass:impossible_state",
        execution_context="external",
        item_metadata={},
        result={},
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["metadata"]["probe_terminal"] is True
    assert "impossible_state" in upserted[0]["metadata"]["probe_error"]


def test_materialize_http_probe_observations_tolera_execution_context_recovery(monkeypatch):
    """Itens de recovery (execution_context="recovery-N") estão fora do
    contrato de context_from_item — o probe é externo por definição e a
    evidência terminal não pode se perder num ValueError (scan #18, item
    bloqueado pelo supervisor com broken_glass:impossible_state)."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7350, url="http://commons.anac.gov.br:5060", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=26235,
        tool_name="httpx",
        status="blocked",
        target="http://commons.anac.gov.br:5060",
        last_error="supervisor_broken_glass:impossible_state",
        execution_context="recovery-1",
        item_metadata={},
        result={},
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["execution_context"] == "external"
    assert upserted[0]["metadata"]["probe_terminal"] is True


def test_http_observations_curl_headers_raw_vira_evidencia_positiva():
    """O fold de recon entende a saída crua do curl-headers: status+headers
    viram observação HTTP positiva (sem isso o preflight dizia no_http_response
    para URL que respondeu 302/200 com headers completos)."""
    from app.services.scan_work_queue import _http_observations_from_result

    target = "https://rbac141.anac.gov.br/rbac141/ciac/pesquisar?AspxAutoDetectCookieSupport=1"
    item = SimpleNamespace(
        tool_name="curl-headers",
        item_metadata={},
        result={"stdout_full": "HTTP/1.1 302 Found\r\nContent-Type: text/html\r\nLocation: /rbac141/ciac/pesquisar\r\n\r\n"},
    )

    observations = _http_observations_from_result(item, [target])

    assert observations[target], "curl-headers com 302 deveria gerar observação"
    assert observations[target][0]["status_code"] == 302
    assert observations[target][0]["final_url"] == "/rbac141/ciac/pesquisar"


def test_backfill_http_probe_observations_rematerializa_itens_historicos(monkeypatch):
    """O hook de poll só cobre itens que terminam depois do deploy; o gate
    rematerializa o histórico inteiro (idempotente) antes de avaliar gaps."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7343, url="http://dcertaws.anac.gov.br", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    historic = SimpleNamespace(
        id=25178,
        tool_name="curl-headers",
        status="completed",
        target="dcertaws.anac.gov.br",
        last_error=None,
        execution_context="external",
        item_metadata={},
        result={"stdout_full": "HTTP/1.1 301 Moved Permanently\r\nLocation: https://dcertaws.anac.gov.br/\r\n\r\n"},
    )
    not_probe = SimpleNamespace(
        id=1, tool_name="nmap", status="completed", target="dcertaws.anac.gov.br",
        last_error=None, execution_context="external", item_metadata={}, result={},
    )
    db = _DB(endpoints=[endpoint], existing_items=[historic, not_probe])

    summary = ecs.backfill_http_probe_observations(db, SimpleNamespace(id=18))

    assert summary["items_scanned"] == 2  # o fake não filtra por tool; o materializador ignora não-probe
    assert summary["items_materialized"] == 1
    assert upserted and upserted[0]["endpoint"] is endpoint
    assert upserted[0]["status_code"] == 301


def test_materialize_http_probe_observations_le_stdout_cru_mcp_kali(monkeypatch):
    """Resultado do runner MCP→Kali guarda a saída em `stdout` cru (sem
    stdout_preview/stdout_full) — a evidência não pode morrer por chave
    desconhecida (scan #18: probes completed com 302/200 invisíveis)."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7356, url="https://avanac.anac.gov.br", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=26289,
        tool_name="curl-headers",
        status="completed",
        target="https://avanac.anac.gov.br",
        last_error=None,
        execution_context="external",
        item_metadata={},
        result={
            "return_code": 0,
            "status": "executed",
            "execution_path": "mcp_to_kali_async",
            "stdout": "HTTP/1.1 302 Found\r\nCache-Control: private\r\nLocation: /avanac?AspxAutoDetectCookieSupport=1\r\n\r\n",
            "stderr": "",
        },
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["status_code"] == 302
    assert upserted[0]["redirect_location"] == "/avanac?AspxAutoDetectCookieSupport=1"


def test_materialize_http_probe_observations_falha_tls_eof_e_terminal(monkeypatch):
    """SSL_read unexpected eof (edge/WAF derrubando o probe) é falha terminal
    de rede/TLS — vira probe_terminal, não pendência eterna."""
    import app.services.execution_context_service as ecs

    endpoint = SimpleNamespace(id=7366, url="https://educator.anac.gov.br/TSPD/abc?type=5", normalized_url="", method="GET", status_code=None, content_type="")
    upserted = []
    monkeypatch.setattr(
        ecs,
        "upsert_endpoint_observation",
        lambda db, scan, ep, **kwargs: upserted.append({"endpoint": ep, **kwargs}),
    )
    item = SimpleNamespace(
        id=26218,
        tool_name="curl-headers",
        status="failed",
        target="https://educator.anac.gov.br/TSPD/abc?type=5",
        last_error="curl: (56) OpenSSL SSL_read: error:0A000126:SSL routines::unexpected eof while reading",
        execution_context="external",
        item_metadata={},
        result={},
    )

    count = materialize_http_probe_observations(_DB(endpoints=[endpoint]), SimpleNamespace(id=18), item)

    assert count == 1
    assert upserted[0]["metadata"]["probe_terminal"] is True


def test_endpoint_descoberto_entra_na_fila_na_hora():
    """A descoberta (crawler/JS/fuzzer) não pode parar no inventário: endpoint
    novo vira work item P09/httpx + P06/curl-headers na hora, marcado como
    cheiro (opportunity) — o gap 'endpoint sem atividade' deixa de nascer."""
    from app.services.offensive_inventory_service import OffensiveInventoryService

    svc = OffensiveInventoryService.__new__(OffensiveInventoryService)
    svc.db = _DB()
    svc.scan = SimpleNamespace(id=20, status="running")
    endpoint = SimpleNamespace(id=7514, url="https://example.com/s.js")

    scheduled = svc._schedule_endpoint_followups(endpoint)

    assert scheduled == 2
    items = [row for row in svc.db.added if row.__class__.__name__ == "ScanWorkItem"]
    by_phase = {item.phase_id: item for item in items}
    assert by_phase["P09"].tool_name == "httpx"
    assert by_phase["P09"].target == "https://example.com/s.js"
    assert by_phase["P06"].tool_name == "curl-headers"
    meta = dict(by_phase["P06"].item_metadata or {})
    assert meta["engine"] == "endpoint_followup"
    assert meta["opportunity"]["rule_id"] == "endpoint_discovery"
    assert meta["endpoint_id"] == 7514


def test_endpoint_followup_dedup_qualquer_status_e_scan_terminal():
    from app.services.offensive_inventory_service import OffensiveInventoryService

    svc = OffensiveInventoryService.__new__(OffensiveInventoryService)
    svc.db = _DB(existing_items=[SimpleNamespace(id=5)])
    svc.scan = SimpleNamespace(id=20, status="running")
    assert svc._schedule_endpoint_followups(SimpleNamespace(id=1, url="https://example.com")) == 0

    svc.db = _DB()
    svc.scan = SimpleNamespace(id=20, status="completed_with_gaps")
    assert svc._schedule_endpoint_followups(SimpleNamespace(id=2, url="https://example.com")) == 0
    assert not svc.db.added
