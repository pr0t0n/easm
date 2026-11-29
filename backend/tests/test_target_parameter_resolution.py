"""Resolução de target_parameter no dispatch (P10–P14): prioridade para a
query do próprio target, depois URL parametrizada com mesmo host+path."""
from app.services.scan_work_queue import extract_target_parameter, resolve_target_parameter_for_item


class _Item:
    def __init__(self, phase_id, target, meta=None):
        self.phase_id = phase_id
        self.target = target
        self.item_metadata = meta or {}
        self.scan_job_id = 1


def test_parametro_vem_da_query_do_proprio_target():
    assert extract_target_parameter("https://t.local/rest/products/search?q=apple") == "q"
    assert extract_target_parameter("https://t.local/a?z=1&b=2") == "b"  # ordem alfabética estável


def test_parametro_de_url_parametrizada_mesmo_endpoint():
    urls = ["https://t.local/rest/products/search?q=apple", "https://t.local/other?x=1"]
    assert extract_target_parameter("https://t.local/rest/products/search", urls) == "q"
    assert extract_target_parameter("https://t.local/rest/products/search/", urls) == "q"  # trailing slash


def test_sem_evidencia_retorna_vazio():
    assert extract_target_parameter("https://t.local/plain") == ""
    assert extract_target_parameter("https://t.local/plain", ["https://other.local/plain?q=1"]) == ""
    assert extract_target_parameter("") == ""


def test_resolver_respeita_fase():
    item = _Item("P07", "https://t.local/s?q=1")
    assert resolve_target_parameter_for_item(None, item) == ""  # P07 não é fase de injeção
    item = _Item("P10", "https://t.local/s?q=1")
    assert resolve_target_parameter_for_item(None, item) == "q"


def test_resolver_nao_sobrescreve_existente():
    item = _Item("P12", "https://t.local/s?q=1", meta={"target_parameter": "id"})
    assert resolve_target_parameter_for_item(None, item) == "id"
