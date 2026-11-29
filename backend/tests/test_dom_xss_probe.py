"""dom_xss_probe: montagem dos casos source→sink (puro, sem browser)."""
from app.services.dom_xss_probe import build_dom_cases


def test_hash_e_referrer_e_postmessage_viram_casos_diretos():
    cases = build_dom_cases(["location.hash", "document.referrer", "postMessage"], [])
    assert cases == ["hash", "referrer", "postMessage"]


def test_search_usa_parametros_descobertos():
    cases = build_dom_cases(["URLSearchParams"], ["q", "utm", "lang"])
    assert cases == ["search:q", "search:utm", "search:lang"]


def test_search_sem_parametro_cai_no_default():
    assert build_dom_cases(["location.search"], []) == ["search:q"]


def test_dedup_e_ordem_estavel():
    cases = build_dom_cases(["location.hash", "location.hash", "postMessage", "URLSearchParams"], ["q"])
    assert cases == ["hash", "postMessage", "search:q"]


def test_sem_fonte_nao_gera_caso():
    assert build_dom_cases([], ["q"]) == []
    assert build_dom_cases(["eval"], ["q"]) == []  # sink não é fonte
