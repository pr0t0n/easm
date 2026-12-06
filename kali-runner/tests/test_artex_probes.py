"""Probes estilo ARTEX: funções puras (sem rede) dos novos profiles.

Cobre o gerador de variantes (attack-variants), a extração de campos das
mensagens de erro (param-infer), a classificação block/pass do waf-bypass,
a injeção de query do variant-replay e o escopo de host do js-harvest.
"""
import importlib.util
import sys
import urllib.parse
from pathlib import Path

PROFILES = Path(__file__).resolve().parents[1] / "profiles"
sys.path.insert(0, str(PROFILES))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, PROFILES / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


payload_variants = _load("payload_variants")
param_infer = _load("param_infer_probe")
waf_bypass = _load("waf_bypass_probe")
variant_replay = _load("variant_replay_probe")
js_harvest = _load("js_harvest_probe")


# ── payload_variants (attack-variants) ────────────────────────────────────────

def test_variants_deduplica_e_nunca_repete_seed():
    seed = "<script>alert(1234)</script>"
    out = payload_variants.variants(seed, "xss", limit=10)
    assert 1 <= len(out) <= 10
    payloads = [v["payload"] for v in out]
    assert seed not in payloads
    assert len(payloads) == len(set(payloads))
    assert all(v["technique"] for v in out)


def test_variants_respeita_classes_da_familia():
    out = payload_variants.variants("admin' OR '1'='1", "sqli", limit=24)
    tecnicas = {v["technique"] for v in out}
    # sqli usa comments/encoding/case/whitespace — nada de concat JS nem quote swap
    assert "js_string_concat" not in tecnicas
    assert "quote_swap" not in tecnicas


def test_variants_familia_desconhecida_cai_no_default_com_todas_classes():
    # Semente com caracteres transformáveis: transforms de encoding/case/quote
    # geram payloads distintos (em seed alfanumérica pura várias são no-op e
    # são filtradas — comportamento correto do gerador).
    out = payload_variants.variants("<script>alert(1234)</script>", "familia_inventada", limit=100)
    assert out
    assert len({v["technique"] for v in out}) > 3


# ── param_infer_probe ─────────────────────────────────────────────────────────

def test_extract_fields_mensagens_multi_framework():
    body = (
        "field 'email' is required; "
        "missing parameter: 'token'; "
        '"name": ["name is required"]'
    )
    fields = param_infer._extract_fields(body)
    assert "email" in fields
    assert "token" in fields
    assert "name" in fields
    assert param_infer._extract_fields("200 OK tudo certo") == []


# ── waf_bypass_probe ──────────────────────────────────────────────────────────

def test_is_block_por_status_e_por_assinatura_no_corpo():
    blocked, sigs = waf_bypass._is_block(403, "")
    assert blocked and sigs == []
    blocked2, sigs2 = waf_bypass._is_block(200, "<html>Request blocked by Cloudflare</html>")
    assert blocked2
    assert any("cloudflare" in s for s in sigs2)
    ok, sigs3 = waf_bypass._is_block(200, "all good")
    assert not ok and sigs3 == []


def test_is_pass_status_normal_e_erros_de_rede():
    assert waf_bypass._is_pass(200)
    assert waf_bypass._is_pass(302)
    assert not waf_bypass._is_pass(403)
    assert not waf_bypass._is_pass(0)  # status 0 = falha de rede, não é pass


def test_inject_preserva_query_existente_e_escapa_payload():
    url = waf_bypass._inject("http://alvo/a?x=1", "q", "abc<123>")
    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert parsed["x"] == ["1"]
    assert parsed["q"] == ["abc<123>"]


# ── variant_replay_probe ──────────────────────────────────────────────────────

def test_variant_replay_inject_adiciona_parametro():
    url = variant_replay._inject("http://alvo/a", "q", "abc")
    assert urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["q"] == ["abc"]


# ── js_harvest_probe ──────────────────────────────────────────────────────────

def test_absolutize_mesmo_host_e_rejeita_externo():
    js_harvest.URL = "http://alvo"
    assert js_harvest._absolutize("/app.js", "http://alvo/") == "http://alvo/app.js"
    assert js_harvest._absolutize("https://cdn.externo/lib.js", "http://alvo/") is None
    assert js_harvest._absolutize("data:xyz", "http://alvo/") is None


runtime_harvest = _load("runtime_harvest_probe")


# ── external refs genéricas (assets declarados pela aplicação) ────────────────

def test_js_harvest_external_refs_generico_sem_hardcode():
    body = (
        'const api = fetch("https://svc-payments.cloud-provider-x.io/v1/charges");\n'
        'const cdn = "https://cdn.jsdelivr.net/npm/lib.js";\n'
        'const local = "https://alvo.com/api/users";\n'
    )
    seen = set()
    refs = js_harvest._external_refs_from(body, "alvo.com", seen)
    hosts = {r["host"] for r in refs}
    assert "svc-payments.cloud-provider-x.io" in hosts
    assert "cdn.jsdelivr.net" in hosts  # CDN também entra — a LLM classifica
    assert "alvo.com" not in hosts
    assert all(r["context"] for r in refs)


def test_js_harvest_external_refs_subdominio_do_alvo_filtrado():
    body = 'fetch("https://api.alvo.com/v1/users")'
    seen = set()
    assert js_harvest._external_refs_from(body, "alvo.com", seen) == []


def test_runtime_harvest_external_refs_cross_host_dedup():
    reqs = [
        {"method": "GET", "url": "https://alvo.com/api/me"},
        {"method": "POST", "url": "https://backend-svc.cloud-y.io/graphql"},
        {"method": "GET", "url": "https://backend-svc.cloud-y.io/graphql"},
        {"method": "GET", "url": "https://fonts.googleapis.com/css"},
    ]
    refs = runtime_harvest._external_refs(reqs, "https://alvo.com")
    hosts = [r["host"] for r in refs]
    assert hosts.count("backend-svc.cloud-y.io") == 1
    assert "fonts.googleapis.com" in hosts
    assert "alvo.com" not in hosts
