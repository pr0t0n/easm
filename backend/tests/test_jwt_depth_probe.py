"""jwt_depth_probe: forja de JWT só é reportada quando o servidor ACEITA o
token adulterado — baseline sem token 401/403, token real 2xx, forjado 2xx.
Cobre alg=none, tamper com assinatura original e confusão RS256→HS256 via JWKS.
"""
from app.services.jwt_depth_probe import (
    _b64url_encode,
    _encode_unsigned,
    _parse_jwt,
    _sign_hs256,
    _tamper_payload,
    verify_jwt_depth,
)

import json


def _make_token(payload, alg="RS256", secret=b"rsa-private-key"):
    header = {"typ": "JWT", "alg": alg}
    if alg == "HS256":
        return _sign_hs256(header, payload, secret)
    signing = f"{_b64url_encode(json.dumps(header).encode())}.{_b64url_encode(json.dumps(payload).encode())}"
    return f"{signing}.fakesig"


def test_alg_none_aceito_gera_finding_critico():
    token = _make_token({"role": "customer", "email": "a@b.c"})

    def request(method, url, headers):
        auth = headers.get("Authorization", "")
        if not auth:
            return 401, ""
        if auth.endswith(" .") or auth.rstrip().endswith("."):
            return 200, '{"data": {"email": "a@b.c.forged"}}'
        return 200 if auth == f"Bearer {token}" else 401, "{}"

    result = verify_jwt_depth(token, "https://target.local/rest/user/data", request_fn=request)

    assert result["attacks_tried"][:2] == ["alg_none", "unsigned_tamper"]
    assert result["findings"][0]["kind"] == "alg_none"
    assert result["findings"][0]["severity"] == "critical"
    assert "role" in result["findings"][0]["evidence"]


def test_servidor_que_rejeita_forja_nao_gera_finding():
    token = _make_token({"role": "customer"})

    def request(method, url, headers):
        auth = headers.get("Authorization", "")
        if not auth:
            return 401, ""
        return 200 if auth == f"Bearer {token}" else 401, "{}"

    result = verify_jwt_depth(token, "https://target.local/rest/user/data", request_fn=request)

    assert result["findings"] == []
    assert "Não comprovado" in result["note"]


def test_endpoint_sem_auth_nao_testa():
    token = _make_token({"role": "customer"})
    result = verify_jwt_depth(token, "https://target.local/public", request_fn=lambda *a: (200, "{}"))
    assert result["findings"] == []
    assert "não exige auth" in result["note"]


def test_confusao_rs256_hs256_com_jwks():
    payload = {"role": "customer", "email": "a@b.c"}
    token = _make_token(payload, alg="RS256")
    jwk = {"kty": "RSA", "n": "abc", "e": "AQAB"}
    forged = _sign_hs256({"typ": "JWT", "alg": "RS256"}, {**payload, "role": "customer.forged"}, json.dumps(jwk, separators=(",", ":")).encode())

    def request(method, url, headers):
        auth = headers.get("Authorization", "")
        if not auth:
            return 401, ""
        if auth == f"Bearer {forged}":
            return 200, '{"ok": true}'
        return 200 if auth == f"Bearer {token}" else 401, "{}"

    def jwks(url):
        if url.endswith("/.well-known/jwks.json"):
            return 200, json.dumps({"keys": [jwk]}), "application/json"
        return 404, "", ""

    result = verify_jwt_depth(token, "https://target.local/rest/user/data", request_fn=request, jwks_fetch_fn=jwks)

    kinds = [f["kind"] for f in result["findings"]]
    assert "rs256_hs256_confusion" in kinds
    assert any(f["kind"] == "rs256_hs256_confusion" and "jwks.json" in f["evidence"] for f in result["findings"])


def test_tamper_payload_adultera_primeiro_claim_de_identidade():
    forged, desc = _tamper_payload({"iss": "x", "role": "customer", "sub": 42})
    assert forged["role"] == "customer.forged"
    assert "role" in desc


def test_parse_jwt_invalido():
    assert _parse_jwt("not-a-jwt") is None
    assert _parse_jwt("a.b") is None


def test_encode_unsigned_termina_com_ponto():
    token = _encode_unsigned({"alg": "RS256"}, {"a": 1})
    assert token.endswith(".")
    header, _, sig = token.split(".")
    assert json.loads(__import__("base64").urlsafe_b64decode(header + "=="))["alg"] == "none"
    assert sig == ""
