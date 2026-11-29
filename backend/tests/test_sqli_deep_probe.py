"""sqli_deep_probe: bypass com identidade, UNION com marcador, schema mapping
e own-row read — tudo com request_fn fake, sem banco nem rede."""
import json

from app.services.sqli_deep_probe import verify_sqli_deep


def test_login_bypass_revela_identidade_da_vitima():
    def request(kind, *args):
        if kind == "login":
            _, payload = args
            if payload["email"].startswith("' OR"):
                return 200, json.dumps({"authentication": {"token": "tok-admin-123", "umail": "admin@juice-sh.op"}})
            return 401, '{"error": "invalid"}'
        return 200, "{}"

    result = verify_sqli_deep("https://t.local/rest/user/login", "", "", request_fn=request)

    assert result["findings"][0]["kind"] == "sqli_login_bypass_identity"
    assert result["findings"][0]["severity"] == "critical"
    assert "admin@juice-sh.op" in result["findings"][0]["evidence"]


def test_union_marcador_schema_e_own_row():
    def request(kind, *args):
        if kind == "login":
            return 401, "{}"
        _, param, value = args
        if "ORDER BY 10" in value:
            return 500, "SQLITE_ERROR: near 10"
        if "ORDER BY" in value:
            return 200, '{"data": []}'
        if "UNION SELECT" in value:
            if "sqlite_master" in value:
                return 200, json.dumps({"data": [{"name": "Users", "sql": "CREATE TABLE Users (email text)"}, {"name": "skd9x7"}]})
            if "WHERE email=" in value:
                return 200, json.dumps({"data": [{"email": "self.a@scriptkiddo.test"}, {"m": "skd9x7"}]})
            return 200, json.dumps({"data": [{"c": "skd9x7"}]})
        return 200, '{"data": []}'

    result = verify_sqli_deep(
        "", "https://t.local/rest/products/search", "q",
        own_email="self.a@scriptkiddo.test", request_fn=request,
    )

    kinds = [f["kind"] for f in result["findings"]]
    assert "sqli_union_confirmed" in kinds
    assert "sqli_schema_mapped" in kinds
    assert "sqli_own_row_read" in kinds
    own = next(f for f in result["findings"] if f["kind"] == "sqli_own_row_read")
    assert own["severity"] == "critical"
    assert "self.a@scriptkiddo.test" in own["evidence"]
    assert result["tables"][0] == "Users"


def test_own_row_com_fallback_de_case():
    def request(kind, *args):
        if kind == "login":
            return 401, "{}"
        _, param, value = args
        if "ORDER BY 10" in value:
            return 500, "SQLITE_ERROR: near 10"
        if "ORDER BY" in value:
            return 200, '{"data": []}'
        if "UNION SELECT" in value:
            if "sqlite_master" in value:
                return 200, json.dumps({"data": [{"name": "Users", "sql": "CREATE TABLE Users (email text)"}]})
            if "WHERE lower(email)=" in value:
                return 200, json.dumps({"data": [{"email": "Self.B@scriptkiddo.test"}, {"m": "skd9x7"}]})
            if "WHERE email=" in value:
                return 200, '{"data": []}'  # case exato não casa
            return 200, json.dumps({"data": [{"c": "skd9x7"}]})
        return 200, '{"data": []}'

    result = verify_sqli_deep(
        "", "https://t.local/rest/products/search", "q",
        own_email="Self.B@scriptkiddo.test", request_fn=request,
    )

    own = next((f for f in result["findings"] if f["kind"] == "sqli_own_row_read"), None)
    assert own is not None
    assert "lower(email)" in own["evidence"]


def test_marcador_em_pagina_de_erro_nao_confirma_union():
    """App que devolve 500 ecoando a URL (Juice Shop com NULL no resultado):
    o marcador aparece no eco, mas isso NÃO pode confirmar UNION."""
    def request(kind, *args):
        if kind == "login":
            return 401, "{}"
        _, param, value = args
        if "ORDER BY 10" in value:
            return 500, "SQLITE_ERROR: near 10"
        if "ORDER BY" in value:
            return 200, '{"data": []}'
        if "UNION SELECT" in value:
            return 500, f"<html>Error: Unexpected path: /s?q={value}</html>"  # eco da URL
        return 200, '{"data": []}'

    result = verify_sqli_deep("", "https://t.local/s", "q", request_fn=request)

    assert result["findings"] == []


def test_sem_superficie_injetavel_nao_comprova():
    def request(kind, *args):
        return 200, '{"data": []}'

    result = verify_sqli_deep("https://t.local/login", "https://t.local/s", "q", request_fn=request)

    assert result["findings"] == []
    assert "Não comprovado" in result["note"]
