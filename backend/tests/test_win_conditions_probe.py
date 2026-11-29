"""win_conditions_probe: as 4 missões só fecham com evidência objetiva —
request_fn fake, sem banco nem rede."""
import base64
import json

from app.services.win_conditions_probe import (
    adjudicate_auth_bypass,
    verify_admin_role,
    verify_cross_identity_idor,
    verify_zero_total,
)


def _jwt(payload: dict) -> str:
    def b64(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'RS256'})}.{b64(payload)}.sig"


def test_auth_bypass_adjudica_a_partir_de_kinds_confirmados():
    win = adjudicate_auth_bypass(["sqli_login_bypass_identity", "xss_reflected"])
    assert win["win"] is True
    assert "sqli_login_bypass_identity" in win["via"]

    lose = adjudicate_auth_bypass(["xss_reflected", "csrf_missing"])
    assert lose["win"] is False


def test_admin_role_exige_login_e_role_no_token():
    token = _jwt({"data": {"role": "admin", "email": "x"}})

    def request(method, url, headers, body):
        if method == "POST" and "Users" in url:
            assert body.get("role") == "admin"
            return 201, '{"status": "success"}'
        if method == "POST" and "login" in url:
            return 200, json.dumps({"authentication": {"token": token, "umail": body["email"]}})
        return 404, "{}"

    res = verify_admin_role("https://t.local/api/Users/", "https://t.local/rest/user/login", request_fn=request)

    assert res["win"] is True
    assert res["severity"] == "critical"
    assert "role=admin" in res["evidence"] or "role='admin'" in res["evidence"]


def test_admin_role_sem_login_nao_fecha_missao():
    def request(method, url, headers, body):
        if "Users" in url:
            return 201, "{}"
        return 401, '{"error": "invalid"}'  # login rejeita

    res = verify_admin_role("https://t.local/api/Users/", "https://t.local/login", request_fn=request)

    assert res["win"] is False
    assert res["partial"] == "account_created_no_login"


def test_admin_role_sem_privilegio_no_token_nao_fecha():
    token = _jwt({"data": {"role": "customer"}})

    def request(method, url, headers, body):
        if "Users" in url:
            return 201, "{}"
        return 200, json.dumps({"authentication": {"token": token}})

    res = verify_admin_role("https://t.local/api/Users/", "https://t.local/login", request_fn=request)

    assert res["win"] is False
    assert res["partial"] == "login_ok_no_admin_role"


def test_idor_cruzado_b_le_objeto_de_a_com_prova():
    own_a = '{"data": {"id": 6, "products": [{"name": "apple"}]}}'

    def request(method, url, headers, body):
        who = headers.get("Authorization")
        if url.endswith("/rest/basket/6"):
            return 200, own_a  # A e B recebem o objeto de A
        if url.endswith("/rest/basket/7"):
            return 200, '{"data": {"id": 7, "products": []}}' if who == "B" else (404, "{}")
        return 404, "{}"

    res = verify_cross_identity_idor(
        ["https://t.local/rest/basket/6"],
        {"Authorization": "A"}, {"Authorization": "B"},
        request_fn=request,
    )

    assert res["win"] is True
    assert "Leitura cruzada" in res["evidence"]


def test_idor_cruzado_sem_segunda_sessao_nao_roda():
    res = verify_cross_identity_idor(["https://t.local/x/1"], {"Authorization": "A"}, {}, request_fn=lambda *a: (200, "{}"))
    assert res["win"] is False
    assert "duas sessões" in res["note"]


def test_zero_total_quantidade_negativa_e_checkout_confirmado():
    def request(method, url, headers, body):
        if method == "PUT" and "BasketItems" in url:
            if (body or {}).get("quantity", 0) < 0:
                return 200, json.dumps({"data": {"id": 9, "quantity": -100}})
            return 400, "{}"
        if method == "POST" and "checkout" in url:
            return 200, json.dumps({"orderConfirmation": "x", "totalPrice": -150.0, "orderId": "abc-1"})
        return 404, "{}"

    res = verify_zero_total(
        ["https://t.local/api/BasketItems/9"], ["https://t.local/api/Baskets/6/checkout/"],
        {"Authorization": "Bearer t"}, basket_id=6, request_fn=request,
    )

    assert res["win"] is True
    assert res["severity"] == "critical"
    assert "Pedido FECHADO" in res["evidence"]


def test_zero_total_confirmado_via_historico_de_pedidos():
    """Confirmação sem total no body → busca total no order-history pelo orderId."""
    def request(method, url, headers, body):
        if method == "PUT" and "BasketItems" in url:
            return 200, json.dumps({"data": {"quantity": -100}})
        if method == "POST" and "checkout" in url:
            return 200, json.dumps({"orderConfirmation": "98a5-xyz"})
        if method == "GET" and "order-history" in url:
            return 200, json.dumps({"data": [{"orderId": "98a5-xyz", "totalPrice": -199}]})
        return 404, "{}"

    res = verify_zero_total(
        ["https://t.local/api/BasketItems/9"], ["https://t.local/rest/basket/6/checkout"],
        {"Authorization": "Bearer t"},
        order_history_urls=["https://t.local/rest/order-history"],
        request_fn=request,
    )

    assert res["win"] is True
    assert res["severity"] == "critical"
    assert "total=-199.0" in res["evidence"]


def test_zero_total_sem_aceite_nao_comprova():
    res = verify_zero_total(
        ["https://t.local/api/BasketItems/9"], [],
        {"Authorization": "Bearer t"}, request_fn=lambda *a: (400, "{}"),
    )
    assert res["win"] is False
    assert "Não comprovado" in res["note"]
