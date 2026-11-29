"""state_machine_probe: replay, skip e race sobre o roteiro observado —
request_fn fake, sem banco nem rede."""
import json

from app.services.state_machine_probe import (
    select_sensitive_requests,
    verify_race,
    verify_replay,
    verify_skip_flow,
)

SESSION = {"Authorization": "Bearer t"}


def test_selecao_filtra_mutacoes_sensiveis_com_sucesso():
    observed = [
        {"method": "GET", "url": "https://t/api/checkout", "status_code": 200},
        {"method": "POST", "url": "https://t/api/checkout", "status_code": 200, "request_body": {}},
        {"method": "POST", "url": "https://t/api/checkout", "status_code": 500, "request_body": {}},
        {"method": "POST", "url": "https://t/api/colors", "status_code": 200, "request_body": {}},
        {"method": "POST", "url": "https://t/rest/coupon", "status_code": 201, "request_body": {"c": "x"}},
    ]
    sel = select_sensitive_requests(observed)
    urls = [r["url"] for r in sel]
    assert urls == ["https://t/api/checkout", "https://t/rest/coupon"]


def test_replay_aceito_com_efeito():
    def request(method, url, headers, body):
        return 200, json.dumps({"status": "success", "data": {"id": 42}})

    res = verify_replay(
        {"method": "POST", "url": "https://t/rest/basket/6/checkout", "request_body": {}},
        SESSION, request_fn=request,
    )
    assert res["win"] is True
    assert res["severity"] == "high"
    assert "Replay aceito" in res["evidence"]


def test_replay_bloqueado_nao_comprova():
    res = verify_replay(
        {"method": "POST", "url": "https://t/api/checkout", "request_body": {}},
        SESSION, request_fn=lambda *a: (409, '{"error": "duplicate"}'),
    )
    assert res["win"] is False


def test_skip_checkout_sem_passos_anteriores():
    def request(method, url, headers, body):
        assert url.endswith("/checkout")
        return 200, json.dumps({"orderConfirmation": "abc-1"})

    res = verify_skip_flow(["https://t/rest/basket/9/checkout"], SESSION, request_fn=request)
    assert res["win"] is True
    assert "Transição impossível" in res["evidence"]


def test_skip_exige_estado_anterior_nao_comprova():
    res = verify_skip_flow(
        ["https://t/rest/basket/9/checkout"], SESSION,
        request_fn=lambda *a: (400, '{"error": "basket empty"}'),
    )
    assert res["win"] is False
    assert "Não comprovado" in res["note"]


def test_race_multiplos_sucessos_em_cupom():
    calls = {"n": 0}

    def request(method, url, headers, body):
        calls["n"] += 1
        return 200, json.dumps({"status": "success"})

    res = verify_race(
        {"method": "PUT", "url": "https://t/rest/basket/6/coupon/xyz", "request_body": {}},
        SESSION, fanout=6, request_fn=request,
    )
    assert calls["n"] == 6
    assert res["win"] is True
    assert res["severity"] == "high"
    assert res["successes"] == 6
    assert "6/6" in res["evidence"]


def test_race_um_sucesso_so_nao_comprova():
    state = {"n": 0}

    def request(method, url, headers, body):
        state["n"] += 1
        return (200, "{}") if state["n"] == 1 else (409, "{}")

    res = verify_race(
        {"method": "POST", "url": "https://t/rest/coupon", "request_body": {}},
        SESSION, fanout=4, request_fn=request,
    )
    assert res["win"] is False


def test_race_sem_sessao_nao_roda():
    res = verify_race({"method": "POST", "url": "https://t/x", "request_body": {}}, {}, request_fn=lambda *a: (200, "{}"))
    assert res["win"] is False
    assert "sessão" in res["note"]
