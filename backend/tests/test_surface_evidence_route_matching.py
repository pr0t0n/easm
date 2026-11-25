"""Matching por rota lógica no snapshot de superfície.

Regressão do scan #18: o inventário gravou endpoints sem o prefixo de
diretório virtual (/api/Ciac/DownloadEspecificacao%3Fid%3D12266) enquanto a
execução usou o prefixo (/RBAC141/api/Ciac/...id=12266). O match exato por
string marcava 18 rotas testadas como "sem atividade executada".
"""

from app.services.surface_evidence_depth import _route_keys, _target_keys


def test_route_keys_ignoram_valores_de_parametro_e_case():
    a = _route_keys("https://rbac141.anac.gov.br/api/Ciac/DownloadEspecificacao%3FidHistoricoProcesso%3D12266")
    b = _route_keys("https://rbac141.anac.gov.br/api/ciac/downloadespecificacao?idhistoricoprocesso=9809")
    assert a & b, f"mesma rota com ids diferentes deveria casar: {a} vs {b}"


def test_route_keys_toleram_prefixo_de_diretorio_virtual():
    inventario = _route_keys("https://rbac141.anac.gov.br/api/Ciac/DownloadEspecificacao%3FidHistoricoProcesso%3D12266")
    execucao = _route_keys("https://rbac141.anac.gov.br/RBAC141/api/Ciac/DownloadEspecificacao%3FidHistoricoProcesso%3D12266")
    assert inventario & execucao, "variante sem o primeiro segmento deveria casar inventário x execução"


def test_route_keys_distinguem_rotas_diferentes():
    a = _route_keys("https://rbac141.anac.gov.br/api/Ciac/DownloadEspecificacao?id=1")
    b = _route_keys("https://rbac141.anac.gov.br/rbac141/ciac/pesquisar?AspxAutoDetectCookieSupport=1")
    assert not (a & b)


def test_route_keys_distinguem_conjuntos_de_parametros_diferentes():
    a = _route_keys("https://alvo/app/endpoint?a=1")
    b = _route_keys("https://alvo/app/endpoint?b=1")
    assert not (a & b)


def test_route_keys_host_raiz_e_batch():
    assert _route_keys("__batch__8") == set()
    keys = _route_keys("http://aeronauta.anac.gov.br")
    assert keys == {"aeronauta.anac.gov.br|/|"}


def test_target_keys_permanece_exata_para_match_literal():
    # _target_keys continua existindo para matching literal; a rota lógica é
    # adicionada por cima no snapshot, não substitui o match exato.
    keys = _target_keys("https://alvo/app/x?a=1")
    assert "https://alvo/app/x?a=1" in keys
