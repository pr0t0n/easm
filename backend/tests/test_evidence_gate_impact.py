"""P0 — prova de impacto obrigatória: high/critical de proof probes só vira
'confirmed' com impacto objetivo na evidência; sem impacto, demote p/ candidate."""
from app.services.evidence_gate import get_verification_status, has_impact_proof


def _finding(severity, evidence, tool_status="confirmed"):
    return {
        "title": "SQLi profunda: /rest/products/search",
        "severity": severity,
        "details": {"verification_status": tool_status, "evidence": evidence},
    }


def test_confirmed_com_impacto_passa():
    f = _finding("critical", "Bypass de login por SQLi → servidor autenticou como admin@juice-sh.op e emitiu token válido.")
    assert get_verification_status("sqli_deep_probe", f) == "confirmed"


def test_high_sem_impacto_demote_para_candidate():
    f = _finding("high", "Resposta HTTP 200 com tamanho diferente do baseline.")
    assert get_verification_status("sqli_deep_probe", f) == "candidate"


def test_impactos_dos_demais_probes_reconhecidos():
    casos = [
        "Pedido FECHADO com total manipulado: total=-1.99",
        "Leitura cruzada A→B comprovada: objeto alheio acessível",
        "Race condition: 6/6 requisições paralelas aceitas",
        "JWT forjado ACEITO (algoritmo 'none')",
        "payload disparou alert() de verdade — execução comprovada",
        "Cadeia completa elo a elo (AP-xyz)",
        "Schema extraído via UNION: 19 tabelas",
        "Operador $ne: resposta com REGISTROS (diferença de 900 bytes)",
        "Cesta própria aceitou quantidade NEGATIVA",
    ]
    for ev in casos:
        assert has_impact_proof({"title": "", "details": {"evidence": ev}}), ev


def test_sem_impacto_nao_reconhece():
    for ev in ["status 200 OK", "payload refletido na página", "", "versão 1.2.3 detectada"]:
        assert not has_impact_proof({"title": "", "details": {"evidence": ev}})


def test_tool_fora_da_whitelist_nao_herda_confirmed():
    f = _finding("critical", "servidor autenticou como admin e emitiu token válido.")
    assert get_verification_status("algum_scanner_generico", f) == "candidate"


def test_severidade_media_sem_impacto_mantem_declarado():
    f = _finding("medium", "Transição impossível aceita no passo final.", tool_status="confirmed")
    # medium não exige impacto — mas esta evidência tem impacto de qualquer forma
    assert get_verification_status("state_machine_probe", f) == "confirmed"
