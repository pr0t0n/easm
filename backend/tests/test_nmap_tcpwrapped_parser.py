"""Regressão do parser de portas do nmap — bug observado no scan #17 (2026-11-24).

Caso real: saída nmap com "2000/tcp open tcpwrapped" e "5060/tcp open
tcpwrapped" em linhas separadas gerava UM finding "Versão de serviço exposta:
tcpwrapped 5060/tcp open tcpwrapped (porta 2000)" — o grupo de versão do regex
usava \\s+ (que casa \\n), engolia a linha da porta seguinte e a porta 5060
sumia do resultado. Além disso tcpwrapped virava finding de exposição quando
na verdade é inconclusivo (handshake TCP sem banner — exige sonda RAW).
"""
from __future__ import annotations

from app.services.candidate_validators import needs_nc_probe
from app.services.findings_extractor import _extract_nmap_findings

# Saída real do work item 24258 (scan #17, educator.anac.gov.br).
REAL_TCPWRAPPED_STDOUT = """Starting Nmap 7.991 ( https://nmap.org ) at 2026-11-24 11:43 -0300
Nmap scan report for educator.anac.gov.br (177.15.70.178)
Host is up (0.054s latency).
Not shown: 194 closed tcp ports (reset)
PORT     STATE    SERVICE      VERSION
25/tcp   filtered smtp
135/tcp  filtered msrpc
139/tcp  filtered netbios-ssn
445/tcp  filtered microsoft-ds
2000/tcp open     tcpwrapped
5060/tcp open     tcpwrapped
Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 12.79 seconds
"""


def test_tcpwrapped_ports_nao_viram_versao_exposta():
    findings = _extract_nmap_findings(REAL_TCPWRAPPED_STDOUT, "P09.nmap-vuln", "educator.anac.gov.br")

    titulos = [f["title"] for f in findings]
    assert not any("Versão de serviço exposta" in t for t in titulos), titulos


def test_todas_as_portas_tcpwrapped_sao_capturadas():
    findings = _extract_nmap_findings(REAL_TCPWRAPPED_STDOUT, "P09.nmap-vuln", "educator.anac.gov.br")

    assert len(findings) == 1
    portas = {p["port"] for p in findings[0]["details"]["open_ports"]}
    assert portas == {2000, 5060}


def test_tcpwrapped_e_inconclusivo_e_pedem_sonda_raw():
    findings = _extract_nmap_findings(REAL_TCPWRAPPED_STDOUT, "P09.nmap-vuln", "educator.anac.gov.br")
    agg = findings[0]

    assert agg["severity"] == "info"
    assert "inconclusivas" in agg["title"]
    details = agg["details"]
    assert details["needs_raw_probe"] is True
    assert details["verification_status"] == "candidate"
    assert len(details["tcpwrapped_ports"]) == 2
    assert any("nc -z" in step for step in details["manual_next_steps"])
    assert any("ncat" in step for step in details["manual_next_steps"])
    # O ciclo de adjudicação reconhece o sinal e despacha o profile nc_probe.
    assert needs_nc_probe(agg["title"], details)


def test_porta_tcpwrapped_nao_eleva_severidade_do_agregado():
    stdout = (
        "PORT     STATE    SERVICE VERSION\n"
        "443/tcp  open     https\n"
        "2000/tcp open     tcpwrapped\n"
    )
    findings = _extract_nmap_findings(stdout, "P09.nmap-vuln", "alvo.example.com")
    agg = next(f for f in findings if "Portas" in f["title"])

    assert agg["severity"] == "info"
    assert agg["details"]["interesting_ports"] == []
    assert "tcpwrapped" in agg["details"]["evidence"]


def test_porta_confirmada_continua_medium_e_tcpwrapped_listada():
    stdout = (
        "PORT     STATE    SERVICE VERSION\n"
        "22/tcp   open     ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu13\n"
        "2000/tcp open     tcpwrapped\n"
    )
    findings = _extract_nmap_findings(stdout, "P09.nmap-vuln", "alvo.example.com")
    agg = next(f for f in findings if f["title"].startswith("Portas abertas"))

    assert agg["severity"] == "medium"
    assert [p["port"] for p in agg["details"]["interesting_ports"]] == [22]
    assert [p["port"] for p in agg["details"]["tcpwrapped_ports"]] == [2000]
    # versão do ssh ainda é capturada normalmente
    versao = next(f for f in findings if "Versão de serviço" in f["title"])
    assert "OpenSSH 8.9p1" in versao["title"]


def test_versao_nao_engole_linha_da_porta_seguinte():
    stdout = (
        "PORT     STATE    SERVICE VERSION\n"
        "22/tcp   open     ssh     OpenSSH 8.9p1\n"
        "5060/tcp open     sip     Kamailio 5.6\n"
    )
    findings = _extract_nmap_findings(stdout, "P09.nmap-vuln", "alvo.example.com")
    agg = next(f for f in findings if f["title"].startswith("Portas abertas"))

    portas = {p["port"] for p in agg["details"]["open_ports"]}
    assert portas == {22, 5060}
    versoes = [f["title"] for f in findings if "Versão de serviço" in f["title"]]
    assert any("OpenSSH 8.9p1" in t for t in versoes)
    assert any("Kamailio 5.6" in t for t in versoes)
    assert not any("5060/tcp" in t for t in versoes)


# ── Sonda RAW (nc_probe): classificação do veredito do nc ────────────────────

def _poc_item(tool: str, status: str, stdout: str):
    from types import SimpleNamespace as _SN

    return _SN(tool_name=tool, status=status, result={"stdout_full": stdout})


def test_nc_probe_connect_succeeded_confirma_porta():
    from app.services.poc_outcome import classify_poc_work_item

    item = _poc_item("nc-probe", "completed", "Connection to alvo.example.com 2000 port [tcp/*] succeeded!")
    decision = classify_poc_work_item(item)

    assert decision["result"] == "confirmed"


def test_nc_probe_connection_refused_refuta_porta():
    from app.services.poc_outcome import classify_poc_work_item

    item = _poc_item("nc-probe", "completed", "nc: connect to alvo.example.com port 2000 (tcp) failed: Connection refused")
    decision = classify_poc_work_item(item)

    assert decision["result"] == "refuted"


def test_nc_probe_timeout_nao_e_prova_negativa():
    from app.services.poc_outcome import classify_poc_work_item

    item = _poc_item("nc-probe", "failed", "")
    decision = classify_poc_work_item(item)

    assert decision["result"] == "candidate"


def test_nc_probe_variante_traditional_open_confirma():
    from app.services.poc_outcome import classify_poc_work_item

    # Saída real do nc traditional (Debian v1.10) no scan #17:
    # "educator.anac.gov.br [177.15.70.178] 2000 (cisco-sccp) open"
    item = _poc_item("nc-probe", "completed", "Warning: inverse host lookup failed\neducator.anac.gov.br [177.15.70.178] 2000 (cisco-sccp) open")
    decision = classify_poc_work_item(item)

    assert decision["result"] == "confirmed"
