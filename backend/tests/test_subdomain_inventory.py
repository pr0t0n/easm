"""Inventário CSV de subdomínios: todos os descobertos com IP, ASN e status."""
from __future__ import annotations

from types import SimpleNamespace

from app.services import subdomain_inventory
from app.services.subdomain_inventory import build_subdomain_rows, subdomains_csv


def _job():
    return SimpleNamespace(
        id=20,
        state_data={
            "lista_ativos": [
                "example.com", "www.example.com", "dead1.example.com",
                "dead2.example.com", "example.com",  # duplicado de propósito
            ],
            "dns_resolved_targets": ["example.com", "www.example.com"],
            "http_live_targets": ["https://example.com"],
            "host_ip_map": {
                "example.com": "172.66.147.243",
                "www.example.com": "172.66.147.243",
            },
        },
    )


def test_rows_incluem_todos_com_ip_asn_e_status(monkeypatch):
    monkeypatch.setattr(
        subdomain_inventory, "_asn_for_ip",
        lambda ip: {"asn": "AS13335", "asn_org": "CLOUDFLARENET"} if ip == "172.66.147.243" else {"asn": "", "asn_org": ""},
    )

    rows = build_subdomain_rows(None, _job())

    assert len(rows) == 4  # dedupe do "example.com" repetido
    by_host = {row["subdomain"]: row for row in rows}
    assert by_host["example.com"]["status"] == "vivo"
    assert by_host["example.com"]["ip"] == "172.66.147.243"
    assert by_host["example.com"]["asn"] == "AS13335"
    assert by_host["example.com"]["asn_org"] == "CLOUDFLARENET"
    assert by_host["dead1.example.com"]["status"] == "morto"
    assert by_host["dead1.example.com"]["ip"] == ""
    assert by_host["dead1.example.com"]["asn"] == ""
    # host resolvido presente mesmo sem estar na lista bruta
    assert by_host["www.example.com"]["status"] == "vivo"


def test_csv_tem_header_e_uma_linha_por_subdominio(monkeypatch):
    monkeypatch.setattr(subdomain_inventory, "_asn_for_ip", lambda ip: {"asn": "", "asn_org": ""})

    csv_text = subdomains_csv(None, _job())
    lines = [line for line in csv_text.strip().splitlines()]

    assert lines[0] == "subdomain,ip,asn,asn_org,status"
    assert len(lines) == 1 + 4
    assert any(line.startswith("dead2.example.com,,,,morto") for line in lines)
    assert any(line.startswith("example.com,172.66.147.243,,,vivo") for line in lines)
