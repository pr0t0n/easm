"""Inventário de subdomínios do scan: todos os descobertos na enumeração P01
com IP resolvido, ASN (lookup Team Cymru por IP único, best-effort) e status
vivo/morto após a validação DNS.

Serve ao CSV exportado por GET /api/scans/{scan_id}/subdomains.csv e ao link
embutido na faixa de recon do relatório/endpoint-map — responde "a enumeração
achou o quê, e o que sobrou vivo para o teste".
"""
from __future__ import annotations

import csv
import io
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import ScanJob

logger = logging.getLogger(__name__)

_ASN_CACHE: dict[str, dict[str, str]] = {}


def _clean_host(value: str) -> str:
    host = str(value or "").strip().lower()
    host = host.replace("https://", "").replace("http://", "")
    return host.split("/")[0].split(":")[0].strip(".")


def _asn_for_ip(ip: str) -> dict[str, str]:
    """ASN/org via Team Cymru DNS (origin.asn.cymru.com). Falha -> vazio."""
    if ip in _ASN_CACHE:
        return _ASN_CACHE[ip]
    result: dict[str, str] = {"asn": "", "asn_org": ""}
    try:
        import dns.resolver

        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.origin.asn.cymru.com"
        answers = dns.resolver.resolve(query, "TXT", lifetime=4)
        for record in answers:
            text = b"".join(record.strings).decode("utf-8", "replace")  # type: ignore[attr-defined]
            # "13335 | 172.66.128.0/20 | US | arin | 2014-03-28"
            parts = [p.strip() for p in text.split("|")]
            if parts and parts[0].isdigit():
                result["asn"] = f"AS{parts[0]}"
            break
        if result["asn"]:
            asn_query = f"as{result['asn'][2:]}.asn.cymru.com"
            org_answers = dns.resolver.resolve(asn_query, "TXT", lifetime=4)
            for record in org_answers:
                text = b"".join(record.strings).decode("utf-8", "replace")  # type: ignore[attr-defined]
                # "13335 | US | arin | 2010-11-19 | CLOUDFLARENET - Cloudflare, Inc."
                parts = [p.strip() for p in text.split("|")]
                if len(parts) >= 5:
                    result["asn_org"] = parts[4]
                break
    except Exception as exc:  # noqa: BLE001 — lookup best-effort
        logger.debug("asn_lookup_failed ip=%s error=%s", ip, exc)
    _ASN_CACHE[ip] = result
    return result


def build_subdomain_rows(db: Session, job: ScanJob) -> list[dict[str, Any]]:
    """Uma linha por subdomínio descoberto: host, ip, asn, asn_org, status."""
    sd = dict(getattr(job, "state_data", None) or {})
    host_ip_map = {str(k): str(v) for k, v in dict(sd.get("host_ip_map") or {}).items()}
    resolved = {
        _clean_host(h)
        for h in (list(sd.get("dns_resolved_targets") or []) + list(sd.get("http_live_targets") or []))
        if _clean_host(h)
    }
    discovered = [
        h for h in {_clean_host(h) for h in list(sd.get("lista_ativos") or [])}
        if h
    ]
    for host in resolved:
        if host not in discovered:
            discovered.append(host)
    discovered.sort()

    asn_by_ip: dict[str, dict[str, str]] = {}
    for ip in sorted(set(host_ip_map.values())):
        asn_by_ip[ip] = _asn_for_ip(ip)

    rows: list[dict[str, Any]] = []
    for host in discovered:
        ip = host_ip_map.get(host, "")
        asn = asn_by_ip.get(ip) or {"asn": "", "asn_org": ""}
        alive = host in resolved
        rows.append({
            "subdomain": host,
            "ip": ip,
            "asn": asn.get("asn", ""),
            "asn_org": asn.get("asn_org", ""),
            "status": "vivo" if alive else "morto",
        })
    return rows


def subdomains_csv(db: Session, job: ScanJob) -> str:
    rows = build_subdomain_rows(db, job)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=["subdomain", "ip", "asn", "asn_org", "status"])
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()
