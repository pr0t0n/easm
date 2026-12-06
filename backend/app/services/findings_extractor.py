"""
findings_extractor.py — bridge between work-queue tool results and Finding records.

The work queue (scan_work_items) runs tools through Kali but never called the
tool parsers in graph/tool_parsers.py, so 0 findings were created from whatweb,
curl-headers, shodan-cli, httpx, nmap, nuclei, etc.

This module provides:
  persist_findings_from_work_item(db, item, job) — called by poll_scan_work_item
  when a work item reaches terminal status "completed".

Architecture
────────────
  ScanWorkItem.result = {
      "stdout_preview": "<up to 3 000 chars of raw tool output>",
      "parsed_result":  <structured JSON from Kali runner, or null>,
      "exit_code":      0 | non-zero,
      ...
  }

  For each tool we prefer `parsed_result` when it carries structured data
  (httpx, shodan-cli, nuclei*), otherwise we fall back to `stdout_preview`.
  The existing parsers in graph/tool_parsers.py are reused for text-output tools.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

# ─────────────────────────────────────────────────────────────────────────────
# Re-use existing parsers from the LangGraph path
# ─────────────────────────────────────────────────────────────────────────────
from app.services.work_item_contract import build_scan_work_item
from app.graph.tool_parsers import (
    _extract_curl_headers_findings,
    _extract_wafw00f_findings,
    _extract_whatweb_findings,
    _extract_nikto_findings,
    _extract_ffuf_findings,
    _extract_gobuster_findings,
    _extract_dalfox_findings,
    _extract_wapiti_findings,
    _extract_sqlmap_findings,
    _extract_katana_findings,
    _extract_amass_findings,
    _extract_dnsenum_findings,
    _extract_nmap_vulscan_findings,
    _extract_shodan_findings,
)

# ─────────────────────────────────────────────────────────────────────────────
# New parsers for structured Kali-runner outputs
# ─────────────────────────────────────────────────────────────────────────────

# Faixas de borda de CDN/WAF conhecidas (Cloudflare). Um IP nessas faixas é a
# borda, não a origem — não deve virar "host ativo". Backlog item 5.
_CDN_EDGE_PREFIXES = (
    "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.",
    "104.23.", "104.24.", "104.25.", "104.26.", "104.27.", "104.28.",
    "172.64.", "172.65.", "172.66.", "172.67.", "162.158.", "162.159.",
    "131.0.72.", "188.114.", "190.93.", "197.234.", "198.41.128.",
)


def _is_cdn_edge_host(url: str) -> bool:
    """True se a URL/host é um IP de borda de CDN/WAF (ex.: Cloudflare)."""
    host = re.sub(r"^https?://", "", str(url or "")).split("/")[0].split(":")[0].strip()
    return any(host.startswith(p) for p in _CDN_EDGE_PREFIXES)


def _extract_httpx_findings(
    parsed_result: Any, stdout: str, target: str
) -> list[dict[str, Any]]:
    """
    Parse httpx JSON output.  The Kali runner returns a list of dicts like:
    [{
        "url": "http://example.com", "status_code": 200, "title": "...",
        "tech": ["Cloudflare"], "cdn": true,
        "tls": {"cipher": "TLS_AES_128_GCM_SHA256", "issuer_cn": "...", ...},
        "a": ["172.66.147.243"], ...
    }]
    """
    findings: list[dict[str, Any]] = []
    rows: list[dict] = []
    if isinstance(parsed_result, list):
        rows = [r for r in parsed_result if isinstance(r, dict)]
    elif isinstance(parsed_result, dict):
        rows = [parsed_result]
    else:
        # try stdout as JSON-lines
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
            except (json.JSONDecodeError, ValueError):
                pass

    for row in rows:
        url = str(row.get("url") or target)
        status_code = row.get("status_code") or row.get("status")
        title = str(row.get("title") or "").strip()
        tech = list(row.get("tech") or row.get("technologies") or [])
        cdn = bool(row.get("cdn"))
        tls = dict(row.get("tls") or {})
        a_records = list(row.get("a") or row.get("ips") or [])
        scheme = url.split("://")[0] if "://" in url else "http"

        # Technology stack finding
        if tech:
            tech_str = ", ".join(str(t) for t in tech)
            findings.append({
                "title": f"Stack tecnológico detectado: {tech_str}",
                "severity": "info",
                "risk_score": 1,
                "source_worker": "recon",
                "details": {
                    "node": "recon",
                    "step": "httpx_probe",
                    "asset": url,
                    "tool": "httpx",
                    "evidence": f"httpx -tech-detect: {tech_str}",
                    "technologies": tech,
                    "http_title": title,
                    "http_status": status_code,
                    "cdn_detected": cdn,
                    "ip_addresses": a_records,
                },
            })

        # CDN / WAF detection
        if cdn or any("cloudflare" in str(t).lower() for t in tech):
            waf_tech = next((t for t in tech if "cloudflare" in str(t).lower()), "CDN/WAF")
            findings.append({
                "title": f"CDN/WAF detectado: {waf_tech}",
                "severity": "info",
                "risk_score": 1,
                "source_worker": "recon",
                "details": {
                    "node": "recon",
                    "step": "httpx_probe",
                    "asset": url,
                    "tool": "httpx",
                    "evidence": f"CDN presente: {waf_tech}",
                    "waf_vendor": str(waf_tech),
                    "cdn_detected": True,
                },
            })

        # TLS info
        if tls and scheme in ("https", "http"):
            cipher = str(tls.get("cipher") or "")
            issuer = str(tls.get("issuer_cn") or tls.get("issuer_dn") or "")
            serial = str(tls.get("serial") or "")
            tls_version = str(tls.get("tls_version") or "").lower()
            mismatched = bool(tls.get("mismatched"))
            subject_cn = str(tls.get("subject_cn") or "")
            weak = any(w in cipher.upper() for w in ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5"))

            # TLS version risk
            old_tls = tls_version in ("tls10", "tls1.0", "tls 1.0") or "tls10" in tls_version
            very_old_tls = tls_version in ("ssl2", "ssl3", "ssl30", "sslv2", "sslv3")
            tls_sev = "high" if very_old_tls else ("medium" if old_tls or weak else "info")
            tls_risk = 7 if very_old_tls else (5 if old_tls or weak else 1)

            if old_tls or very_old_tls:
                findings.append({
                    "title": f"Protocolo TLS obsoleto em uso: {tls_version.upper()} em {url}",
                    "severity": tls_sev,
                    "risk_score": tls_risk,
                    "source_worker": "recon",
                    "details": {
                        "node": "recon",
                        "step": "httpx_probe",
                        "asset": url,
                        "tool": "httpx",
                        "evidence": f"Versão TLS detectada: {tls_version} — vulnerável a ataques BEAST/POODLE",
                        "tls_version": tls_version,
                        "tls_cipher": cipher,
                        "tls_issuer": issuer,
                        "owasp_category": "A02:2021 Cryptographic Failures",
                        "remediation": "Desabilitar TLS 1.0/1.1/SSL e configurar apenas TLS 1.2+",
                    },
                })
            elif weak:
                findings.append({
                    "title": f"Cipher TLS fraco detectado em {url}",
                    "severity": "medium",
                    "risk_score": 5,
                    "source_worker": "recon",
                    "details": {
                        "node": "recon",
                        "step": "httpx_probe",
                        "asset": url,
                        "tool": "httpx",
                        "evidence": f"Cipher: {cipher} | Issuer: {issuer}",
                        "tls_cipher": cipher,
                        "tls_issuer": issuer,
                        "tls_serial": serial,
                        "weak_cipher": True,
                        "owasp_category": "A02:2021 Cryptographic Failures",
                        "remediation": "Desabilitar ciphers fracos (RC4, DES, 3DES, EXPORT, NULL, MD5)",
                    },
                })
            else:
                findings.append({
                    "title": f"TLS configurado em {url}",
                    "severity": "info",
                    "risk_score": 1,
                    "source_worker": "recon",
                    "details": {
                        "node": "recon",
                        "step": "httpx_probe",
                        "asset": url,
                        "tool": "httpx",
                        "evidence": f"Cipher: {cipher} | Issuer: {issuer} | Version: {tls_version}",
                        "tls_cipher": cipher,
                        "tls_version": tls_version,
                        "tls_issuer": issuer,
                        "tls_serial": serial,
                    },
                })

            # Certificate mismatch — subdomain takeover candidate or misconfiguration
            if mismatched and subject_cn and subject_cn != url.split("://")[-1].split("/")[0]:
                findings.append({
                    "title": f"Certificado TLS divergente (mismatch) em {url}",
                    "severity": "medium",
                    "risk_score": 5,
                    "source_worker": "recon",
                    "details": {
                        "node": "recon",
                        "step": "httpx_probe",
                        "asset": url,
                        "tool": "httpx",
                        "evidence": (
                            f"Domínio '{url}' apresenta cert emitido para '{subject_cn}' "
                            f"(issuer: {issuer}) — possível subdomain takeover ou misconfiguration"
                        ),
                        "cert_subject": subject_cn,
                        "cert_issuer": issuer,
                        "cert_mismatched": True,
                        "owasp_category": "A05:2021 Security Misconfiguration",
                        "remediation": (
                            "Verificar se o subdomínio está apontando para serviço de terceiro "
                            "sem controle do certificado. Possível candidate de subdomain takeover."
                        ),
                    },
                })

        # HTTP response. Não reporta IP de borda de CDN/WAF (ex.: Cloudflare
        # 104.16.0.0/13) como "host ativo" — é a borda, não a origem. Item 5.
        if status_code and not _is_cdn_edge_host(url):
            findings.append({
                "title": f"Host HTTP ativo: {url} [{status_code}]",
                "severity": "info",
                "risk_score": 1,
                "source_worker": "recon",
                "details": {
                    "node": "recon",
                    "step": "httpx_probe",
                    "asset": url,
                    "tool": "httpx",
                    "evidence": f"{url} respondeu {status_code} — {title}",
                    "http_status": status_code,
                    "http_title": title,
                    "ip_addresses": a_records,
                },
            })

    return findings


def _extract_shodan_kali_findings(
    parsed_result: Any, stdout: str, target: str
) -> list[dict[str, Any]]:
    """
    Parse the Kali runner's shodan_lookup.py output format:
    {
        "ip": "...", "isp": "...", "org": "...", "host": "...",
        "ports": [80, 443, ...],
        "vulns": ["CVE-2021-xxxx", ...],  # or []
        "banners": [{"port": 80, "banner": "..."}]
    }
    """
    findings: list[dict[str, Any]] = []
    data: dict = {}

    if isinstance(parsed_result, dict):
        data = parsed_result
    elif isinstance(parsed_result, list) and parsed_result:
        data = parsed_result[0] if isinstance(parsed_result[0], dict) else {}
    else:
        # Try the legacy Shodan API format via existing parser
        return _extract_shodan_findings(stdout, "shodan_lookup", target)

    if not data:
        return findings

    ip = str(data.get("ip") or "")
    isp = str(data.get("isp") or "")
    org = str(data.get("org") or "")
    host = str(data.get("host") or target)
    ports = list(data.get("ports") or [])
    vulns = list(data.get("vulns") or [])
    banners = list(data.get("banners") or [])

    # CDN/WAF proxy ports — estas são portas do proxy de borda, não do servidor de origem.
    # Quando o IP pertence a CDN/WAF, essas portas não representam superfície real do alvo.
    CLOUDFLARE_PROXY_PORTS = {2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}
    edge_org_blob = (org + " " + isp).lower()
    is_cloudflare = any(kw in edge_org_blob for kw in ("cloudflare", "cloud flare"))
    is_edge_proxy = any(
        kw in edge_org_blob
        for kw in ("cloudflare", "cloud flare", "akamai", "imperva", "incapsula", "sucuri", "fastly", "cloudfront")
    )

    # Open ports finding
    if ports:
        # Filter out Cloudflare-owned proxy ports when behind Cloudflare
        real_ports = ports
        cloudflare_filtered: list[int] = []
        if is_cloudflare:
            cloudflare_filtered = [p for p in ports if int(p) in CLOUDFLARE_PROXY_PORTS]
            real_ports = [p for p in ports if int(p) not in CLOUDFLARE_PROXY_PORTS]

        ports_str = ", ".join(str(p) for p in sorted(real_ports or ports))
        interesting = [p for p in real_ports if p not in (80, 443)]

        if real_ports:
            severity = "info" if is_edge_proxy else ("medium" if interesting else "info")
            risk_score = 1 if is_edge_proxy else (4 if interesting else 1)
            notes = ""
            if interesting:
                notes = f" — portas não-padrão expostas: {', '.join(str(p) for p in interesting)}"
            if cloudflare_filtered:
                notes += f" (Cloudflare proxy: {len(cloudflare_filtered)} portas excluídas)"
            if is_edge_proxy:
                notes += " (IP atribuído a CDN/WAF; tratado como inventário passivo, não porta da origem)"
            findings.append({
                "title": f"Portas expostas (Shodan): {host} — {len(real_ports)} portas",
                "severity": severity,
                "risk_score": risk_score,
                "source_worker": "osint",
                "details": {
                    "node": "osint",
                    "step": "shodan_lookup",
                    "asset": host,
                    "tool": "shodan-cli",
                    "evidence": f"IP {ip} ({org}/{isp}): ports {ports_str}{notes}",
                    "ip_address": ip,
                    "isp": isp,
                    "org": org,
                    "open_ports": real_ports,
                    "interesting_ports": interesting,
                    "cloudflare_filtered_ports": cloudflare_filtered,
                    "is_cloudflare_proxy": is_cloudflare,
                    "is_edge_proxy": is_edge_proxy,
                    "inventory_only": is_edge_proxy,
                    "verification_status": "hypothesis" if is_edge_proxy else "candidate",
                    "owasp_category": "" if is_edge_proxy else ("A05:2021 Security Misconfiguration" if interesting else ""),
                },
            })
        elif cloudflare_filtered:
            # All ports were Cloudflare proxy — report as info with context
            findings.append({
                "title": f"Host atrás de Cloudflare (Shodan): {host} — apenas portas do proxy Cloudflare visíveis",
                "severity": "info",
                "risk_score": 1,
                "source_worker": "osint",
                "details": {
                    "node": "osint",
                    "step": "shodan_lookup",
                    "asset": host,
                    "tool": "shodan-cli",
                    "evidence": f"IP {ip} ({org}): todas as {len(ports)} portas são do proxy Cloudflare — origem real oculta",
                    "ip_address": ip,
                    "cloudflare_proxy_ports": cloudflare_filtered,
                    "is_cloudflare_proxy": True,
                },
            })

    # Banners — look for server/version info
    server_banners: list[str] = []
    for b in banners:
        if not isinstance(b, dict):
            continue
        banner_text = str(b.get("banner") or "")
        port = b.get("port", "")
        # Extract Server header
        match = re.search(r"(?i)^Server:\s*(.+)$", banner_text, re.MULTILINE)
        if match:
            server_val = match.group(1).strip()
            server_banners.append(f"Port {port}: {server_val}")
    if server_banners:
        findings.append({
            "title": f"Informação de servidor exposta em cabeçalhos HTTP (Shodan)",
            "severity": "low",
            "risk_score": 2,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": "shodan_lookup",
                "asset": host,
                "tool": "shodan-cli",
                "evidence": " | ".join(server_banners[:5]),
                "server_headers": server_banners[:20],
                "owasp_category": "A05:2021 Security Misconfiguration",
            },
        })

    # CVEs from Shodan
    for vuln_entry in vulns:
        cve_id = str(vuln_entry or "").upper().strip()
        if not cve_id.startswith("CVE-"):
            continue
        findings.append({
            "title": cve_id,
            "severity": "high",  # conservative default; enrichment will refine
            "risk_score": 7,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": "shodan_lookup",
                "asset": host,
                "tool": "shodan-cli",
                "evidence": f"{cve_id} reportado pelo Shodan para {ip}",
                "cve_id": cve_id,
                "ip_address": ip,
            },
        })

    return findings


_DB_CRED_PORT_RE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)")
_DB_CRED_SCRIPT_START_RE = re.compile(r"^\|[_ ]\s*([a-z0-9_-]+):\s*$")
_DB_CRED_MARKERS: dict[str, tuple[re.Pattern, str]] = {
    "mysql-empty-password": (re.compile(r"(?i)empty password"), "Credencial vazia aceita no MySQL"),
    "ms-sql-empty-password": (re.compile(r"(?i)empty password|credentials found"), "Credencial vazia/padrão aceita no MSSQL"),
    "mongodb-databases": (re.compile(r"(?i)databases\s*=|ok\s*=\s*1"), "MongoDB acessível sem autenticação"),
    "redis-info": (re.compile(r"(?i)redis_version"), "Redis acessível sem autenticação"),
    "pgsql-brute": (re.compile(r"(?i)valid credentials"), "Credencial padrão aceita no PostgreSQL"),
}


def _extract_nmap_db_credential_findings(
    stdout: str, step_name: str, target: str
) -> list[dict[str, Any]]:
    """Parse nmap-db-creds NSE output (mysql-empty-password, mongodb-databases,
    redis-info, ms-sql-empty-password, pgsql-brute) into findings.

    Each script's result lines sit under a `| <script-name>:` header until the
    next port or script header; a positive marker inside that block means the
    database accepted an empty/default credential or requires no auth at all.
    """
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    current_port: str | None = None
    current_service: str | None = None
    current_script: str | None = None
    script_lines: list[str] = []

    def flush() -> None:
        if current_script and script_lines:
            marker = _DB_CRED_MARKERS.get(current_script)
            if marker:
                pattern, title = marker
                body = "\n".join(script_lines)
                if pattern.search(body):
                    findings.append({
                        "title": f"{title} (porta {current_port})",
                        "severity": "critical",
                        "risk_score": 9,
                        "source_worker": "recon",
                        "details": {
                            "node": "recon",
                            "step": step_name,
                            "asset": target,
                            "tool": "nmap-db-creds",
                            "evidence": body.strip()[:800],
                            "port": current_port,
                            "service": current_service,
                            "script": current_script,
                            "vuln_family": "weak_credentials",
                            "owasp_category": "A07:2021 Identification and Authentication Failures",
                        },
                    })
        script_lines.clear()

    for line in stdout.splitlines():
        stripped = line.strip()
        port_match = _DB_CRED_PORT_RE.match(stripped)
        if port_match:
            flush()
            current_port, current_service = port_match.group(1), port_match.group(2)
            current_script = None
            continue
        script_match = _DB_CRED_SCRIPT_START_RE.match(line.rstrip())
        if script_match:
            flush()
            current_script = script_match.group(1)
            continue
        if line.startswith("|"):
            script_lines.append(line.lstrip("|_ "))
    flush()
    return findings


def _extract_nmap_findings(
    stdout: str, step_name: str, target: str
) -> list[dict[str, Any]]:
    """Parse nmap text output — open ports, service versions, NSE vuln results."""
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    # Alvo de wire (target#easm-wire-N) nunca vaza para o asset do finding —
    # o sufixo é rastreabilidade interna da fila, não parte do hostname.
    target = str(target or "").split("#easm-wire-", 1)[0].strip()

    # Extract open ports — match PORT/PROTO  STATE  SERVICE [VERSION]
    # Stop version at any trailing NSE script output (e.g., |_http-server-header:...)
    # IMPORTANTE: o separador antes do grupo de versão NÃO pode ser \s+ — \s
    # casa \n e faria a versão engolir a linha da porta seguinte (observado no
    # scan #17: "2000/tcp open tcpwrapped" capturou "5060/tcp open tcpwrapped"
    # como versão e a porta 5060 sumiu do resultado). Apenas espaços/tabs.
    port_pattern = re.compile(
        r"^(\d+)/(tcp|udp)\s+(open)\s+(\S+)(?:[ \t]+([^\n|]+?))?(?:[ \t]*\|.*)?$",
        re.MULTILINE,
    )
    open_ports: list[dict] = []
    seen_ports: set[int] = set()
    for m in port_pattern.finditer(stdout):
        port_num = int(m.group(1))
        if port_num in seen_ports:
            continue
        seen_ports.add(port_num)
        proto = m.group(2)
        service = m.group(4).strip()
        version = (m.group(5) or "").strip()
        # Skip generic placeholders as "versions"
        if version.lower() in ("", "tcpwrapped", "unknown", service.lower()):
            version = ""
        # tcpwrapped = handshake TCP completou mas o serviço encerrou sem
        # banner. NÃO é prova de serviço exposto — exige sonda RAW (nc/ncat)
        # antes de qualquer conclusão. Nunca gera "versão exposta".
        tcpwrapped = service.lower() == "tcpwrapped"
        if tcpwrapped:
            version = ""
        open_ports.append({
            "port": port_num,
            "proto": proto,
            "service": service,
            "version": version,
            "tcpwrapped": tcpwrapped,
        })

    if open_ports:
        tcpwrapped_ports = [p for p in open_ports if p["tcpwrapped"]]
        confirmed_ports = [p for p in open_ports if not p["tcpwrapped"]]
        ports_summary = ", ".join(
            f"{p['port']}/{p['proto']} ({p['service']})" for p in open_ports
        )
        # tcpwrapped é inconclusivo: não eleva severidade nem entra em
        # "interesting" — o que conta como exposição é o confirmado.
        interesting = [p for p in confirmed_ports if p["port"] not in (80, 443)]
        severity = "medium" if interesting else "info"

        # Server version disclosure
        version_disclosures = [p for p in open_ports if p["version"] and not p["tcpwrapped"]]
        if version_disclosures:
            for p in version_disclosures:
                findings.append({
                    "title": f"Versão de serviço exposta: {p['service']} {p['version']} (porta {p['port']})",
                    "severity": "low",
                    "risk_score": 3,
                    "source_worker": "recon",
                    "details": {
                        "node": "recon",
                        "step": step_name,
                        "asset": target,
                        "tool": "nmap",
                        "evidence": f"Port {p['port']}/{p['proto']}: {p['service']} {p['version']}",
                        "port": p["port"],
                        "protocol": p["proto"],
                        "service": p["service"],
                        "version": p["version"],
                        "owasp_category": "A05:2021 Security Misconfiguration",
                    },
                })

        aggregate_details: dict[str, Any] = {
            "node": "recon",
            "step": step_name,
            "asset": target,
            "tool": "nmap",
            "evidence": ports_summary,
            "open_ports": open_ports,
            "interesting_ports": interesting,
            "owasp_category": "A05:2021 Security Misconfiguration" if interesting else "",
        }
        if tcpwrapped_ports:
            tw_list = ", ".join(f"{p['port']}/{p['proto']}" for p in tcpwrapped_ports)
            aggregate_details["tcpwrapped_ports"] = tcpwrapped_ports
            aggregate_details["needs_raw_probe"] = True
            aggregate_details["verification_status"] = "candidate"
            aggregate_details["evidence"] = (
                f"{ports_summary} — ATENÇÃO: {tw_list} tcpwrapped (handshake TCP "
                "completa, mas o serviço encerrou sem banner; pode ser WAF/IPS, "
                "honeypot ou serviço que exige probe específico). NÃO é prova de "
                "serviço exposto — requer sonda RAW antes de concluir."
            )
            aggregate_details["manual_next_steps"] = [
                f"Sonda RAW: nc -z -v -w3 {target} {p['port']} 2>&1" for p in tcpwrapped_ports
            ] + [
                f"Banner grab: ncat -v -w3 {target} {p['port']} </dev/null" for p in tcpwrapped_ports
            ] + [
                f"nmap -sV -Pn --version-all -p {p['port']} {target}" for p in tcpwrapped_ports
            ]

        if not confirmed_ports:
            # Tudo tcpwrapped: não há porta confirmada — título honesto, info.
            findings.append({
                "title": f"Portas inconclusivas (tcpwrapped): {target} ({len(open_ports)} porta{'s' if len(open_ports) > 1 else ''})",
                "severity": "info",
                "risk_score": 1,
                "source_worker": "recon",
                "details": aggregate_details,
            })
        else:
            findings.append({
                "title": f"Portas abertas detectadas: {target} ({len(confirmed_ports)} porta{'s' if len(confirmed_ports) > 1 else ''})",
                "severity": severity,
                "risk_score": 4 if interesting else 1,
                "source_worker": "recon",
                "details": aggregate_details,
            })

    # NSE vuln script results — parse port-contextual CVE blocks
    # Split output into per-port blocks so each CVE is linked to its port/service
    cve_pattern = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)

    # Build a map: port_info → [cve_ids found in its NSE block]
    # Strategy: split output on port header lines, then scan each block for CVEs
    port_block_pattern = re.compile(
        r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:[ \t]+([^\n|]+))?",
        re.MULTILINE,
    )

    # Find all port header positions
    port_blocks: list[tuple[int, int, str, str, str]] = []  # (start, port, proto, service, version)
    for m in port_block_pattern.finditer(stdout):
        port_blocks.append((m.start(), int(m.group(1)), m.group(2), m.group(3).strip(), (m.group(4) or "").strip()))

    # For each CVE in the full output, determine which port block it belongs to
    cve_port_map: dict[str, dict] = {}  # cve_id → port context dict
    for cve_m in cve_pattern.finditer(stdout):
        cve_id = cve_m.group(0).upper()
        cve_pos = cve_m.start()
        # Find the last port block that started before this CVE position
        port_ctx = {"port": None, "proto": "tcp", "service": "unknown", "version": ""}
        for (blk_start, port_num, proto, service, version) in reversed(port_blocks):
            if blk_start <= cve_pos:
                port_ctx = {"port": port_num, "proto": proto, "service": service, "version": version}
                break
        # Keep highest-context match (prefer port-linked over generic)
        if cve_id not in cve_port_map or port_ctx["port"] is not None:
            cve_port_map[cve_id] = port_ctx

    for cve_id, port_ctx in cve_port_map.items():
        port_num = port_ctx.get("port")
        service = port_ctx.get("service", "unknown")
        version = port_ctx.get("version", "")
        proto = port_ctx.get("proto", "tcp")

        # Build contextual evidence
        if port_num:
            port_label = f"porta {port_num}/{proto}"
            service_label = f"{service} {version}".strip() if version else service
            evidence = f"{cve_id} — {port_label} ({service_label}) em {target}"
        else:
            evidence = f"{cve_id} encontrado em output nmap para {target}"

        findings.append({
            "title": cve_id,
            "severity": "high",
            "risk_score": 7,
            "source_worker": "vuln",
            "details": {
                "node": "vuln",
                "step": step_name,
                "asset": target,
                "tool": "nmap",
                "evidence": evidence,
                "cve_id": cve_id,
                "port": port_num,
                "protocol": proto,
                "service": service,
                "service_version": version,
                "port_context": f"{port_num}/{proto} ({service_label})" if port_num else None,
                "owasp_category": "A06:2021 Vulnerable and Outdated Components",
            },
        })

    return findings


def _extract_nuclei_findings(
    parsed_result: Any, stdout: str, target: str, tool_name: str = "nuclei"
) -> list[dict[str, Any]]:
    """
    Parse nuclei JSON-lines output.
    Each line: {"template-id": "...", "info": {"name":..., "severity":..., "tags":[...]},
                "matched-at": "https://...", "type": "http", ...}
    """
    findings: list[dict[str, Any]] = []
    rows: list[dict] = []

    if isinstance(parsed_result, list):
        rows = [r for r in parsed_result if isinstance(r, dict)]
    elif isinstance(parsed_result, dict):
        rows = [parsed_result]

    # Also parse stdout as JSON-lines (handles cases where parsed_result is empty)
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and "template-id" in obj:
                rows.append(obj)
        except (json.JSONDecodeError, ValueError):
            pass

    for row in rows:
        template_id = str(row.get("template-id") or row.get("template") or "")
        raw_info = row.get("info")
        info = dict(raw_info) if isinstance(raw_info, dict) else {}
        name = str(info.get("name") or template_id)
        severity_raw = str(info.get("severity") or "info").lower()
        raw_tags = info.get("tags")
        if isinstance(raw_tags, str):
            tags = [part.strip() for part in raw_tags.split(",") if part.strip()]
        elif isinstance(raw_tags, (list, tuple, set)):
            tags = [str(part) for part in raw_tags if str(part)]
        else:
            tags = []
        matched_at = str(row.get("matched-at") or row.get("url") or target)
        result_type = str(row.get("type") or "")
        description = str(info.get("description") or "").strip()
        remediation = str(info.get("remediation") or "").strip()

        # Map nuclei severity
        severity_map = {
            "critical": "critical", "high": "high",
            "medium": "medium", "low": "low", "info": "info"
        }
        severity = severity_map.get(severity_raw, "info")
        risk_map = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
        risk_score = risk_map.get(severity, 1)

        # CVE in tags or template-id
        cve_match = re.search(r"CVE-\d{4}-\d+", template_id + " " + " ".join(tags), re.IGNORECASE)
        cve_id = cve_match.group(0).upper() if cve_match else None

        # ── CVSS score from nuclei classification block ────────────────────────
        # Nuclei templates include CVSS in info.classification.cvss-score
        # Example: {"info": {"classification": {"cvss-score": 9.8, "cvss-metrics": "CVSS:3.1/AV:N/..."}}}
        cvss_score: float | None = None
        try:
            _raw_cls = info.get("classification")
            _cls = dict(_raw_cls) if isinstance(_raw_cls, dict) else {}
            _cs_raw = (
                _cls.get("cvss-score")
                or _cls.get("cvss_score")
                or info.get("cvss-score")
                or info.get("cvss_score")
            )
            if _cs_raw is not None:
                cvss_score = float(_cs_raw)
        except (ValueError, TypeError):
            pass

        # ── Extracted result fields (matched content, curl output, etc.) ──────
        _raw_extracted = row.get("extracted-results")
        if _raw_extracted is None:
            _raw_extracted = row.get("extracted_results")
        if isinstance(_raw_extracted, dict):
            extracted_results: Any = dict(_raw_extracted)
        elif isinstance(_raw_extracted, (list, tuple, set)):
            # Nuclei's canonical JSONL schema uses a list of extracted strings.
            extracted_results = [str(value) for value in _raw_extracted]
        elif _raw_extracted in (None, ""):
            extracted_results = None
        else:
            extracted_results = [str(_raw_extracted)]
        curl_command = str(row.get("curl-command") or row.get("curl_command") or "").strip()

        # A bare "template X matched at Y" evidence string discards the ONE
        # field nuclei's `extracted-results` capture exists for: the specific
        # resource name (bucket, tenant id, subdomain, etc) the template
        # pulled out of the response. For a template like aws-bucket-takeover,
        # `matched_at` is where the REQUEST was sent (the domain/CDN whose
        # origin is misconfigured) -- it is NOT the vulnerable resource
        # itself, which is the extracted bucket name. Without surfacing that
        # distinction explicitly, the finding reads as "the domain is
        # takeover-able" (wrong and confusing for a takeover-tagged finding,
        # where readers reasonably expect a claimable subdomain/resource
        # name, not the apex host) when what's actually true is "this
        # domain's CDN origin points at a bucket that no longer exists."
        _extracted_str = (
            ", ".join(str(v) for v in extracted_results) if isinstance(extracted_results, list)
            else str(extracted_results) if extracted_results else ""
        )
        _evidence_bits = [f"Nuclei template {template_id} matched at {matched_at}"]
        if _extracted_str:
            _evidence_bits.append(f"recurso extraído: {_extracted_str}")
        reproduction_extra: list[str] = []
        if "takeover" in tags:
            if _extracted_str:
                _evidence_bits.append(
                    f"'{matched_at}' é o host onde a requisição foi feita (a origem/CDN "
                    f"cujo apontamento está órfão) — o recurso reivindicável é "
                    f"'{_extracted_str}', não o host em si."
                )
                reproduction_extra.append(
                    f"Verificar se o recurso '{_extracted_str}' está disponível para "
                    "registro por qualquer conta (ex.: head-bucket/HEAD request direto "
                    "ao provedor de nuvem, sem depender do domínio alvo) antes de "
                    "considerar a reivindicação confirmada — a resposta de erro "
                    "'não existe' isolada não prova disponibilidade global."
                )
            else:
                _evidence_bits.append(
                    "Template de takeover casou sem um recurso extraído explícito — "
                    "confirmar manualmente qual serviço/CNAME está órfão antes de reportar."
                )
        evidence_text = " · ".join(_evidence_bits)

        findings.append({
            "title": name or template_id,
            "severity": severity,
            "risk_score": risk_score,
            "source_worker": "vuln",
            "details": {
                "node": "vuln",
                "step": tool_name,
                "asset": matched_at,
                "tool": tool_name,
                "evidence": evidence_text,
                "template_id": template_id,
                "nuclei_tags": tags,
                "result_type": result_type,
                "description": description,
                "remediation": remediation,
                "cve_id": cve_id,
                "matched_at": matched_at,
                "owasp_category": _nuclei_tags_to_owasp(tags),
                "cvss": cvss_score,
                "curl_command": curl_command or None,
                "extracted_results": extracted_results or None,
                "reproduction_notes": reproduction_extra or None,
            },
        })

    return findings


def _nuclei_tags_to_owasp(tags: list[str]) -> str:
    tag_str = " ".join(str(t) for t in tags).lower()
    if "sqli" in tag_str or "sql" in tag_str:
        return "A03:2021 Injection"
    if "xss" in tag_str:
        return "A03:2021 Injection"
    if "lfi" in tag_str or "traversal" in tag_str:
        return "A01:2021 Broken Access Control"
    if "ssrf" in tag_str:
        return "A10:2021 Server-Side Request Forgery"
    if "exposure" in tag_str or "disclosure" in tag_str:
        return "A05:2021 Security Misconfiguration"
    if "auth" in tag_str or "bypass" in tag_str:
        return "A07:2021 Identification and Authentication Failures"
    if "cve" in tag_str:
        return "A06:2021 Vulnerable and Outdated Components"
    if "takeover" in tag_str:
        return "A05:2021 Security Misconfiguration"
    if "cors" in tag_str:
        return "A01:2021 Broken Access Control"
    return "A05:2021 Security Misconfiguration"


def _extract_theharvester_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse theHarvester text output — emails, hosts, IPs discovered."""
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    emails: list[str] = []
    hosts: list[str] = []
    ips: list[str] = []

    in_emails = in_hosts = in_ips = False
    for line in stdout.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if "[*] emails found" in lower or "emails found" in lower:
            in_emails, in_hosts, in_ips = True, False, False
            continue
        if "[*] hosts found" in lower or "ips found" in lower or "interesting" in lower:
            in_hosts, in_emails = True, False
            if "ips" in lower:
                in_ips, in_hosts = True, False
            continue
        if stripped.startswith("[") and not stripped.startswith("[*]"):
            in_emails = in_hosts = in_ips = False

        if in_emails and "@" in stripped and len(stripped) < 200:
            emails.append(stripped)
        elif in_hosts and "." in stripped and stripped and not stripped.startswith("---"):
            if not any(c in stripped for c in (" ", "/")):
                hosts.append(stripped)
        elif in_ips and re.match(r"^\d+\.\d+\.\d+\.\d+$", stripped):
            ips.append(stripped)

    if emails:
        findings.append({
            "title": f"E-mails corporativos expostos publicamente: {len(emails)} encontrados",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": "theharvester",
                "asset": target,
                "tool": "theharvester",
                "evidence": "\n".join(emails[:20]),
                "discovered_emails": emails[:50],
                "count": len(emails),
                "owasp_category": "A01:2021 Broken Access Control",
                "impact": "Emails corporativos expostos facilitam phishing dirigido, credential stuffing e engenharia social.",
                "remediation": "Avaliar exposição via OSINT periódico, treinar colaboradores e monitorar uso indevido de identidade.",
            },
        })

    if hosts:
        findings.append({
            "title": f"Hosts adicionais descobertos via OSINT: {len(hosts)} hospeito(s)",
            "severity": "info",
            "risk_score": 1,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": "theharvester",
                "asset": target,
                "tool": "theharvester",
                "evidence": "\n".join(hosts[:20]),
                "discovered_hosts": hosts[:100],
                "count": len(hosts),
            },
        })

    return findings


def _extract_gospider_hakrawler_findings(
    stdout: str, target: str, tool_name: str
) -> list[dict[str, Any]]:
    """Parse gospider/hakrawler URL output."""
    findings: list[dict[str, Any]] = []
    urls: list[str] = []
    sensitive: list[str] = []
    admin_paths: list[str] = []

    sensitive_patterns = re.compile(
        r"(password|passwd|secret|api.key|token|access_key|aws|s3|\.env|\.bak|\.sql|config|backup)",
        re.IGNORECASE,
    )
    admin_patterns = re.compile(
        r"(/admin|/api/|/internal|/manage|/dashboard|/login|/auth|/graphql|/wp-admin)",
        re.IGNORECASE,
    )

    for line in (stdout or "").splitlines():
        url = line.strip()
        if not url or not url.startswith("http"):
            # gospider adds prefixes like "[url]" or "[javascript]"
            m = re.search(r"https?://\S+", url)
            if m:
                url = m.group(0)
            else:
                continue
        urls.append(url)
        if sensitive_patterns.search(url):
            sensitive.append(url)
        if admin_patterns.search(url):
            admin_paths.append(url)

    if urls:
        findings.append({
            "title": f"URLs descobertas pelo crawler ({tool_name}): {len(urls)} endpoints",
            "severity": "info",
            "risk_score": 1,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(urls[:20]),
                "discovered_urls": urls[:200],
                "count": len(urls),
            },
        })
    if sensitive:
        findings.append({
            "title": f"Parâmetros/caminhos sensíveis detectados no crawl: {len(sensitive)} URLs",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(sensitive[:10]),
                "sensitive_urls": sensitive[:50],
                "owasp_category": "A05:2021 Security Misconfiguration",
            },
        })
    if admin_paths:
        findings.append({
            "title": f"Endpoints administrativos/API expostos: {len(admin_paths)} caminhos",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(admin_paths[:10]),
                "admin_paths": admin_paths[:50],
                "owasp_category": "A01:2021 Broken Access Control",
            },
        })

    return findings


def _extract_gitleaks_trufflehog_findings(
    stdout: str, target: str, tool_name: str
) -> list[dict[str, Any]]:
    """Parse gitleaks/trufflehog secret findings."""
    findings: list[dict[str, Any]] = []
    secrets: list[str] = []

    for line in (stdout or "").splitlines():
        lower = line.lower()
        if any(kw in lower for kw in (
            "secret", "token", "password", "api_key", "aws_access", "private_key",
            "credential", "auth", "leak", "found", "match"
        )):
            secrets.append(line.strip()[:300])

    if secrets:
        findings.append({
            "title": f"Possível vazamento de segredos detectado ({tool_name}): {len(secrets)} ocorrência(s)",
            "severity": "critical",
            "risk_score": 10,
            "source_worker": "vuln",
            "details": {
                "node": "vuln",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(secrets[:10]),
                "matches": secrets[:30],
                "owasp_category": "A02:2021 Cryptographic Failures / A07:2021 Identification and Authentication Failures",
                "impact": "Chaves de API, tokens e senhas expostos permitem acesso não autorizado imediato a sistemas internos.",
                "remediation": "Revogar imediatamente credenciais expostas, implementar git-secrets/pre-commit hooks e varredura periódica de repositórios.",
            },
        })

    return findings


def _extract_waybackurls_gau_findings(
    stdout: str, target: str, tool_name: str
) -> list[dict[str, Any]]:
    """Parse waybackurls / gau URL discovery output.

    Além de listar URLs descobertas, extrai nomes de parâmetros encontrados
    em URLs com padrões sensíveis e emite inject_to_state.known_parameters
    para que o workflow enfileire fuzzing automático (arjun/ffuf-params).
    """
    findings: list[dict[str, Any]] = []
    urls: list[str] = []
    interesting: list[str] = []

    _SENSITIVE_PARAM_RE = re.compile(
        r"[?&](id|user|pass(?:word)?|token|key|admin|redirect|debug|test|"
        r"secret|api|cmd|exec|file|path|url|query|search|q|name|"
        r"email|phone|code|ref|lang|page|sort|order|format|type)=",
        re.IGNORECASE,
    )

    for line in (stdout or "").splitlines():
        url = line.strip()
        if url.startswith("http"):
            urls.append(url)
            if _SENSITIVE_PARAM_RE.search(url):
                interesting.append(url)

    # Extrai nomes únicos de parâmetros das URLs interessantes
    discovered_params: list[str] = []
    if interesting:
        seen_params: set[str] = set()
        for url in interesting:
            parsed_url = url.split("?", 1)
            if len(parsed_url) < 2:
                continue
            for kv in re.split(r"[&;]", parsed_url[1]):
                param_name = kv.split("=")[0].strip().lower()
                if param_name and param_name not in seen_params:
                    seen_params.add(param_name)
                    discovered_params.append(param_name)
        discovered_params = discovered_params[:100]

    if urls:
        findings.append({
            "title": f"URLs históricas descobertas ({tool_name}): {len(urls)} endpoints",
            "severity": "info",
            "risk_score": 1,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": f"{len(urls)} URLs encontradas no histórico",
                "discovered_urls": urls[:200],
                "count": len(urls),
            },
        })
    if interesting:
        inject_to_state: dict[str, Any] = {}
        if discovered_params:
            inject_to_state["known_parameters"] = discovered_params
            inject_to_state["seed_param_fuzzing"] = True

        findings.append({
            "title": f"Parâmetros sensíveis em URLs históricas ({tool_name}): {len(interesting)} URLs",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "osint",
            "details": {
                "node": "osint",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(interesting[:10]),
                "sensitive_urls": interesting[:50],
                "discovered_parameters": discovered_params,
                "owasp_category": "A01:2021 Broken Access Control",
                "impact": (
                    "URLs históricas com parâmetros sensíveis podem indicar endpoints legados "
                    "com controles mais fracos. Parâmetros identificados devem ser fuzzados "
                    f"com arjun/ffuf-params: {', '.join(discovered_params[:10])}"
                ),
                "inject_to_state": inject_to_state,
                "manual_next_steps": [
                    f"Fuzzing de parâmetros: arjun -u {target} --include {','.join(discovered_params[:20])}",
                    f"Ffuf com wordlist focada nos params: {', '.join(discovered_params[:10])}",
                    "Verificar controle de acesso em endpoints com parâmetros id/user/admin",
                    "Testar IDOR: variar valores numéricos em parâmetros id/user",
                ],
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# ZAP parser — converts ZAP JSON alerts to platform findings
# ─────────────────────────────────────────────────────────────────────────────

def _extract_zap_findings(
    parsed: Any,
    stdout: str,
    target: str,
    tool_name: str = "zap_baseline",
) -> list[dict[str, Any]]:
    """
    Convert ZAP Automation Framework JSON report to platform Finding dicts.

    ZAP JSON report format (json-plus template):
    {
      "site": [
        {"alerts": [
          {
            "name": "...",
            "riskdesc": "High (Confirmed)",
            "confidence": "High",
            "desc": "...",
            "solution": "...",
            "reference": "...",
            "cweid": "79",
            "wascid": "8",
            "instances": [{"uri": "...", "evidence": "..."}],
            "count": 3
          }
        ]}
      ]
    }
    """
    findings: list[dict[str, Any]] = []

    # parsed_result might be the full JSON dict or just the alerts list
    alerts_data = None
    if isinstance(parsed, dict):
        if "alerts" in parsed:
            # Direct alerts dict from our zap_json parser
            alerts_data = parsed.get("alerts", [])
        elif "site" in parsed:
            # Full ZAP report format
            for site in (parsed.get("site") or []):
                if isinstance(site, list):
                    for s in site:
                        alerts_data = (alerts_data or []) + (s.get("alerts") or [])
                elif isinstance(site, dict):
                    alerts_data = (alerts_data or []) + (site.get("alerts") or [])

    # Fallback: try to parse stdout for JSON block
    if alerts_data is None and stdout:
        start = stdout.find("[ZAP-REPORT-START]")
        end = stdout.find("[ZAP-REPORT-END]")
        if start != -1 and end != -1:
            try:
                block = stdout[start + len("[ZAP-REPORT-START]"):end].strip()
                data = json.loads(block)
                alerts_data = data.get("alerts", [])
            except (json.JSONDecodeError, AttributeError):
                pass

    if not alerts_data:
        return findings

    severity_map = {
        "high": "high",
        "medium": "medium",
        "low": "low",
        "informational": "info",
        "info": "info",
        "false positive": "info",
    }
    risk_score_map = {"high": 7, "medium": 5, "low": 2, "info": 1}

    for alert in alerts_data:
        if not isinstance(alert, dict):
            continue

        name = str(alert.get("title") or alert.get("name") or "").strip()
        if not name:
            continue

        risk_desc = str(alert.get("riskdesc") or alert.get("risk") or "Informational")
        risk_level = risk_desc.split(" ")[0].lower()
        severity = severity_map.get(risk_level, "low")
        risk_score = risk_score_map.get(severity, 2)

        evidence = str(alert.get("evidence") or "")[:1000]
        uri = str(alert.get("uri") or target)
        description = str(alert.get("description") or alert.get("desc") or "")
        solution = str(alert.get("solution") or "")
        reference = str(alert.get("reference") or "")
        cwe = str(alert.get("cwe") or alert.get("cweid") or "")
        count = int(alert.get("count") or 1)

        # Compute domain from target or URI
        domain = target
        if uri and uri.startswith("http"):
            from urllib.parse import urlparse as _urlparse
            try:
                domain = _urlparse(uri).hostname or target
            except Exception:
                pass

        title = f"[ZAP] {name}"

        findings.append({
            "title": title[:500],
            "severity": severity,
            "risk_score": risk_score,
            "details": {
                "tool": tool_name,
                "asset": target,
                "zap_alert_name": name,
                "risk": risk_desc,
                "confidence": str(alert.get("confidence") or "Medium"),
                "description": description[:2000],
                "solution": solution[:1000],
                "reference": reference[:500],
                "cwe_id": cwe,
                "evidence": evidence,
                "uri": uri[:500],
                "instance_count": count,
                "owasp_category": _zap_cwe_to_owasp(cwe),
                "source": "zap",
            },
        })

    return findings


def _zap_cwe_to_owasp(cwe_id: str) -> str:
    """Map CWE ID to OWASP Top 10 2021 category."""
    mapping = {
        "79": "A03:2021 Injection (XSS)",
        "89": "A03:2021 Injection (SQLi)",
        "78": "A03:2021 Injection (Command Injection)",
        "22": "A01:2021 Broken Access Control (Path Traversal)",
        "352": "A01:2021 Broken Access Control (CSRF)",
        "601": "A01:2021 Broken Access Control (Open Redirect)",
        "200": "A02:2021 Cryptographic Failures (Information Exposure)",
        "319": "A02:2021 Cryptographic Failures (Cleartext Transmission)",
        "16": "A05:2021 Security Misconfiguration",
        "693": "A05:2021 Security Misconfiguration (Missing Security Headers)",
        "1021": "A04:2021 Insecure Design (Clickjacking/X-Frame-Options)",
        "614": "A02:2021 Cryptographic Failures (Insecure Cookie)",
        "1004": "A02:2021 Cryptographic Failures (Cookie without HttpOnly)",
    }
    return mapping.get(str(cwe_id).strip(), f"CWE-{cwe_id}" if cwe_id else "")


# ─────────────────────────────────────────────────────────────────────────────
# LinkFinder parser — JS endpoint extractor
# ─────────────────────────────────────────────────────────────────────────────

def _extract_linkfinder_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse linkfinder output — extracts API endpoints from JS bundles.

    LinkFinder outputs one URL/path per line, with optional context:
      /api/v1/users
      /api/v2/admin/config
      https://internal.example.com/api/token
    """
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    endpoints: list[str] = []
    sensitive_endpoints: list[str] = []
    api_endpoints: list[str] = []

    _sensitive_patterns = re.compile(
        r"(admin|config|secret|token|key|auth|login|password|internal|private|debug|test|upload|webhook|graphql)",
        re.IGNORECASE,
    )
    _api_patterns = re.compile(r"/api/|/v\d+/|/rest/|/graphql|/swagger|/openapi", re.IGNORECASE)

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Accept paths (/api/...) and full URLs
        if line.startswith("/") or line.startswith("http"):
            endpoints.append(line)
            if _sensitive_patterns.search(line):
                sensitive_endpoints.append(line)
            if _api_patterns.search(line):
                api_endpoints.append(line)

    if endpoints:
        findings.append({
            "title": f"JS Endpoint Analysis: {len(endpoints)} endpoints extraídos de bundles JS",
            "severity": "info",
            "risk_score": 2,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": "linkfinder",
                "asset": target,
                "tool": "linkfinder",
                "evidence": f"{len(endpoints)} endpoints encontrados em bundles JS do target",
                "discovered_endpoints": endpoints[:200],
                "count": len(endpoints),
                "owasp_category": "A01:2021 Broken Access Control",
            },
        })

    if sensitive_endpoints:
        findings.append({
            "title": f"Endpoints Sensíveis em JS: {len(sensitive_endpoints)} rotas com padrões críticos",
            "severity": "medium",
            "risk_score": 6,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": "linkfinder",
                "asset": target,
                "tool": "linkfinder",
                "evidence": "\n".join(sensitive_endpoints[:10]),
                "sensitive_endpoints": sensitive_endpoints[:50],
                "impact": (
                    "Endpoints com padrões sensíveis (admin, token, key, secret) descobertos em "
                    "bundles JS de produção — podem revelar rotas não documentadas ou "
                    "endpoints de administração acessíveis sem autenticação."
                ),
                "owasp_category": "A05:2021 Security Misconfiguration",
                "remediation": (
                    "Remover rotas sensíveis de bundles JS de produção. "
                    "Verificar se endpoints /api/admin/* exigem autenticação. "
                    "Considerar split code loading para ocultar rotas administrativas."
                ),
            },
        })

    if api_endpoints:
        findings.append({
            "title": f"API Endpoints Descobertos em JS: {len(api_endpoints)} rotas de API",
            "severity": "low",
            "risk_score": 3,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": "linkfinder",
                "asset": target,
                "tool": "linkfinder",
                "evidence": "\n".join(api_endpoints[:10]),
                "api_endpoints": api_endpoints[:100],
                "impact": "Mapa de superfície de API extraído — usar como input para P16 (API Input Review).",
                "owasp_category": "A01:2021 Broken Access Control",
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Subdomain discovery tools (subfinder / findomain / assetfinder / alterx / shuffledns / dnsx)
# ─────────────────────────────────────────────────────────────────────────────

def _extract_subdomain_discovery_findings(
    stdout: str, target: str, tool_name: str
) -> list[dict[str, Any]]:
    """Parse one-subdomain-per-line output from subfinder, findomain, assetfinder, alterx, dnsx, shuffledns."""
    findings: list[dict[str, Any]] = []
    subdomains: list[str] = []
    for line in (stdout or "").splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#") or " " in s:
            continue
        # Accept hostnames and IPs; reject URLs (have ://)
        if "://" in s:
            try:
                from urllib.parse import urlparse as _up
                s = _up(s).hostname or ""
            except Exception:
                continue
        if s and "." in s and len(s) < 255:
            subdomains.append(s)

    if not subdomains:
        return findings

    root = target.lower().lstrip("*.")
    new_subs = [s for s in subdomains if s != root and s.endswith(f".{root}")]

    if subdomains:
        findings.append({
            "title": f"Subdomínios descobertos ({tool_name})",
            "severity": "info",
            "risk_score": 2,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(subdomains[:30]),
                "discovered_subdomains": subdomains[:500],
                "count": len(subdomains),
                "new_subdomains": new_subs[:100],
            },
        })

    # High-value subdomain patterns — admin, dev, staging, API surfaces
    _HV_PATTERNS = re.compile(
        r"(admin|api|dev|staging|hml|test|internal|intranet|auth|sso|jenkins|"
        r"gitlab|grafana|kibana|portainer|rancher|vault|consul|redis|mongo|"
        r"elastic|kafka|rabbitmq|flower|harbor|registry|nexus|jira|confluence)",
        re.IGNORECASE,
    )
    hv = [s for s in subdomains if _HV_PATTERNS.search(s)]
    if hv:
        findings.append({
            "title": f"Subdomínios de alto valor descobertos ({tool_name})",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(hv[:20]),
                "high_value_subdomains": hv[:100],
                "owasp_category": "A05:2021 Security Misconfiguration",
                "impact": "Subdomínios de infraestrutura expostos podem conter painéis administrativos, serviços internos e interfaces de gestão sem autenticação forte.",
            },
        })

    # Feature 3 — Exposição de ambiente NÃO-PRODUTIVO (dev/staging/homolog/uat/
    # test/qa/sandbox). Classe de achado dedicada: pré-produção exposta à internet
    # é risco real e distinto (auth mais fraca, debug ligado, dados de teste,
    # versões não-hardened). Ex.: dev-api-igreen-bank, dev-fatura.
    _NONPROD_RE = re.compile(
        r"(^|[.\-])(dev|develop|development|staging|stg|hml|homolog(?:acao)?|uat|"
        r"qa|teste?|sandbox|preprod|pre-prod|beta|demo)([.\-]|$)",
        re.IGNORECASE,
    )
    nonprod = sorted({s for s in subdomains if _NONPROD_RE.search(s)})
    if nonprod:
        findings.append({
            "title": "Ambiente não-produtivo exposto à internet",
            "severity": "medium",
            "risk_score": 6,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": "\n".join(nonprod[:30]),
                "nonprod_subdomains": nonprod[:200],
                "nonprod_count": len(nonprod),
                "finding_class": "nonprod_exposure",
                "owasp_category": "A05:2021 Security Misconfiguration",
                "impact": (
                    "Ambientes de desenvolvimento/homologação acessíveis publicamente "
                    "costumam ter autenticação mais fraca, debug habilitado, dados de "
                    "teste/produção e versões sem hardening — caminho comum de entrada."
                ),
                "remediation": (
                    "Restrinja o acesso a ambientes não-produtivos (VPN/allowlist de IP), "
                    "remova debug/stack traces, e garanta que não contenham dados reais."
                ),
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Parameter discovery (arjun / paramspider)
# ─────────────────────────────────────────────────────────────────────────────

def _extract_param_discovery_findings(
    stdout: str, target: str, tool_name: str
) -> list[dict[str, Any]]:
    """Parse arjun JSON output or paramspider one-URL-per-line output."""
    findings: list[dict[str, Any]] = []

    # arjun JSON: {"https://target.com/path": ["param1", "param2", ...], ...}
    # or list of {url, params} dicts
    parsed_json = None
    try:
        parsed_json = json.loads((stdout or "").strip())
    except (json.JSONDecodeError, ValueError):
        pass

    params_by_url: dict[str, list[str]] = {}

    if isinstance(parsed_json, dict):
        for url, params in parsed_json.items():
            if isinstance(params, list):
                params_by_url[str(url)] = [str(p) for p in params]
    elif isinstance(parsed_json, list):
        for item in parsed_json:
            if isinstance(item, dict):
                url = str(item.get("url") or item.get("endpoint") or "")
                params = list(item.get("params") or item.get("parameters") or [])
                if url and params:
                    params_by_url[url] = [str(p) for p in params]

    # paramspider / text fallback: one URL-with-params per line
    if not params_by_url:
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line or not line.startswith("http"):
                continue
            if "?" in line or "&" in line:
                from urllib.parse import urlparse as _up2, parse_qs as _pq
                try:
                    _p = _up2(line)
                    _params = list(_pq(_p.query).keys())
                    if _params:
                        base = f"{_p.scheme}://{_p.netloc}{_p.path}"
                        params_by_url.setdefault(base, []).extend(_params)
                except Exception:
                    pass

    if not params_by_url:
        return findings

    all_params: list[str] = []
    for ps in params_by_url.values():
        all_params.extend(ps)
    unique_params = list(dict.fromkeys(all_params))

    # Flag injection-relevant parameters
    _INJECT_PATTERNS = re.compile(
        r"^(id|user|uid|username|email|name|search|q|query|url|redirect|"
        r"file|path|page|lang|locale|callback|return|next|ref|token|key|"
        r"debug|admin|cmd|exec|input|data|payload|format|type|action|"
        r"order|sort|filter|limit|offset|start|end|from|to|cat|category)$",
        re.IGNORECASE,
    )
    injectable = [p for p in unique_params if _INJECT_PATTERNS.match(p)]

    findings.append({
        "title": f"Parâmetros HTTP descobertos ({tool_name}): {len(unique_params)} parâmetros em {len(params_by_url)} endpoints",
        "severity": "info",
        "risk_score": 2,
        "source_worker": "recon",
        "details": {
            "node": "recon",
            "step": tool_name,
            "asset": target,
            "tool": tool_name,
            "evidence": f"{len(unique_params)} parâmetros: {', '.join(unique_params[:20])}",
            "parameters_by_url": {k: v for k, v in list(params_by_url.items())[:50]},
            "all_parameters": unique_params[:200],
            "count": len(unique_params),
        },
    })

    if injectable:
        findings.append({
            "title": f"Parâmetros injetáveis detectados ({tool_name}): {len(injectable)} candidatos a SQLi/XSS/SSRF",
            "severity": "medium",
            "risk_score": 6,
            "source_worker": "recon",
            "details": {
                "node": "recon",
                "step": tool_name,
                "asset": target,
                "tool": tool_name,
                "evidence": f"Parâmetros de alto risco: {', '.join(injectable[:15])}",
                "injectable_parameters": injectable[:50],
                "owasp_category": "A03:2021 Injection",
                "impact": "Parâmetros como id, user, url, redirect, file, cmd são vetores primários de injeção. Requerem testes ativos (sqlmap, dalfox) nas fases P10/P12.",
                "remediation": "Validar e sanitizar todos os parâmetros de entrada. Usar prepared statements para SQL. Implementar allowlist de valores para parâmetros de redirecionamento.",
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# WPScan — WordPress vulnerability scanner
# ─────────────────────────────────────────────────────────────────────────────

def _extract_wpscan_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse wpscan JSON output (wpscan --format json).

    wpscan JSON structure:
    {
      "target_url": "https://...",
      "version": {"number": "6.4.1", "vulnerabilities": [...]},
      "plugins": {"plugin-slug": {"vulnerabilities": [...], "version": {...}}},
      "themes": {"theme-slug": {"vulnerabilities": [...]}},
      "users": [{"username": "admin", ...}],
      "interesting_findings": [{"type": "...", "url": "...", "interesting_entries": [...]}]
    }
    """
    findings: list[dict[str, Any]] = []

    data: dict = {}
    try:
        data = json.loads((stdout or "").strip())
    except (json.JSONDecodeError, ValueError):
        # Try to find JSON block in mixed output
        m = re.search(r"\{.*\}", stdout or "", re.DOTALL)
        if m:
            try:
                data = json.loads(m.group(0))
            except Exception:
                pass

    if not data:
        return findings

    target_url = str(data.get("target_url") or target)

    # WordPress version
    version_info = dict(data.get("version") or {})
    wp_version = str(version_info.get("number") or "")
    if wp_version:
        wp_vulns = list(version_info.get("vulnerabilities") or [])
        sev = "high" if wp_vulns else "info"
        findings.append({
            "title": f"WordPress {wp_version} detectado{f' ({len(wp_vulns)} CVE(s))' if wp_vulns else ''}",
            "severity": sev,
            "risk_score": 7 if wp_vulns else 1,
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "wpscan", "asset": target_url, "tool": "wpscan",
                "evidence": f"WP {wp_version}" + (f" — {len(wp_vulns)} vulnerabilidades" if wp_vulns else ""),
                "wordpress_version": wp_version,
                "version_vulnerabilities": wp_vulns[:10],
                "owasp_category": "A06:2021 Vulnerable and Outdated Components",
            },
        })
        for vuln in wp_vulns[:20]:
            cve = str(vuln.get("references", {}).get("cve", [""]) or [""])[0] if isinstance(vuln.get("references", {}).get("cve"), list) else ""
            findings.append({
                "title": str(vuln.get("title") or f"WP Core CVE {cve}")[:300],
                "severity": "high",
                "risk_score": 8,
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": "wpscan", "asset": target_url, "tool": "wpscan",
                    "evidence": str(vuln.get("title") or ""),
                    "cve_id": f"CVE-{cve}" if cve else None,
                    "fixed_in": str(vuln.get("fixed_in") or ""),
                    "owasp_category": "A06:2021 Vulnerable and Outdated Components",
                },
            })

    # Plugins with vulnerabilities
    plugins = dict(data.get("plugins") or {})
    for slug, plug_data in list(plugins.items())[:50]:
        if not isinstance(plug_data, dict):
            continue
        plug_vulns = list(plug_data.get("vulnerabilities") or [])
        if not plug_vulns:
            continue
        plug_version = str((plug_data.get("version") or {}).get("number") or "")
        for vuln in plug_vulns[:10]:
            cve_list = (vuln.get("references") or {}).get("cve") or []
            cve = f"CVE-{cve_list[0]}" if cve_list else None
            findings.append({
                "title": str(vuln.get("title") or f"Plugin {slug} vulnerável")[:300],
                "severity": "high",
                "risk_score": 8,
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": "wpscan", "asset": target_url, "tool": "wpscan",
                    "evidence": f"Plugin {slug} {plug_version}: {vuln.get('title', '')}",
                    "plugin_slug": slug, "plugin_version": plug_version,
                    "cve_id": cve, "fixed_in": str(vuln.get("fixed_in") or ""),
                    "owasp_category": "A06:2021 Vulnerable and Outdated Components",
                },
            })

    # Usernames (enumeration)
    users = list(data.get("users") or {})
    if users:
        usernames = [str(u.get("username") or u) for u in users if u][:20]
        findings.append({
            "title": f"Usernames WordPress enumerados: {', '.join(usernames[:5])}{'…' if len(usernames) > 5 else ''}",
            "severity": "medium",
            "risk_score": 5,
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "wpscan", "asset": target_url, "tool": "wpscan",
                "evidence": f"Usuários descobertos via wpscan: {', '.join(usernames)}",
                "discovered_users": usernames,
                "owasp_category": "A07:2021 Identification and Authentication Failures",
                "impact": "Usernames expostos permitem ataques direcionados de brute-force contra /wp-login.php.",
            },
        })

    # Interesting findings (backup files, XML-RPC, readme, etc.)
    interesting = list(data.get("interesting_findings") or [])
    for item in interesting[:20]:
        if not isinstance(item, dict):
            continue
        itype = str(item.get("type") or "")
        iurl = str(item.get("url") or target_url)
        entries = list(item.get("interesting_entries") or [])
        sev = "medium" if itype in ("xmlrpc", "backup", "readme") else "low"
        findings.append({
            "title": f"WordPress: {itype} exposto em {iurl}",
            "severity": sev,
            "risk_score": 5 if sev == "medium" else 2,
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "wpscan", "asset": iurl, "tool": "wpscan",
                "evidence": "\n".join(str(e) for e in entries[:5]),
                "finding_type": itype,
                "url": iurl,
                "owasp_category": "A05:2021 Security Misconfiguration",
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# TLS/SSL testers (testssl / sslscan)
# ─────────────────────────────────────────────────────────────────────────────

def _extract_testssl_findings(
    stdout: str, target: str, tool_name: str = "testssl"
) -> list[dict[str, Any]]:
    """Parse testssl.sh or sslscan text output.

    testssl uses severity labels: CRITICAL, HIGH, MEDIUM, LOW, INFO, OK, WARN
    sslscan uses: SSLv2, SSLv3, BEAST, POODLE, Heartbleed, etc.
    """
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    # Try JSON first (testssl --jsonfile or --json flag)
    try:
        data = json.loads(stdout.strip())
        if isinstance(data, dict):
            for _id, result in (data.get("scanResult") or [{}])[0].items() if isinstance((data.get("scanResult") or [{}])[0], dict) else []:
                sev_raw = str(result.get("severity") or "").upper()
                finding_str = str(result.get("finding") or "")
                if sev_raw in ("CRITICAL", "HIGH") and finding_str and "not vulnerable" not in finding_str.lower():
                    sev = "critical" if sev_raw == "CRITICAL" else "high"
                    findings.append({
                        "title": f"TLS: {_id} — {finding_str[:120]}",
                        "severity": sev, "risk_score": 9 if sev == "critical" else 7,
                        "source_worker": "vuln",
                        "details": {
                            "node": "vuln", "step": tool_name, "asset": target, "tool": tool_name,
                            "evidence": finding_str[:500], "testssl_id": _id,
                            "owasp_category": "A02:2021 Cryptographic Failures",
                        },
                    })
        if findings:
            return findings
    except (json.JSONDecodeError, ValueError, IndexError, TypeError):
        pass

    # Text output parsing
    # testssl: "VULNERABLE_ID      CRITICAL  finding text"
    # sslscan headers like "SSLv3 enabled", "BEAST:", "Heartbleed:"

    _SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "warn": "low"}
    _VULN_PATTERNS = [
        (re.compile(r"HEARTBLEED", re.I), "critical", "Heartbleed (CVE-2014-0160) — informação de memória exposta"),
        (re.compile(r"POODLE", re.I), "high", "POODLE attack — SSLv3 downgrade"),
        (re.compile(r"BEAST", re.I), "medium", "BEAST attack — CBC cipher vulnerability"),
        (re.compile(r"CRIME", re.I), "high", "CRIME attack — TLS compression"),
        (re.compile(r"BREACH", re.I), "medium", "BREACH attack — HTTP compression"),
        (re.compile(r"FREAK", re.I), "high", "FREAK attack — export cipher downgrade"),
        (re.compile(r"LOGJAM", re.I), "high", "LOGJAM attack — DH parameter weakness"),
        (re.compile(r"ROBOT", re.I), "high", "ROBOT attack — RSA PKCS#1 v1.5 oracle"),
        (re.compile(r"SSLv2.*enabled|enabled.*SSLv2", re.I), "critical", "SSLv2 habilitado — protocolo obsoleto"),
        (re.compile(r"SSLv3.*enabled|enabled.*SSLv3", re.I), "high", "SSLv3 habilitado — POODLE attack possível"),
        (re.compile(r"TLSv1\.0.*enabled|TLS 1\.0.*enabled", re.I), "medium", "TLS 1.0 habilitado — protocolo deprecated"),
        (re.compile(r"RC4|DES\b|3DES|EXPORT|NULL cipher|ANON", re.I), "high", "Cipher fraco ou inseguro habilitado"),
        (re.compile(r"self.signed|self signed", re.I), "medium", "Certificado autoassinado"),
        (re.compile(r"certificate.*expired|expired.*certificate", re.I), "high", "Certificado TLS expirado"),
        (re.compile(r"OCSP stapling.*not supported", re.I), "low", "OCSP Stapling não suportado"),
    ]

    seen: set[str] = set()
    for pattern, sev, title in _VULN_PATTERNS:
        if pattern.search(stdout):
            key = title[:50]
            if key not in seen:
                seen.add(key)
                findings.append({
                    "title": f"TLS/{tool_name}: {title}",
                    "severity": sev,
                    "risk_score": {"critical": 9, "high": 7, "medium": 5, "low": 3}.get(sev, 3),
                    "source_worker": "vuln",
                    "details": {
                        "node": "vuln", "step": tool_name, "asset": target, "tool": tool_name,
                        "evidence": pattern.pattern,
                        "owasp_category": "A02:2021 Cryptographic Failures",
                        "remediation": "Desabilitar protocolos e ciphers inseguros. Configurar TLS 1.2+ com ciphers modernos (AES-GCM, ChaCha20-Poly1305).",
                    },
                })

    # testssl structured lines: "ID  SEVERITY  finding"
    line_pattern = re.compile(r"^\s*(\w[\w_-]*)\s+(CRITICAL|HIGH|MEDIUM|WARN|LOW)\s+(.+)$", re.MULTILINE)
    for m in line_pattern.finditer(stdout):
        tid, sev_raw, finding = m.group(1), m.group(2).lower(), m.group(3).strip()
        if "not vulnerable" in finding.lower() or "OK" in finding or finding.startswith("--"):
            continue
        sev = _SEVERITY_MAP.get(sev_raw, "low")
        key = f"{tid}:{finding[:40]}"
        if key not in seen:
            seen.add(key)
            findings.append({
                "title": f"TLS/{tool_name} [{tid}]: {finding[:150]}",
                "severity": sev,
                "risk_score": {"critical": 9, "high": 7, "medium": 5, "low": 3}.get(sev, 3),
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": tool_name, "asset": target, "tool": tool_name,
                    "evidence": finding[:500], "testssl_id": tid,
                    "owasp_category": "A02:2021 Cryptographic Failures",
                },
            })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# JWT Tool parser
# ─────────────────────────────────────────────────────────────────────────────

def _extract_jwt_tool_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse jwt_tool output — alg:none, key confusion, weak secrets."""
    findings: list[dict[str, Any]] = []
    if not stdout:
        return findings

    _ATTACK_PATTERNS = [
        (re.compile(r"alg.*none.*success|none.*attack.*success|\[FOUND\].*none", re.I),
         "critical", "JWT Algorithm None — autenticação completamente bypassada",
         "Servidor aceita JWT com alg=none — qualquer token não assinado é válido. "
         "Atacante pode forjar qualquer identidade sem conhecer a chave secreta.",
         "CVE-2015-9235"),
        (re.compile(r"key.*confusion.*success|RS256.*HS256.*success|\[FOUND\].*confusion", re.I),
         "critical", "JWT Key Confusion (RS256→HS256) — bypass de verificação de assinatura",
         "Servidor trata chave pública RSA como segredo HMAC. Atacante usa chave pública "
         "para assinar tokens HS256 válidos.",
         None),
        (re.compile(r"weak.*secret.*found|cracked.*secret|\[FOUND\].*secret|jwt.*secret.*found", re.I),
         "critical", "JWT Secret Fraco — chave descoberta por brute-force",
         "Segredo HMAC do JWT é fraco e foi descoberto. Atacante pode forjar tokens válidos.",
         None),
        (re.compile(r"jwks.*inject|\[FOUND\].*jwks|jku.*inject", re.I),
         "high", "JWT JKU/JWKS Injection — chave de verificação controlada pelo atacante",
         "Servidor carrega chave pública do URL no header JWT (jku/x5u). "
         "Atacante fornece URL próprio com chave controlada.",
         None),
        (re.compile(r"kid.*inject|\[FOUND\].*kid|sql.*kid|path.*traversal.*kid", re.I),
         "high", "JWT Kid Injection — parâmetro kid explorável (SQLi/LFI)",
         "Campo kid do JWT header não sanitizado — pode ser usado para injeção SQL ou LFI.",
         None),
        (re.compile(r"expired.*accepted|exp.*not.*verified|expiry.*bypass", re.I),
         "high", "JWT Expiry Não Verificado — tokens expirados aceitos",
         "Servidor não verifica campo exp do JWT. Tokens expirados permanecem válidos indefinidamente.",
         None),
    ]

    for pattern, sev, title, impact, cve in _ATTACK_PATTERNS:
        if pattern.search(stdout):
            findings.append({
                "title": title,
                "severity": sev,
                "risk_score": 10 if sev == "critical" else 8,
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": "jwt_tool", "asset": target, "tool": "jwt_tool",
                    "evidence": stdout[:800],
                    "impact": impact,
                    "cve_id": cve,
                    "owasp_category": "A07:2021 Identification and Authentication Failures",
                    "remediation": "Verificar e forçar algoritmo esperado. Nunca aceitar alg=none. Usar segredos longos e aleatórios (256+ bits). Validar exp, iat, iss em todas as requisições.",
                },
            })

    if not findings and stdout.strip():
        # Generic: jwt_tool ran but no specific attack found — still log as candidate
        if "vulnerable" in stdout.lower() or "[+]" in stdout or "success" in stdout.lower():
            findings.append({
                "title": f"JWT — possível vulnerabilidade detectada pelo jwt_tool",
                "severity": "high",
                "risk_score": 7,
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": "jwt_tool", "asset": target, "tool": "jwt_tool",
                    "evidence": stdout[:600],
                    "owasp_category": "A07:2021 Identification and Authentication Failures",
                },
            })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# SAST tools (semgrep / bandit / trivy)
# ─────────────────────────────────────────────────────────────────────────────

def _extract_semgrep_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse semgrep JSON output."""
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads((stdout or "").strip())
    except (json.JSONDecodeError, ValueError):
        return findings

    results = list(data.get("results") or [])
    sev_map = {"error": "high", "warning": "medium", "info": "low"}

    for item in results[:100]:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "")
        msg = str(item.get("extra", {}).get("message") or item.get("message") or check_id)
        sev_raw = str(item.get("extra", {}).get("severity") or item.get("severity") or "warning").lower()
        sev = sev_map.get(sev_raw, "medium")
        path = str(item.get("path") or "")
        line = item.get("start", {}).get("line") or ""
        findings.append({
            "title": f"[semgrep] {msg[:200]}",
            "severity": sev,
            "risk_score": {"high": 7, "medium": 5, "low": 2}.get(sev, 2),
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "semgrep", "asset": target, "tool": "semgrep",
                "evidence": f"{path}:{line} — {msg[:300]}",
                "check_id": check_id, "file_path": path, "line": line,
                "owasp_category": "A03:2021 Injection",
            },
        })
    return findings


def _extract_bandit_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse bandit JSON output (Python SAST)."""
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads((stdout or "").strip())
    except (json.JSONDecodeError, ValueError):
        return findings

    results = list(data.get("results") or [])
    sev_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

    for item in results[:100]:
        if not isinstance(item, dict):
            continue
        issue_text = str(item.get("issue_text") or "")
        sev_raw = str(item.get("issue_severity") or "LOW").upper()
        sev = sev_map.get(sev_raw, "low")
        test_id = str(item.get("test_id") or "")
        filename = str(item.get("filename") or "")
        line_no = item.get("line_number") or ""
        findings.append({
            "title": f"[bandit] {test_id}: {issue_text[:180]}",
            "severity": sev,
            "risk_score": {"high": 7, "medium": 4, "low": 2}.get(sev, 2),
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "bandit", "asset": target, "tool": "bandit",
                "evidence": f"{filename}:{line_no} — {issue_text[:400]}",
                "test_id": test_id, "file_path": filename, "line": line_no,
                "cwe": str(item.get("issue_cwe", {}).get("id") or ""),
                "owasp_category": "A03:2021 Injection",
            },
        })
    return findings


def _extract_trivy_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse trivy JSON output (container/IaC/package vulnerabilities)."""
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads((stdout or "").strip())
    except (json.JSONDecodeError, ValueError):
        return findings

    # trivy JSON: {"Results": [{"Target": "...", "Vulnerabilities": [...]}]}
    results = list(data.get("Results") or data.get("results") or [])
    sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

    for result in results:
        if not isinstance(result, dict):
            continue
        scan_target = str(result.get("Target") or target)
        vulns = list(result.get("Vulnerabilities") or [])
        for v in vulns[:50]:
            if not isinstance(v, dict):
                continue
            vuln_id = str(v.get("VulnerabilityID") or "")
            pkg = str(v.get("PkgName") or "")
            inst_ver = str(v.get("InstalledVersion") or "")
            fixed_ver = str(v.get("FixedVersion") or "")
            title = str(v.get("Title") or vuln_id)
            sev_raw = str(v.get("Severity") or "LOW").upper()
            sev = sev_map.get(sev_raw, "low")
            cvss = None
            try:
                cvss = float((v.get("CVSS") or {}).get("nvd", {}).get("V3Score") or 0) or None
            except (TypeError, ValueError):
                pass

            findings.append({
                "title": f"[trivy] {title[:200]}",
                "severity": sev,
                "risk_score": {"critical": 10, "high": 8, "medium": 5, "low": 2}.get(sev, 2),
                "source_worker": "vuln",
                "details": {
                    "node": "vuln", "step": "trivy", "asset": scan_target, "tool": "trivy",
                    "evidence": f"{pkg} {inst_ver} → {vuln_id}" + (f" (fix: {fixed_ver})" if fixed_ver else ""),
                    "cve_id": vuln_id if vuln_id.startswith("CVE-") else None,
                    "package": pkg, "installed_version": inst_ver, "fixed_version": fixed_ver,
                    "cvss": cvss,
                    "owasp_category": "A06:2021 Vulnerable and Outdated Components",
                },
            })
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Port scanners (naabu / masscan)
# ─────────────────────────────────────────────────────────────────────────────

_CLOUDFLARE_PROXY_PORTS = frozenset({2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880})

# IP ranges publicados pela Cloudflare (https://www.cloudflare.com/ips-v4).
# Usado como fallback quando o state_data ainda não tem informação CDN
# (naabu roda em P02, antes do WhatWeb/httpx em P06 que detectam o CDN).
_CLOUDFLARE_IP_NETWORKS: list[ipaddress.IPv4Network] = [
    ipaddress.ip_network(r) for r in (
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "104.16.0.0/13", "104.24.0.0/14",
        "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
        "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20",
        "188.114.96.0/20", "190.93.240.0/20",
        "197.234.240.0/22", "198.41.128.0/17",
    )
]


def _is_cloudflare_ip(host: str) -> bool:
    """Retorna True se o host (endereço IPv4) pertence a um range Cloudflare."""
    try:
        addr = ipaddress.IPv4Address(host)
        return any(addr in net for net in _CLOUDFLARE_IP_NETWORKS)
    except ValueError:
        return False


def _resolve_cdn_context_from_state(scan_state: dict[str, Any] | None, target: str) -> dict[str, Any]:
    """Extrai contexto CDN/WAF do state do scan para o target dado.

    Consulta preflight (httpx probe) e edge_control_detected global para
    determinar se o IP do target pertence a um CDN/WAF proxy.
    """
    if not scan_state:
        return {}
    preflight = dict(scan_state.get("preflight") or {})
    targets_data = dict(preflight.get("targets") or {})
    # Normaliza o target para busca (remove esquema, fragmento)
    host = target.split("#")[0].split("://")[-1].split("/")[0]
    target_info = targets_data.get(host) or targets_data.get(target) or {}
    # Consulta flags do httpx probe no preflight
    is_cdn = bool(target_info.get("cdn")) or bool(scan_state.get("edge_control_detected"))
    is_cloudflare = any(
        "cloudflare" in str(t).lower()
        for t in (target_info.get("tech") or [])
    ) or is_cdn
    return {
        "edge_control_detected": is_cdn,
        "is_cloudflare_proxy": is_cloudflare,
    }


def _extract_naabu_masscan_findings(
    stdout: str, target: str, tool_name: str,
    cdn_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Parse naabu (host:port per line) and masscan (text/JSON) output."""
    findings: list[dict[str, Any]] = []
    open_ports: list[dict] = []

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # naabu: "host:port" or "ip:port"
        m = re.match(r"^([\w.\-:]+):(\d+)$", line)
        if m:
            host, port = m.group(1), int(m.group(2))
            open_ports.append({"host": host, "port": port, "proto": "tcp"})
            continue

        # masscan: "Discovered open port PORT/PROTO on HOST"
        m2 = re.search(r"open port (\d+)/(tcp|udp) on ([\d.]+)", line, re.I)
        if m2:
            open_ports.append({"host": m2.group(3), "port": int(m2.group(1)), "proto": m2.group(2)})
            continue

        # masscan JSON lines: {"ip": "...", "ports": [{"port": ..., "proto": ...}]}
        if line.startswith("{"):
            try:
                obj = json.loads(line.rstrip(","))
                if isinstance(obj, dict):
                    ip = str(obj.get("ip") or "")
                    for p in obj.get("ports") or []:
                        if isinstance(p, dict):
                            open_ports.append({"host": ip, "port": int(p.get("port") or 0), "proto": str(p.get("proto") or "tcp")})
            except (json.JSONDecodeError, ValueError):
                pass

    if not open_ports:
        return findings

    # Filtrar portas de edge Cloudflare quando o target está atrás de CDN.
    # Essas portas existem em TODOS os sites proxiados pelo Cloudflare — não
    # representam superfície do servidor de origem.
    is_cdn = bool((cdn_context or {}).get("edge_control_detected"))
    is_cf  = bool((cdn_context or {}).get("is_cloudflare_proxy"))

    # Fallback: se o state ainda não tem info CDN (naabu corre em P02, antes de
    # WhatWeb/httpx em P06), checar diretamente se algum IP dos resultados pertence
    # a ranges Cloudflare publicados. Independente de timing e de state_data.
    if not is_cf and open_ports:
        _sample_hosts = {p["host"] for p in open_ports[:10]}
        if any(_is_cloudflare_ip(h) for h in _sample_hosts):
            is_cf = True
            is_cdn = True  # CDN implica edge_control_detected

    cdn_filtered: list[dict] = []
    real_ports = open_ports
    if is_cf:
        cdn_filtered = [p for p in open_ports if p["port"] in _CLOUDFLARE_PROXY_PORTS]
        real_ports   = [p for p in open_ports if p["port"] not in _CLOUDFLARE_PROXY_PORTS]

    interesting = [p for p in real_ports if p["port"] not in (80, 443)]
    all_ports_str = ", ".join(f"{p['host']}:{p['port']}" for p in real_ports[:20])

    cdn_note = ""
    if cdn_filtered:
        cdn_note = (
            f" (portas {', '.join(str(p['port']) for p in cdn_filtered)}"
            f" são do Cloudflare edge — não testam o servidor de origem)"
        )

    # Validação simples: se CDN, instruir o analista a verificar cf-ray no header
    verification_note = None
    if is_cdn and real_ports:
        port_sample = real_ports[0]["port"]
        scheme = "https" if port_sample in (443, 8443) else "http"
        verification_note = (
            f"Portas testadas no IP do CDN — confirmar se porta pertence à origem via: "
            f"curl -sk -D - {scheme}://{target}:{port_sample}/ | grep -i 'cf-ray\\|server'"
        )

    if real_ports:
        findings.append({
            "title": f"Portas abertas ({tool_name}): {len(real_ports)} porta(s) em {target}",
            "severity": "medium" if interesting else "info",
            "risk_score": 4 if interesting else 1,
            "source_worker": "recon",
            "details": {
                "node": "recon", "step": tool_name, "asset": target, "tool": tool_name,
                "evidence": all_ports_str + cdn_note,
                "open_ports": real_ports[:200],
                "interesting_ports": interesting[:50],
                "cdn_filtered_ports": cdn_filtered,
                "is_cdn_ip": is_cdn,
                "count": len(real_ports),
                "owasp_category": "A05:2021 Security Misconfiguration" if interesting else "",
                "verification_note": verification_note,
            },
        })
    elif cdn_filtered:
        # Todas as portas eram do Cloudflare edge — finding informacional específico
        findings.append({
            "title": f"Portas Cloudflare edge ({tool_name}): {target} — apenas portas CDN visíveis",
            "severity": "info",
            "risk_score": 1,
            "source_worker": "recon",
            "details": {
                "node": "recon", "step": tool_name, "asset": target, "tool": tool_name,
                "evidence": (
                    f"Portas {', '.join(str(p['port']) for p in cdn_filtered)} "
                    f"pertencem ao Cloudflare edge — origem real oculta atrás do CDN"
                ),
                "cdn_filtered_ports": cdn_filtered,
                "is_cdn_ip": True,
                "count": 0,
                "verification_note": (
                    "Para descobrir portas da origem: buscar IP real via crt.sh, "
                    "histórico DNS (MX/TXT/SPF), ou subdomínios sem proxy Cloudflare."
                ),
            },
        })
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Interactsh-client — OOB callback receiver
# ─────────────────────────────────────────────────────────────────────────────

def _extract_interactsh_findings(
    stdout: str, target: str
) -> list[dict[str, Any]]:
    """Parse interactsh-client output — OOB DNS/HTTP/SMTP callbacks.

    interactsh-client JSON line format:
    {"unique-id": "...", "full-id": "...", "q-type": "A", "raw-request": "...",
     "remote-address": "1.2.3.4", "timestamp": "...", "protocol": "dns"}
    """
    findings: list[dict[str, Any]] = []
    callbacks: list[dict] = []

    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("protocol"):
                callbacks.append(obj)
        except (json.JSONDecodeError, ValueError):
            # Plain text: "Got interaction from X.X.X.X"
            m = re.search(r"interaction.*?(\d+\.\d+\.\d+\.\d+)", line, re.I)
            if m:
                callbacks.append({"protocol": "dns", "remote-address": m.group(1), "raw": line})

    if not callbacks:
        return findings

    for cb in callbacks[:20]:
        proto = str(cb.get("protocol") or "dns").upper()
        remote = str(cb.get("remote-address") or "")
        raw_req = str(cb.get("raw-request") or cb.get("raw") or "")[:300]
        unique_id = str(cb.get("unique-id") or cb.get("full-id") or "")

        vuln_type = {
            "DNS": "SSRF/Blind SSRF confirmado via callback DNS OOB",
            "HTTP": "SSRF/RCE confirmado via callback HTTP OOB",
            "SMTP": "SSRF confirmado via callback SMTP OOB",
        }.get(proto, f"OOB callback {proto} recebido")

        findings.append({
            "title": f"{vuln_type} — IP {remote}",
            "severity": "critical",
            "risk_score": 10,
            "source_worker": "vuln",
            "details": {
                "node": "vuln", "step": "interactsh-client", "asset": target, "tool": "interactsh-client",
                "evidence": f"Callback {proto} recebido de {remote}: {raw_req}",
                "oob_callback": {"protocol": proto.lower(), "remote_address": remote, "interaction_id": unique_id},
                "owasp_category": "A10:2021 Server-Side Request Forgery",
                "impact": f"Callback OOB confirma que o servidor está realizando requisições externas. {proto} callback de {remote} prova execução do payload.",
                "verification_status": "confirmed",
            },
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Main dispatcher
# ─────────────────────────────────────────────────────────────────────────────

def extract_findings_from_work_item(
    tool_name: str,
    target: str,
    phase_id: str,
    result: dict[str, Any],
    cdn_context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """
    Route a completed work item result to the appropriate parser.
    Returns a list of finding dicts (not yet persisted to DB).
    """
    stdout = str(result.get("stdout_full") or result.get("stdout_preview") or "").strip()
    _stdout_full_path = str(result.get("stdout_full_path") or "")
    if result.get("stdout_truncated_for_parser") and _stdout_full_path:
        try:
            with open(_stdout_full_path, encoding="utf-8", errors="ignore") as _fh:
                stdout = _fh.read(10_000_000)
        except Exception:
            pass
    parsed = result.get("parsed_result")
    step = f"{phase_id}.{tool_name}"
    tool = tool_name.lower().strip()
    parser_meta: dict[str, Any] = {
        "tool": tool,
        "phase_id": phase_id,
        "target": target,
        "stdout_input_chars": len(stdout),
        "stdout_full_chars": int(result.get("stdout_full_chars") or len(stdout) or 0),
        "stdout_parser_limit_chars": int(result.get("stdout_parser_limit_chars") or 0),
        "stdout_truncated_for_parser": bool(result.get("stdout_truncated_for_parser")),
        "parsed_result_present": parsed is not None,
        "status": "started",
    }
    result["findings_extractor_meta"] = parser_meta

    findings: list[dict[str, Any]] = []

    # business_logic_test.py::run_as_tool (tool "bl-test") attaches a separate
    # named-technique battery (CORS, rate-limit, mass-assignment, etc. — see
    # business_logic_analyzer.py::analyze_business_logic) under this key,
    # independent of whichever branch below handles the tool's primary
    # baseline-observation output.
    bl_findings = result.get("business_logic_findings")
    if isinstance(bl_findings, list):
        for bf in bl_findings:
            if not isinstance(bf, dict) or not bf.get("title"):
                continue
            details_payload = dict(bf.get("details") or {})
            details_payload.setdefault("evidence", str(bf.get("evidence") or "")[:2000])
            details_payload.setdefault("description", str(bf.get("description") or "")[:2000])
            findings.append({
                "title": str(bf["title"])[:500],
                "severity": str(bf.get("severity") or "info"),
                "risk_score": int(details_payload.get("cvss_estimate") or 5),
                "details": details_payload,
            })

    try:
        # ── Structured-output tools (prefer parsed_result) ──────────────────
        if tool == "httpx":
            findings = _extract_httpx_findings(parsed, stdout, target)

        elif tool == "shodan-cli":
            findings = _extract_shodan_kali_findings(parsed, stdout, target)

        elif tool in ("nuclei",) or tool.startswith("nuclei-"):
            findings = _extract_nuclei_findings(parsed, stdout, target, tool_name=tool)

        # ── Text-output tools (stdout_preview) ──────────────────────────────
        elif tool == "whatweb" or tool == "whatweb-basic":
            findings = _extract_whatweb_findings(stdout, step, target)

        elif tool == "curl-headers":
            findings = _extract_curl_headers_findings(stdout, step, target)

        elif tool == "wafw00f":
            findings = _extract_wafw00f_findings(stdout, step, target)

        elif tool in ("nmap", "nmap-http", "nmap-smb", "nmap-ssh", "nmap-dns"):
            findings = _extract_nmap_findings(stdout, step, target)

        elif tool == "nmap-vuln":
            # nmap-vuln can have CVE output — try vulscan parser first, then plain nmap
            vf = _extract_nmap_vulscan_findings(stdout, step, target)
            nf = _extract_nmap_findings(stdout, step, target)
            findings = vf + nf

        elif tool == "nmap-db-creds":
            findings = _extract_nmap_db_credential_findings(stdout, step, target)

        elif tool == "nmap-ssl":
            # SSL-specific nmap — check for weak ciphers / cert issues
            findings = _extract_nmap_findings(stdout, step, target)

        elif tool == "nikto":
            findings = _extract_nikto_findings(stdout, step, target)

        elif tool in ("ffuf", "ffuf-params", "ffuf-content"):
            findings = _extract_ffuf_findings(stdout, step, target)

        elif tool in ("gobuster", "feroxbuster", "dirsearch", "dirsearch-api", "dirsearch-api-post"):
            findings = _extract_gobuster_findings(stdout, step, target, tool_name=tool)

        elif tool == "dalfox":
            findings = _extract_dalfox_findings(stdout, step, target)

        elif tool == "wapiti":
            findings = _extract_wapiti_findings(stdout, step, target, parsed_json=parsed)

        elif tool == "sqlmap":
            findings = _extract_sqlmap_findings(stdout, step, target)

        elif tool in ("katana", "katana-js"):
            findings = _extract_katana_findings(stdout, step, target)

        elif tool in ("amass", "amass-brute", "amass-intel"):
            findings = _extract_amass_findings(stdout, step, target)

        elif tool in ("dnsenum", "dnsrecon-brt", "dnsrecon-zt"):
            findings = _extract_dnsenum_findings(stdout, step, target)

        elif tool == "theharvester":
            findings = _extract_theharvester_findings(stdout, target)

        elif tool in ("gospider", "hakrawler"):
            findings = _extract_gospider_hakrawler_findings(stdout, target, tool)

        elif tool == "linkfinder":
            findings = _extract_linkfinder_findings(stdout, target)

        elif tool in ("nuclei-js-secrets", "nuclei-js-analysis"):
            # Route through nuclei parser — these are nuclei templates targeting JS files
            findings = _extract_nuclei_findings(None, stdout, target, tool_name=tool)

        elif tool in ("gitleaks", "trufflehog"):
            findings = _extract_gitleaks_trufflehog_findings(stdout, target, tool)

        elif tool in ("waybackurls", "gau"):
            findings = _extract_waybackurls_gau_findings(stdout, target, tool)

        elif tool in ("zap-baseline", "zap_baseline", "zap-ajax", "zap_ajax_spider",
                      "zap-active", "zap_active_scan", "zap-api", "zap_api_scan"):
            findings = _extract_zap_findings(parsed, stdout, target, tool)

        # ── Subdomain discovery tools ──────────────────────────────────────
        elif tool in ("subfinder", "findomain", "assetfinder", "alterx",
                      "shuffledns", "dnsx", "sublist3r"):
            findings = _extract_subdomain_discovery_findings(stdout, target, tool)

        # ── Parameter discovery ────────────────────────────────────────────
        elif tool in ("arjun", "paramspider"):
            findings = _extract_param_discovery_findings(stdout, target, tool)

        # ── WordPress scanner ──────────────────────────────────────────────
        elif tool == "wpscan":
            findings = _extract_wpscan_findings(stdout, target)

        # ── TLS/SSL testers ────────────────────────────────────────────────
        elif tool in ("testssl", "sslscan", "testssl.sh"):
            findings = _extract_testssl_findings(stdout, target, tool)

        # ── JWT tool ───────────────────────────────────────────────────────
        elif tool == "jwt_tool":
            findings = _extract_jwt_tool_findings(stdout, target)

        # ── SAST tools ─────────────────────────────────────────────────────
        elif tool == "semgrep":
            findings = _extract_semgrep_findings(stdout, target)
        elif tool == "bandit":
            findings = _extract_bandit_findings(stdout, target)
        elif tool == "trivy":
            findings = _extract_trivy_findings(stdout, target)

        # ── Port scanners (modern) ─────────────────────────────────────────
        elif tool in ("naabu", "masscan"):
            findings = _extract_naabu_masscan_findings(stdout, target, tool, cdn_context=cdn_context)

        # ── OOB callback receiver ──────────────────────────────────────────
        elif tool == "interactsh-client":
            findings = _extract_interactsh_findings(stdout, target)

    except Exception as exc:  # noqa: BLE001
        # Never let parser failure crash the work queue
        import logging
        parser_meta["status"] = "parser_error"
        parser_meta["parser_error"] = f"{type(exc).__name__}: {exc}"[:1000]
        logging.getLogger(__name__).warning(
            "findings_extractor: parser error tool=%s target=%s: %s", tool, target, exc
        )
    else:
        parser_meta["status"] = "parsed"

    parser_meta["findings_candidate_count"] = len(findings)

    # Inject standard fields missing from some parsers
    for f in findings:
        details = dict(f.get("details") or {})
        if not details.get("tool"):
            details["tool"] = tool
        if not details.get("asset"):
            details["asset"] = target
        if not details.get("phase_id"):
            details["phase_id"] = phase_id
        f["details"] = details

    return findings


def _persist_extractor_meta(db: Session, item: Any, result: dict[str, Any]) -> bool:
    meta = result.get("findings_extractor_meta")
    if not isinstance(meta, dict):
        return False
    updated = dict(item.result or {})
    updated["findings_extractor_meta"] = dict(meta)
    item.result = updated
    try:
        flag_modified(item, "result")
    except Exception:
        pass
    db.add(item)
    db.flush()
    return True


# ─────────────────────────────────────────────────────────────────────────────
# DB persistence
# ─────────────────────────────────────────────────────────────────────────────

# Base confidence per tool (0-100) — each tool contributes its known FP rate.
# Module-level so it's not rebuilt on every finding (was a per-iteration dict).
_TOOL_CONFIDENCE: dict[str, int] = {
    # Exploitation tools — direct proof
    "sqlmap": 90, "dalfox": 88, "wapiti": 75, "wpscan": 85,
    "gitleaks": 82, "trufflehog": 80, "hydra": 85,
    # Nuclei — depends on template type
    "nuclei": 70,
    # Discovery / recon tools
    "httpx": 85, "nmap": 75, "nmap-ssl": 78, "nmap-http": 70,
    "nmap-vuln": 35, "nmap-vulscan": 5, "nikto": 35, "shodan-cli": 60,
    "curl-headers": 72, "wafw00f": 80, "whatweb": 75,
    "ffuf": 65, "gobuster": 65, "feroxbuster": 68,
    "nuclei-sqli": 78, "nuclei-xss": 75, "nuclei-ssrf": 72, "nuclei-rce": 80,
    "nuclei-auth": 75, "nuclei-lfi": 75, "nuclei-exposure": 70, "nuclei-jwt": 78,
    "nuclei-cors": 70, "nuclei-graphql": 76, "nuclei-default-credentials": 82,
    "nuclei-auth-bypass": 78,
    "jwt_tool": 85,
    "interactsh-client": 95,
    "theharvester": 55, "h8mail": 50, "amass": 70, "subfinder": 72,
    "findomain": 72, "assetfinder": 70, "alterx": 65, "shuffledns": 73,
    "dnsx": 80, "sublist3r": 68, "arjun": 75, "paramspider": 68,
    "testssl": 82, "testssl.sh": 82, "sslscan": 80,
    "naabu": 80, "masscan": 75, "semgrep": 72, "trivy": 78, "bandit": 65,
    "katana": 65, "linkfinder": 68, "exploit_chain_engine": 88,
    "js_pollution_analyzer": 80, "wfuzz": 65, "crackmapexec": 78,
    # Service-based scanners (run via dedicated containers/services, not Kali CLI)
    "zap-baseline": 80, "zap-ajax": 75, "zap-active": 85, "zap-api": 82,
    "tech_correlator": 45,       # version→CVE correlation, no active test → hypothesis-tier
    "waf_origin_discovery": 70,  # origin IP behind WAF — network fact
    "multi_identity_tester": 85, # BOLA/BFLA confirmed by differential response
}

_INVALID_FINDING_TARGETS = {"", "__batch__", "batch", "all-targets", "all_targets", "unknown", "none", "null"}


def _clean_finding_target(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower() in _INVALID_FINDING_TARGETS:
        return ""
    if text.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlparse as _urlparse
            host = _urlparse(text).hostname or ""
            host = host.strip().lower()
            return "" if host in _INVALID_FINDING_TARGETS else host
        except Exception:
            return ""
    return text.split("/", 1)[0].split(":", 1)[0].strip().lower()


def _resolve_finding_target(details: dict[str, Any], default_target: str, source_item: Any = None) -> str:
    for key in ("asset", "domain", "host", "hostname", "target", "url", "matched_at", "matched-at"):
        candidate = _clean_finding_target(details.get(key))
        if candidate:
            return candidate[:255]

    candidate = _clean_finding_target(default_target)
    if candidate:
        return candidate[:255]

    if source_item is not None:
        metadata = dict(getattr(source_item, "item_metadata", None) or {})
        batch_targets = [str(t or "").strip() for t in metadata.get("batch_targets") or []]
        clean_targets = [_clean_finding_target(t) for t in batch_targets]
        clean_targets = [t for t in clean_targets if t]
        if len(clean_targets) == 1:
            return clean_targets[0][:255]
    return ""


def _clean_finding_url(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    lowered = text.lower()
    if lowered in _INVALID_FINDING_TARGETS or "__batch__" in lowered:
        return ""
    return text[:2000]


def _finding_noise_reason(title: str, details: dict[str, Any]) -> str | None:
    """Return a reason when a parser emitted command/banner noise, not a vuln."""
    text = " ".join(
        [
            str(title or ""),
            str(details.get("evidence") or ""),
            str(details.get("description") or ""),
            str(details.get("finding_summary") or ""),
        ]
    ).strip()
    lower = text.lower()
    if not lower:
        return "empty_finding"
    if "host(s) tested" in lower:
        return "tool_summary_not_vulnerability"
    if "wapiti 3." in lower and ("x-frame-options" not in lower and "content-security-policy" not in lower):
        return "tool_banner_not_vulnerability"
    if re.match(r"^_+\s+_+", str(title or "").strip()) and "wapiti" in lower:
        return "tool_ascii_banner_not_vulnerability"
    if lower in {"http http/1.1 200 ok", "http http/1.1 404 not found"}:
        return "http_status_only_not_vulnerability"
    return None


def _confidence_for(tool_col: str, v_status: str) -> int:
    """Compute confidence score from tool reliability × verification status."""
    base = _TOOL_CONFIDENCE.get(tool_col, 0)
    if base == 0 and tool_col.startswith("nuclei-"):
        base = 70
    if base == 0:
        base = 50
    mult = {"confirmed": 1.15, "candidate": 1.0, "hypothesis": 0.6}.get(v_status, 1.0)
    return min(99, max(1, int(base * mult)))


def _finding_dedup_title_key(title: str, details: dict[str, Any]) -> str:
    """Stable semantic key for findings whose title includes live counts.

    Counts are evidence, not identity. If they remain in the dedup key, two
    scans of the same target can produce duplicate/unstable findings only
    because one resolver returned one extra host or URL.
    """
    key = str(details.get("finding_class") or title or "").strip().lower()
    key = re.sub(r"\b\d+\s+(?:host|hosts|host\(s\)|endpoint|endpoints|url|urls|porta|portas|ocorrência|ocorrências|encontrados?)\b", "{n}", key)
    key = re.sub(r":\s*\d+\b", ":{n}", key)
    key = re.sub(r"\(\s*\d+\s+[^)]*\)", "({n})", key)
    key = re.sub(r"\s+", " ", key).strip()
    return key[:255]


def _persist_finding_evidence_artifact(
    db: Session,
    job: Any,
    finding: Any,
    *,
    details: dict[str, Any],
    tool_col: str,
    domain_col: str,
    finding_url: str | None,
    source_item: Any,
    raw_stdout: str | None,
) -> None:
    try:
        if tool_col == "api-skill-top20" and bool(details.get("anonymous_access")):
            from app.services.artifact_store import create_request_response_artifact

            retention_days = 30
            method = str(details.get("method") or "GET").upper()
            response_fingerprint = dict(details.get("response_fingerprint") or {})
            artifact = create_request_response_artifact(
                db,
                job,
                target=finding_url or domain_col,
                tool_name=tool_col,
                phase_id=str(details.get("phase_id") or getattr(source_item, "phase_id", "") or "P16"),
                skill_id=str(details.get("api_skill_id") or ""),
                identity_key=str(details.get("identity_key") or "anonymous"),
                baseline_request={
                    "method": method,
                    "url": finding_url or domain_col,
                    "identity": "anonymous",
                    "headers": {"Accept": "application/json, text/plain, */*"},
                },
                baseline_response={
                    "status_code": response_fingerprint.get("status_code") or details.get("http_status"),
                    "content_type": response_fingerprint.get("content_type"),
                    "body_sha256": response_fingerprint.get("body_sha256"),
                    "body_length": response_fingerprint.get("body_length"),
                },
                exploit_request={
                    "method": method,
                    "url": finding_url or domain_col,
                    "identity": "anonymous",
                    "headers": {"Accept": "application/json, text/plain, */*"},
                },
                exploit_response={
                    "status_code": response_fingerprint.get("status_code") or details.get("http_status"),
                    "content_type": response_fingerprint.get("content_type"),
                    "body_sha256": response_fingerprint.get("body_sha256"),
                    "body_length": response_fingerprint.get("body_length"),
                },
                diff_summary=str(details.get("evidence") or "")[:4000],
                validation_status="candidate",
                confidence_score=int(details.get("api_skill_confidence_score") or 50),
                metadata={
                    "api_skill_top20_anonymous_exposure": True,
                    "api_skill_id": details.get("api_skill_id"),
                    "expected_status_code": response_fingerprint.get("status_code") or details.get("http_status"),
                    "expected_body_sha256": response_fingerprint.get("body_sha256"),
                    "signal_strength": details.get("api_skill_signal_strength"),
                    "retention_days": retention_days,
                    "expires_at": (datetime.now() + timedelta(days=retention_days)).isoformat(),
                    "retention_policy": "delete_after_retest_or_expiry",
                },
            )
            details["evidence_artifact_id"] = artifact.id
            details["evidence_artifact_path"] = artifact.workspace_path
            details["evidence_retention"] = {
                "retention_days": retention_days,
                "expires_at": artifact.artifact_metadata.get("expires_at"),
                "policy": artifact.artifact_metadata.get("retention_policy"),
            }
            finding.confidence_score = int(details.get("api_skill_confidence_score") or finding.confidence_score or 50)
            finding.risk_score = int(details.get("api_skill_risk_score") or finding.risk_score or 5)
            finding.details = details
            try:
                flag_modified(finding, "details")
            except Exception:
                pass
            db.add(finding)
            return
        from app.services.evidence_contract_service import create_artifact_from_tool_result
        from app.services.artifact_store import write_artifact_file

        source_result = dict(getattr(source_item, "result", None) or {}) if source_item is not None else {}
        source_metadata = dict(getattr(source_item, "item_metadata", None) or {}) if source_item is not None else {}
        parsed = dict(source_result.get("parsed_result") or source_result.get("parsed") or {})
        if not parsed:
            parsed = {
                "payload": details.get("payload"),
                "evidence": details.get("evidence") or raw_stdout,
                "reproduction": details.get("reproduction"),
            }
        if details.get("finding_class") == "bac_200_cross_identity":
            endpoint = str(finding_url or details.get("endpoint") or domain_col)
            method = str(details.get("method") or "GET").upper()
            primary_identity = str(details.get("primary_identity_key") or "")
            secondary_identity = str(details.get("secondary_identity_key") or "")
            primary_status = int(details.get("primary_status_code") or 0)
            secondary_status = int(details.get("secondary_status_code") or 0)
            parsed.update({
                "validation_contract_satisfied": True,
                "false_positive_controls_passed": True,
                "observations": [
                    {
                        "endpoint": endpoint,
                        "method": method,
                        "status_code": primary_status,
                        "identity_key": primary_identity,
                        "body_fingerprint": details.get("body_fingerprint"),
                        "content_type": details.get("content_type"),
                        "evidence_status": "positive_control_observed",
                    },
                    {
                        "endpoint": endpoint,
                        "method": method,
                        "status_code": secondary_status,
                        "identity_key": secondary_identity,
                        "body_fingerprint": details.get("body_fingerprint"),
                        "content_type": details.get("content_type"),
                        "evidence_status": "authorization_bypass_observed",
                    },
                ],
                "negative_control_passed": False,
                "bac_200": True,
            })
        wire = dict(source_result.get("validation_wire") or source_metadata.get("validation_wire") or {})
        if details.get("finding_class") == "bac_200_cross_identity" and not wire:
            wire = {
                "id": details.get("validation_wire_id"),
                "target_ref": finding_url or details.get("endpoint") or domain_col,
                "identity_key": details.get("primary_identity_key"),
                "secondary_identity_key": details.get("secondary_identity_key"),
            }
        input_bindings = dict(source_result.get("input_bindings") or source_metadata.get("input_bindings") or {})
        if details.get("method") and not input_bindings.get("method"):
            input_bindings["method"] = details.get("method")
        evidence_path = str(source_result.get("evidence_path") or source_result.get("stdout_full_path") or "")
        if not evidence_path and raw_stdout:
            evidence_path = write_artifact_file(int(job.id), "finding-evidence", raw_stdout, suffix=".txt")
        skill_context = dict(details.get("skill_context") or {})
        skill_ids = [str(item) for item in source_metadata.get("skill_ids") or [] if str(item)]
        result = {
            "tool": tool_col,
            "target": finding_url or domain_col,
            "status": str(source_result.get("status") or "done"),
            "command": str(source_result.get("command") or details.get("command") or ""),
            "return_code": source_result.get("exit_code") or source_result.get("return_code"),
            "stderr": str(source_result.get("stderr") or "")[:4000],
            "parsed": parsed,
            "evidence_path": evidence_path,
            "validation_wire": wire,
            "input_bindings": input_bindings,
            "expected_signals": dict(source_metadata.get("expected_signals") or {}),
        }
        artifact_identity_key = str(details.get("primary_identity_key") or "")
        if details.get("finding_class") == "bac_200_cross_identity" and details.get("secondary_identity_key"):
            artifact_identity_key = ",".join([
                part for part in [
                    str(details.get("primary_identity_key") or "").strip(),
                    str(details.get("secondary_identity_key") or "").strip(),
                ]
                if part
            ])
        artifact = create_artifact_from_tool_result(
            db,
            scan_job_id=job.id,
            result=result,
            finding_id=finding.id,
            phase_id=str(details.get("phase_id") or source_result.get("phase_id") or getattr(source_item, "phase_id", "") or ""),
            skill_id=str(skill_context.get("skill_id") or source_metadata.get("skill_id") or (skill_ids[0] if skill_ids else "")),
            identity_key=artifact_identity_key,
        )
        details["evidence_artifact_id"] = artifact.id
        if artifact.workspace_path:
            details["evidence_artifact_path"] = artifact.workspace_path
        finding.details = details
        try:
            flag_modified(finding, "details")
        except Exception:
            pass
        db.add(finding)
    except Exception:
        pass


def persist_finding_dicts(
    db: Session,
    job: Any,                      # ScanJob
    raw_findings: list[dict[str, Any]],
    *,
    default_tool: str,
    default_target: str,
    source_item: Any = None,       # ScanWorkItem | None — None for service-based findings
    raw_stdout: str | None = None,  # real captured tool output, for grounding checks
) -> int:
    """Persist a list of finding dicts through the FULL quality pipeline.

    This is the single gated path used by EVERY finding source:
      - work queue tools (via persist_findings_from_work_item)
      - service scanners (zap_scanner, tech_correlator, waf_origin, multi_identity)

    Pipeline per finding:
      1. evidence_gate.enrich_finding_with_gate → verification_status
      2. CVE + generic dedup
      3. grounding gate: "confirmed" must cite an anchor found in raw_stdout
      4. confidence_score from tool reliability × verification status
      5. Finding() persisted
      6. HIGH/CRITICAL candidate → schedule_poc_validation (P21)
      7. MEDIUM/LOW candidate (with source_item) → T1 stage-2 verification

    Returns count of new findings created.
    """
    from app.models.models import Finding, ScanLog
    from app.services.scan_scope import (
        authorized_scope_for_scan,
        authorized_scope_from_target_query,
        out_of_scope_hosts_for_finding,
    )

    created = 0
    scope_rejected = 0
    scope_rejected_hosts: set[str] = set()
    # Escopo completo do scan: target_query + assets externos declarados pela
    # própria aplicação (harvest JS/runtime) — sem isso, findings nos assets
    # expandidos seriam rejeitados como out-of-scope.
    try:
        authorized_scope = authorized_scope_for_scan(db, int(getattr(job, "id", 0) or 0))
    except Exception:
        authorized_scope = []
    if not authorized_scope:
        authorized_scope = authorized_scope_from_target_query(str(getattr(job, "target_query", "") or ""))
    for f in raw_findings:
        title = str(f.get("title") or "").strip()[:500]
        severity = str(f.get("severity") or "info").lower()
        risk_score = int(f.get("risk_score") or 1)
        details = dict(f.get("details") or {})
        tool_col = str(details.get("tool") or default_tool)[:100]
        source_tool = str(f.get("source_tool") or details.get("source_tool") or tool_col).strip()
        if source_tool:
            details.setdefault("source_tool", source_tool[:100])
        if tool_col == "zap-api":
            details.setdefault("api_tested_via", "openapi_dast")
        domain_col = _resolve_finding_target(details, default_target, source_item)
        if _finding_noise_reason(title, details):
            continue
        finding_url = str(
            _clean_finding_url(
                f.get("url")
                or details.get("url")
                or details.get("matched-at")
                or details.get("matched_at")
                or ""
            )
        ) or None

        # ── Evidence gate + business impact scoring ────────────────────────
        # Ponto #4: marca verification_status (confirmed/candidate/hypothesis)
        # Ponto #5: ajusta risk_score com contexto de endpoint
        # Antes isto passava `tool` antes de existir e falhava silenciosamente.
        try:
            from app.services.evidence_gate import enrich_finding_with_gate
            f["details"] = details
            f = enrich_finding_with_gate(f, tool_name=tool_col, url=finding_url)
            details = dict(f.get("details") or details)
            severity = str(f.get("severity") or severity).lower()
            risk_score = int(f.get("risk_score") or risk_score)
        except Exception:
            pass

        # ── Conector família↔finding (M2): probes que setam vuln_family mas
        # não vêm de work item (source_item=None) ficavam sem skill_context —
        # a provenance de aprendizado e a leitura por família os perdia.
        if details.get("vuln_family") and not dict(details.get("skill_context") or {}).get("skill_ids"):
            try:
                from app.services.test_families import canonical_family_id

                _fam = canonical_family_id(details.get("vuln_family"))
                if _fam:
                    _sid = f"skill.family.{_fam}"
                    details["skill_context"] = {
                        "skill_ids": [_sid],
                        "skill_id": _sid,
                        "skill_consultation_ids": [],
                        "skill_attribution": "vuln_family_details",
                        "phase_id": str(details.get("phase_id") or ""),
                    }
            except Exception:
                pass

        # ── Enriquecimento de taxonomia (CWE/WSTG/ATT&CK — visão ARTEX) ────
        # Finding sem CWE ganha a CWE primária da família; toda finding leva
        # refs metodológicas (WSTG/ATT&CK) para relatório e leitura da LLM.
        try:
            from app.services.security_taxonomy import default_cwe_for_family, taxonomy_for_family
            from app.services.test_families import canonical_family_id as _canon_family
            from app.services.vuln_family import classify_family as _classify_family

            _family = _canon_family(details.get("vuln_family")) or _classify_family(title=title, tool=tool_col)
            if _family:
                if not (details.get("cwe_id") or details.get("cwe")):
                    _cwe = default_cwe_for_family(_family)
                    if _cwe:
                        details["cwe_id"] = _cwe["id"].replace("CWE-", "")
                        details["cwe_name"] = _cwe["name"]
                        details["cwe_url"] = _cwe["url"]
                if not details.get("taxonomy_refs"):
                    _refs = taxonomy_for_family(_family)
                    _tax = {src: [e["id"] for e in entries] for src, entries in _refs.items() if entries}
                    if _tax:
                        details["taxonomy_refs"] = _tax
        except Exception:
            pass

        if not title or not domain_col:
            continue
        details["dedup_title_key"] = _finding_dedup_title_key(title, details)
        outside_hosts = out_of_scope_hosts_for_finding(
            details,
            domain_col,
            finding_url,
            authorized_scope,
        )
        # Findings are a trust boundary: never let a tool-derived target enter
        # inventory when the scan has no resolvable authorization scope or when
        # any primary location points outside it.
        if not authorized_scope or outside_hosts:
            scope_rejected += 1
            scope_rejected_hosts.update(outside_hosts or {domain_col})
            continue
        details["asset"] = domain_col

        # ── FONTE ÚNICA: enriquece details com discovery/payload/remediation ───
        # O frontend (VulnerabilitiesPage) lê details.discovery_method +
        # details.reproduction.{discovery_method,payloads}; o bridge p/ a tabela
        # vulnerabilities lê os mesmos campos. Centralizar aqui garante que TODA
        # finding (incl. tech_correlator/CVE) mostre "Como foi descoberto" e
        # payload de forma consistente — sem '—' vazio.
        try:
            _disc, _payload, _rem = _build_discovery_and_payload(details, tool_col, title)
            if _disc and not details.get("discovery_method"):
                details["discovery_method"] = _disc
            if _rem and not details.get("remediation"):
                details["remediation"] = _rem
            _repro = dict(details.get("reproduction") or {})
            _repro.setdefault("discovery_method", _disc)
            if _payload:
                _pls = list(_repro.get("payloads") or [])
                if _payload not in _pls:
                    _pls.append(_payload)
                _repro["payloads"] = _pls
            if _rem and not _repro.get("remediation"):
                _repro["remediation"] = _rem
            details["reproduction"] = _repro
        except Exception:
            pass

        # ── FONTE ÚNICA (integridade do fluxo): contexto de rede canônico +
        # OWASP por família, gravados NA CRIAÇÃO. Antes cada tool gravava campos
        # ad-hoc e a info (host↔IP↔porta↔url↔owasp) se perdia/divergia. Agora
        # TODA finding nasce com o mesmo formato.
        try:
            from app.services.network_context import build_network_context, owasp_for_family
            from app.services.vuln_family import classify_family as _cf_net
            _cve_net = str(details.get("cve_id") or "").upper()
            _fam_net = _cf_net(
                title=title, tool=tool_col, owasp=str(details.get("owasp_category") or ""),
                cve=_cve_net if _cve_net.startswith("CVE-") else None,
                learning_family=(details.get("learning_source") or {}).get("vuln_family"),
            )
            details["network"] = build_network_context(details, host=domain_col)
            if not details.get("owasp_category"):
                _ow = owasp_for_family(_fam_net)
                if _ow:
                    details["owasp_category"] = _ow
        except Exception:
            pass

        # Extract CVE id first (needed for dedup below)
        cve_id: str | None = None
        cve_raw = str(details.get("cve_id") or "").strip().upper()
        if cve_raw.startswith("CVE-"):
            cve_id = cve_raw

        recommendation_text = _finding_recommendation_text(details, severity, cve_id)
        if recommendation_text:
            details.setdefault("recommendation", recommendation_text)
        details.setdefault("verification_status", "candidate")
        details["supervisor_validation"] = _supervisor_validate_finding(
            title=title,
            severity=severity,
            details=details,
            tool=tool_col,
            target=domain_col,
            url=finding_url,
            cve_id=cve_id,
            recommendation=recommendation_text,
        )

        # CVE-level dedup: one CVE per target domain, regardless of tool
        if cve_id:
            cve_exists = (
                db.query(Finding.id)
                .filter(
                    Finding.scan_job_id == job.id,
                    Finding.cve == cve_id,
                    Finding.domain == domain_col,
                )
                .first()
            )
            if cve_exists:
                continue

        # Item 3 — dedup CROSS-TOOL de header ausente: o mesmo header era
        # reportado por curl-headers, nikto E wapiti como findings separados
        # (o dedup genérico inclui `tool`, então não colapsava). Aqui dedupa por
        # (scan, host, header_name normalizado) IGNORANDO a ferramenta.
        _hdr = str(details.get("header_name") or "").strip().lower()
        _hdr = re.sub(r"[^a-z0-9-]", "", _hdr)
        if _hdr and str(details.get("header_issue") or "").lower() == "missing":
            _hdr_dup = (
                db.query(Finding.id)
                .filter(
                    Finding.scan_job_id == job.id,
                    Finding.domain == domain_col,
                    Finding.title.ilike(f"%{_hdr}%"),
                    Finding.title.ilike("%ausente%"),
                )
                .first()
            )
            if _hdr_dup:
                continue

        # Generic dedup: skip if (scan_job_id, semantic-title, domain, tool)
        # already exists. Semantic title intentionally strips live counts.
        exists = (
            db.query(Finding)
            .filter(
                Finding.scan_job_id == job.id,
                Finding.domain == domain_col,
                Finding.tool == tool_col,
            )
            .order_by(Finding.id.asc())
            .limit(500)
            .all()
        )
        if any(
            _finding_dedup_title_key(str(existing.title or ""), dict(existing.details or {})) == details["dedup_title_key"]
            for existing in exists
        ):
            continue
        exact_exists = (
            db.query(Finding.id)
            .filter(
                Finding.scan_job_id == job.id,
                Finding.title == title,
                Finding.domain == domain_col,
                Finding.tool == tool_col,
            )
            .first()
        )
        if exact_exists:
            continue

        try:
            cvss_val: float | None = float(details["cvss"])
        except (KeyError, TypeError, ValueError):
            cvss_val = None

        # ── Severity ↔ CVSS/família (upgrade-only) ────────────────────────────
        # Sem isto, um finding com CVSS 9.8 permanecia "medium" e NoSQLi/SQLi/RCE
        # ficavam "high" sem CVSS — o relatório mostrava ZERO críticos.
        from app.services.vuln_family import classify_family as _cf_sev
        _fam_sev = _cf_sev(
            title=title, tool=tool_col, owasp=str(details.get("owasp_category") or ""),
            cve=cve_id, learning_family=(details.get("learning_source") or {}).get("vuln_family"),
        )
        severity, cvss_val = _reconcile_severity_cvss(severity, cvss_val, _fam_sev)
        if cvss_val is not None:
            details["cvss"] = cvss_val

        # Pull verification_status from enriched details
        v_status = str(details.get("verification_status") or "candidate")

        # ── Grounding gate: "confirmed" must cite something the tool really
        # printed. Never trust a synthesized "confirmed" over a fabricated or
        # mis-correlated anchor — downgrade to "candidate" so it re-enters the
        # T1 verification path instead of skipping straight into the report.
        if v_status == "confirmed":
            from app.services.evidence_gate import validate_finding_grounding
            grounding = validate_finding_grounding([finding_url, cve_id], raw_stdout)
            details["grounding"] = grounding
            if grounding["checked"] and not grounding["grounded"]:
                v_status = "candidate"
                details["verification_status"] = v_status
                details["verification_note"] = (
                    "Downgraded from confirmed: cited URL/CVE was not found in the "
                    "tool's captured output — requires independent reproduction."
                )

        # ── Confidence score: tool reliability × verification status ──────────
        confidence_score = _confidence_for(tool_col, v_status)

        finding = Finding(
            scan_job_id=job.id,
            title=title,
            severity=severity,
            cve=cve_id,
            cvss=cvss_val,
            domain=domain_col,
            tool=tool_col,
            risk_score=risk_score,
            confidence_score=confidence_score,
            recommendation=recommendation_text,
            details=details,
            verification_status=v_status,
            url=finding_url,
            created_at=datetime.now(),
        )
        db.add(finding)
        try:
            db.flush()
            created += 1
        except Exception:
            db.rollback()
            continue

        _persist_finding_evidence_artifact(
            db, job, finding,
            details=details, tool_col=tool_col, domain_col=domain_col,
            finding_url=finding_url, source_item=source_item, raw_stdout=raw_stdout,
        )

        # ── Exploration Layer: gatilho com conteúdo para o planner ──────────
        # Best-effort: classifica os papéis da evidência, grava o fact observed
        # e emite o evento "finding" que acorda o planner sabendo o que mudou.
        try:
            from app.services.exploration.evidence_roles import bind_evidence_to_finding
            from app.services.exploration.facts import record_fact
            from app.models.models import ScanPlannerEvent

            bind_summary = bind_evidence_to_finding(db, finding)
            family = str(details.get("vuln_family") or "").strip().lower() or None
            fact = record_fact(
                db,
                int(job.id),
                summary=f"finding persistido: {title[:300]} ({severity})",
                detail=f"tool={tool_col}; url={finding_url or domain_col}; verification={v_status}",
                confidence="observed",
                negative=False,
                finding_id=int(finding.id),
                family_id=family,
                emit_event=False,
            )
            db.add(ScanPlannerEvent(
                scan_job_id=int(job.id),
                kind="finding",
                finding_id=int(finding.id),
                detail=f"novo finding {severity}/{v_status}: {title[:500]} | evidência={bind_summary}",
                fact_ids=[int(fact.id)],
            ))
            db.flush()
        except Exception:
            pass

        # ── PoC Sandbox Execution (DeepAudit pattern) ─────────────────────────
        # HIGH/CRITICAL candidates → schedule P21 validation item.
        # P21 item completes → T1 block (tasks.py) promotes to 'confirmed'.
        # P21 item fails    → T1 block marks as 'refuted' (FP suppressed).
        # Only HIGH/CRITICAL get P21; MEDIUM/LOW/INFO get T1 stage-2 below.
        _poc_scheduled = False
        if severity in ("critical", "high") and v_status != "confirmed":
            try:
                from app.services.poc_validator import schedule_poc_validation as _schedule_poc
                _poc_scheduled = _schedule_poc(db, finding, job)
            except Exception:
                pass

        # ── T1: Evidence gate stage 2 ─────────────────────────────────────────
        # MEDIUM/LOW/INFO candidates → seed a lightweight verification item.
        # HIGH/CRITICAL that already have a P21 item skip this to avoid
        # creating two competing verification items for the same finding.
        # Only when there's a source work item (service-based findings skip this).
        if source_item is not None and v_status in ("candidate", "hypothesis") and not _poc_scheduled:
            try:
                _seed_verification_work_item(db, job, source_item, finding, tool_col, finding_url)
            except Exception:
                pass

        # ── Motor de Oportunidade: seguir o cheiro além do plano ────────────
        # Smell rules (opportunity_engine) emitem follow-ups fora do grafo fixo
        # de fases — ex.: SSH exposto → nmap-ssh-audit; ACAO:* → nuclei-cors.
        if source_item is not None:
            try:
                from app.services.opportunity_engine import seed_opportunity_work_items

                seed_opportunity_work_items(db, job, source_item, finding)
            except Exception:
                pass

        # ── ITEM 2: Bridge finding → Asset + Vulnerability (EASM inventory) ────
        # The UI / asset inventory reads the `vulnerabilities` table, but the
        # work-queue only wrote to `findings`. Mirror actionable findings into
        # the Vulnerability inventory so they're visible in the platform.
        # Only severity >= low (info-level coverage/header notes are not vulns).
        if severity in ("critical", "high", "medium", "low"):
            try:
                from app.services.finding_quality_gate import is_actionable_for_vulnerability_inventory
                if is_actionable_for_vulnerability_inventory(
                    title=title,
                    severity=severity,
                    tool=tool_col,
                    details=details,
                    verification_status=v_status,
                    url=finding_url,
                ):
                    _bridge_finding_to_vulnerability(db, job, finding, severity, title, cvss_val, confidence_score)
            except Exception:
                pass

    if scope_rejected:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="scope-guard",
            level="WARNING",
            message=(
                f"finding_scope_blocked rejected={scope_rejected} "
                f"hosts={sorted(scope_rejected_hosts)} scope={authorized_scope}"
            )[:4000],
        ))
        state = dict(getattr(job, "state_data", None) or {})
        guard = dict(state.get("scope_output_guard") or {})
        guard["finding_rejections"] = int(guard.get("finding_rejections") or 0) + scope_rejected
        guard["rejected_hosts"] = sorted(
            set(guard.get("rejected_hosts") or []) | scope_rejected_hosts
        )[:200]
        guard["last_rejection_at"] = datetime.now().isoformat()
        state["scope_output_guard"] = guard
        job.state_data = state

    if created or scope_rejected:
        db.commit()

    return created


# ── ITEM 2: findings → Vulnerability inventory bridge ──────────────────────────

def _severity_to_cvss(severity: str) -> float:
    return {"critical": 9.2, "high": 8.1, "medium": 5.6, "low": 3.1, "info": 0.0}.get(
        str(severity or "").lower(), 0.0
    )


_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
# High-impact vuln classes that are critical-class by nature; when a parser omits
# a CVSS we attach a representative score so the report/inventory reflect the risk.
_CRITICAL_VULN_FAMILIES = {"rce", "sqli", "nosql_injection", "ssti", "deserialization"}
_FAMILY_REPRESENTATIVE_CVSS = {
    "rce": 9.8, "sqli": 9.8, "nosql_injection": 9.8, "ssti": 9.8, "deserialization": 9.8,
}


def _severity_from_cvss(cvss: float | None) -> str | None:
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return None


def _reconcile_severity_cvss(severity: str, cvss: float | None, family: str | None) -> tuple[str, float | None]:
    """Upgrade-only reconciliation of severity against CVSS and vuln class.

    A finding must never sit below its CVSS band (a CVSS 9.8 is critical by
    definition) nor below the class floor for high-impact families (RCE/SQLi/
    NoSQLi/SSTI/deser). Never downgrades, so a tool's own higher rating is kept.
    Root-causes reports showing zero criticals while CVSS-9.8 and NoSQL-injection
    findings were stored as medium/high.
    """
    best = str(severity or "info").lower()
    if best not in _SEVERITY_ORDER:
        best = "info"
    resolved_cvss = cvss
    band = _severity_from_cvss(cvss)
    if band and _SEVERITY_ORDER[band] > _SEVERITY_ORDER[best]:
        best = band
    if family in _CRITICAL_VULN_FAMILIES:
        if _SEVERITY_ORDER["critical"] > _SEVERITY_ORDER[best]:
            best = "critical"
        if resolved_cvss is None:
            resolved_cvss = _FAMILY_REPRESENTATIVE_CVSS.get(family)
    return best, resolved_cvss


# Remediation fallback by OWASP category — used when a parser didn't supply one,
# so every vulnerability in the inventory has actionable guidance (ITEM 2b).
_REMEDIATION_BY_OWASP: dict[str, str] = {
    "A01:2021": "Implementar controle de acesso server-side com deny-by-default; validar autorização por objeto/função em cada requisição.",
    "A02:2021": "Usar TLS 1.2+ com ciphers fortes; nunca transmitir/armazenar segredos em claro; rotacionar chaves expostas.",
    "A03:2021": "Usar prepared statements/queries parametrizadas; validar e sanitizar toda entrada; aplicar output encoding contextual.",
    "A04:2021": "Aplicar threat modeling e padrões seguros de design; limitar taxa e validar fluxos de negócio.",
    "A05:2021": "Endurecer configuração: remover defaults, desabilitar serviços/headers desnecessários, aplicar least-privilege.",
    "A06:2021": "Atualizar componentes para versão suportada sem CVEs conhecidos; manter inventário e pipeline de patch.",
    "A07:2021": "Forçar MFA, política de senha forte, bloqueio de brute-force e gestão segura de sessão/JWT.",
    "A08:2021": "Verificar integridade (assinaturas) de pacotes/CI-CD; nunca desserializar dados não confiáveis.",
    "A09:2021": "Habilitar logging/alerting de eventos de segurança e monitorar tentativas de exploração.",
    "A10:2021": "Validar/allowlist destinos de requisições server-side; bloquear acesso a metadata/IPs internos.",
}


def _build_discovery_and_payload(details: dict, tool: str, title: str = "") -> tuple[str, str | None, str | None]:
    """Extract (how-discovered, payload, remediation) from a finding's details.

    Returns the discovery narrative, the reproduction payload (curl/param/template),
    and a remediation string (parser-supplied or OWASP-category fallback).
    """
    step = str(details.get("step") or details.get("node") or "")
    evidence = str(details.get("evidence") or "")
    discovery = f"Descoberto por {tool}" + (f" ({step})" if step else "")
    if evidence:
        discovery += f" — {evidence[:300]}"

    # Payload / reproduction proof — SEMPRE produz um comando de reprodução.
    # Prioridade: request exato capturado > template nuclei > parâmetro >
    # comando de verificação por tipo (CVE/header/porta/genérico).
    _url = str(details.get("url") or details.get("matched_at") or details.get("matched-at")
               or details.get("asset") or "").strip()
    payload = (
        str(details.get("curl_command") or "").strip()
        or str(details.get("payload") or "").strip()
        or None
    )
    if not payload:
        _tmpl = str(details.get("template_id") or "").strip()
        _matched = str(details.get("matched_at") or details.get("matched-at") or _url or "").strip()
        _param = str(details.get("parameter") or details.get("param") or "").strip()
        _cve = str(details.get("cve_id") or details.get("cve") or "").strip().upper()
        _blob = (str(title or "") + " " + str(details.get("evidence") or "") + " " + str(details.get("step") or "")).lower()
        if _tmpl and _matched:
            payload = f"nuclei -t {_tmpl} -u {_matched}"
        elif _param and _matched:
            payload = f"# Parâmetro injetável '{_param}' em {_matched}\nsqlmap -u '{_matched}' -p {_param} --batch"
        elif _cve.startswith("CVE-") and _matched:
            payload = f"nuclei -id {_cve} -u {_matched}   # confirma {_cve} no alvo"
        elif _cve.startswith("CVE-"):
            payload = f"nuclei -id {_cve} -u https://{str(details.get('asset') or '')}".strip()
        elif any(k in _blob for k in ("header", "x-frame", "x-content", "hsts", "csp", "content-security", "referrer", "permissions-policy")) and _matched:
            payload = f"curl -sSI '{_matched}'   # inspecionar headers de resposta ausentes"
        elif any(k in _blob for k in ("cors",)) and _matched:
            payload = f"curl -sSI -H 'Origin: https://evil.example' '{_matched}'   # checar Access-Control-Allow-Origin"
        elif any(k in _blob for k in ("tls", "ssl", "cipher", "cert")) and _matched:
            payload = f"testssl.sh '{_matched}'   # validar protocolo/cipher"
        elif any(k in _blob for k in ("port", "exposed", "exposto", "service", "origin", "waf")) and (_matched or details.get('asset')):
            _h = _matched or str(details.get('asset') or '')
            payload = f"nmap -sV -Pn {_h}   # confirmar serviço/porta exposta"
        elif _matched:
            payload = f"curl -k -i '{_matched}'   # reproduzir requisição"

    # Remediation: parser-supplied (várias chaves), else OWASP-category, else título.
    remediation = str(
        details.get("remediation")
        or details.get("blue_team_action")
        or details.get("recommendation")
        or ""
    ).strip()
    if not remediation:
        owasp = str(details.get("owasp_category") or "")
        for prefix, rem in _REMEDIATION_BY_OWASP.items():
            if owasp.startswith(prefix):
                remediation = rem
                break
    if not remediation:
        # Fallback por palavra-chave no título/evidência (headers, config comuns)
        blob = (str(title or "") + " " + str(details.get("evidence") or "") + " " + str(details.get("step") or "")).lower()
        _kw = [
            ("x-frame-options", "Adicionar header X-Frame-Options: DENY (ou CSP frame-ancestors 'none') p/ prevenir clickjacking."),
            ("clickjacking", "Adicionar X-Frame-Options: DENY e Content-Security-Policy frame-ancestors 'none'."),
            ("x-content-type", "Adicionar header X-Content-Type-Options: nosniff."),
            ("content-security-policy", "Definir uma Content-Security-Policy restritiva (default-src 'self')."),
            ("strict-transport", "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains."),
            ("referrer-policy", "Adicionar Referrer-Policy: strict-origin-when-cross-origin."),
            ("permissions-policy", "Definir Permissions-Policy restringindo APIs sensíveis do browser."),
            ("cors", "Restringir CORS a origens conhecidas; nunca refletir Origin sem allowlist."),
            ("cookie", "Marcar cookies com Secure, HttpOnly e SameSite."),
            ("waf", "Bloquear no firewall da origem todo tráfego que não venha dos ranges do WAF; rotacionar IP de origem."),
            ("port", "Restringir portas expostas a least-privilege; fechar serviços desnecessários e usar firewall."),
        ]
        for key, rem in _kw:
            if key in blob:
                remediation = rem
                break
    return discovery, payload, (remediation or None)


def _finding_recommendation_text(details: dict, severity: str, cve_id: str | None = None) -> str | None:
    """Return a deterministic recommendation suitable for storage on Finding.

    AI recommendations are intentionally generated at report/read time; this
    storage-time text is the system/CVE baseline that the supervisor can audit.
    """
    explicit = str(
        details.get("recommendation")
        or details.get("remediation")
        or details.get("blue_team_action")
        or ""
    ).strip()
    if explicit:
        return explicit[:2000]

    cve = str(cve_id or details.get("cve_id") or details.get("cve") or "").strip().upper()
    if cve.startswith("CVE-"):
        product = str(details.get("product") or details.get("technology") or details.get("service") or "componente afetado").strip()
        version = str(details.get("version") or "").strip()
        ver = f" {version}" if version else ""
        return (
            f"Validar exposição de {product}{ver} relacionada a {cve}; aplicar patch ou mitigação do fornecedor, "
            "remover versões vulneráveis do escopo exposto e confirmar a correção com nova varredura autenticada/controle negativo."
        )[:2000]

    owasp = str(details.get("owasp_category") or "")
    for prefix, rem in _REMEDIATION_BY_OWASP.items():
        if owasp.startswith(prefix):
            return rem

    sev = str(severity or "").lower()
    if sev in {"critical", "high"}:
        return "Priorizar validação independente, reduzir exposição do ativo e aplicar correção específica antes de considerar o risco aceito."
    if sev == "medium":
        return "Validar o achado, aplicar endurecimento ou correção de configuração e confirmar a mitigação em novo teste."
    if sev == "low":
        return "Aplicar hardening conforme o princípio de menor exposição e registrar exceção caso o risco seja aceito."
    return "Registrar como observação de segurança, monitorar recorrência e aplicar hardening caso o item represente exposição desnecessária."


def _supervisor_validate_finding(
    *,
    title: str,
    severity: str,
    details: dict,
    tool: str,
    target: str,
    url: str | None,
    cve_id: str | None,
    recommendation: str | None,
) -> dict[str, Any]:
    """Deterministic supervisor quality review for a Finding before persistence."""
    location = (
        url
        or details.get("url")
        or details.get("matched_at")
        or details.get("matched-at")
        or details.get("endpoint")
        or details.get("asset")
        or target
    )
    reproduction = dict(details.get("reproduction") or {})
    payloads = list(reproduction.get("payloads") or [])
    discovery = str(details.get("discovery_method") or reproduction.get("discovery_method") or "").strip()
    remediation = str(details.get("remediation") or recommendation or "").strip()
    verification_status = str(details.get("verification_status") or "").strip()
    cve = str(cve_id or details.get("cve_id") or details.get("cve") or "").strip().upper()
    recs = dict(details.get("recommendations") or {})

    system_recommendation = {
        "status": "present" if recommendation else "missing",
        "text": recommendation or "",
        "source": "system",
    }
    cve_recommendation = {
        "status": "not_applicable",
        "cve": cve if cve.startswith("CVE-") else None,
        "text": "",
        "source": "cve",
    }
    if cve.startswith("CVE-"):
        cve_text = _finding_recommendation_text(details, severity, cve)
        cve_recommendation.update(status="present" if cve_text else "missing", text=cve_text or "")

    ai_rec = recs.get("ai") or details.get("recommendation_ai") or details.get("recommendation_llm")
    ai_recommendation = {
        "status": "present" if ai_rec else "pending_report_generation",
        "source": "ai",
        "note": "" if ai_rec else "Recomendação por IA é gerada na leitura/relatório quando o serviço estiver habilitado.",
    }
    if ai_rec:
        ai_recommendation["text"] = str(ai_rec)[:2000]

    checks = {
        "has_title": bool(str(title or "").strip()),
        "has_target": bool(_clean_finding_target(str(target or ""))),
        "has_location": bool(str(location or "").strip()),
        "has_tool": bool(str(tool or "").strip()),
        "has_discovery_method": bool(discovery),
        "has_reproduction": bool(payloads or str(reproduction.get("payload") or "").strip()),
        "has_remediation": bool(remediation),
        "has_system_recommendation": bool(recommendation),
        "has_ai_recommendation": bool(ai_rec),
        "has_verification_status": verification_status in {"confirmed", "candidate", "hypothesis", "refuted"},
    }
    if cve.startswith("CVE-"):
        checks.update({
            "has_cve_id": True,
            "has_cve_recommendation": cve_recommendation["status"] == "present",
            "has_cve_context": bool(details.get("cvss") or details.get("description") or details.get("evidence")),
        })

    required = [
        "has_title",
        "has_target",
        "has_location",
        "has_tool",
        "has_discovery_method",
        "has_remediation",
        "has_system_recommendation",
        "has_verification_status",
    ]
    if cve.startswith("CVE-"):
        required.extend(["has_cve_id", "has_cve_recommendation", "has_cve_context"])
    if str(severity or "").lower() in {"critical", "high", "medium"}:
        required.append("has_reproduction")

    missing = [name for name in required if not checks.get(name)]
    status = "complete" if not missing else "incomplete"
    recommendations = dict(recs)
    recommendations["system"] = system_recommendation
    recommendations["cve"] = cve_recommendation
    recommendations["ai"] = ai_recommendation
    details["recommendations"] = recommendations

    return {
        "status": status,
        "reviewed_by": "deterministic_supervisor",
        "reviewed_at": datetime.now().isoformat() + "Z",
        "checks": checks,
        "missing": missing,
        "tool": tool,
        "target": target,
        "location": str(location or ""),
        "cve": cve if cve.startswith("CVE-") else None,
        "decision": "persisted_with_quality_metadata",
        "notes": (
            "Achado completo para relatório e inventário."
            if status == "complete"
            else "Achado persistido como evidência, mas requer enriquecimento antes de relatório executivo."
        ),
    }


def _bridge_finding_to_vulnerability(
    db: Session, job: Any, finding: Any, severity: str, title: str,
    cvss_val: float | None, confidence_score: int,
) -> None:
    """Upsert an Asset + Vulnerability record mirroring a persisted Finding.

    The `vulnerabilities` table is the EASM inventory the UI reads. Without this
    bridge, work-queue scans populated `findings` but `vulnerabilities` stayed
    empty → the platform showed no vulnerabilities. Idempotent: dedups by
    (asset_id, title); updates last_detected + detection_count on re-detection.
    """
    from app.models.models import Asset, Vulnerability
    from datetime import datetime as _dt

    domain = str(getattr(finding, "domain", "") or "").strip()[:255]
    if not _clean_finding_target(domain):
        return
    _now = _dt.utcnow()
    details = dict(getattr(finding, "details", None) or {})

    # Upsert Asset by (owner, domain)
    asset = db.query(Asset).filter(
        Asset.owner_id == job.owner_id,
        Asset.domain_or_ip == domain,
    ).first()
    if not asset:
        asset = Asset(
            owner_id=job.owner_id,
            domain_or_ip=domain,
            asset_type="domain",
            first_seen=_now,
            last_seen=_now,
            last_scan_id=job.id,
            scan_count=1,
        )
        db.add(asset)
        db.flush()
    else:
        asset.last_seen = _now
        asset.last_scan_id = job.id

    cvss = cvss_val if cvss_val is not None else _severity_to_cvss(severity)
    cve_id = getattr(finding, "cve", None)

    # Dedup by (asset, title) OR (asset, cve)
    q = db.query(Vulnerability).filter(Vulnerability.asset_id == asset.id)
    if cve_id:
        existing = q.filter(Vulnerability.cve_id == cve_id).first()
    else:
        existing = q.filter(Vulnerability.title == title[:255]).first()

    if existing:
        # Re-detected → bump recency + count, keep first_detected for AGE factor.
        existing.last_detected = _now
        existing.detection_count = (existing.detection_count or 1) + 1
        existing.finding_id = getattr(finding, "id", None)
        existing.severity = severity
        existing.cvss_score = cvss
        existing.ra_score = round(float(cvss) * (max(1, confidence_score) / 100.0), 2)
        existing.remediated_at = None
        _tool = str(getattr(finding, "tool", "") or "")[:100] or "scan"
        discovery, payload, remediation = _build_discovery_and_payload(details, _tool, title)
        md = dict(existing.vulnerability_metadata or {})
        md.update({
            "scan_id": job.id,
            "verification_status": str(getattr(finding, "verification_status", "") or ""),
            "confidence_score": confidence_score,
            "url": str(getattr(finding, "url", "") or ""),
            "owasp_category": details.get("owasp_category"),
            "how_discovered": discovery,
            "payload": payload,
            "remediation": remediation,
            "supervisor_validation": details.get("supervisor_validation"),
            "cve": cve_id,
            "matched_at": details.get("matched_at") or details.get("matched-at"),
            "parameter": details.get("parameter") or details.get("param"),
            "evidence": str(details.get("evidence") or "")[:1000] or None,
            "learning_source": details.get("learning_source"),
            "edge_control_detected": details.get("edge_control_detected"),
            "false_positive_reason": details.get("false_positive_reason"),
        })
        existing.vulnerability_metadata = md
        if remediation:
            existing.remediation_notes = remediation
        return

    _tool = str(getattr(finding, "tool", "") or "")[:100] or "scan"
    discovery, payload, remediation = _build_discovery_and_payload(details, _tool, title)
    _desc = str(details.get("description") or details.get("evidence") or "")[:2000] or discovery[:2000]

    vuln = Vulnerability(
        asset_id=asset.id,
        finding_id=getattr(finding, "id", None),
        tool_source=_tool,
        cve_id=cve_id,
        severity=severity,
        cvss_score=cvss,
        title=title[:255],
        description=_desc,
        first_detected=_now,
        last_detected=_now,
        detection_count=1,
        ra_score=round(float(cvss) * (max(1, confidence_score) / 100.0), 2),
        remediation_notes=remediation,
        vulnerability_metadata={
            "scan_id": job.id,
            "verification_status": str(getattr(finding, "verification_status", "") or ""),
            "confidence_score": confidence_score,
            "url": str(getattr(finding, "url", "") or ""),
            "owasp_category": details.get("owasp_category"),
            # ITEM 2b — campos exigidos pela plataforma:
            "how_discovered": discovery,
            "payload": payload,           # request/prova de reprodução
            "remediation": remediation,
            "recommendations": details.get("recommendations"),
            "supervisor_validation": details.get("supervisor_validation"),
            "cve": cve_id,
            "matched_at": details.get("matched_at") or details.get("matched-at"),
            "parameter": details.get("parameter") or details.get("param"),
            "evidence": str(details.get("evidence") or "")[:1000] or None,
            # P3b — uso do aprendizado HackerOne neste achado (caixa na UI)
            "learning_source": details.get("learning_source"),
        },
    )
    db.add(vuln)


_SPEC_FINDING_URL_RE = re.compile(
    r"(?i)(/swagger(?:-ui)?/?(?:\.json)?$|/openapi\.json$|/api-docs/?$|/v\d+/api-docs$)"
)


def _try_ingest_spec_from_findings(db: Session, job: Any, raw_findings: list[dict[str, Any]]) -> None:
    """When any tool's findings (nuclei-exposure, nuclei-misconfiguration, etc.)
    reveal an exposed OpenAPI/Swagger spec, parse it into the structured
    offensive endpoint inventory instead of only recording "spec exposed" as a
    generic finding. This is the third and most general hook for this — the
    other two (katana/gospider/hakrawler in js_endpoint_extractor.py, and
    ZAP/browser-capture/endpoint_discovery/offensive_operator in
    crawler_result_normalizer.py) don't cover nuclei's own exposure templates,
    which is how a real scan actually surfaced the spec in practice."""
    for finding in raw_findings:
        details = finding.get("details") or {}
        candidate = str(details.get("matched_at") or details.get("matched-at") or details.get("asset") or "")
        if not candidate or not _SPEC_FINDING_URL_RE.search(candidate):
            continue
        if not candidate.startswith("http"):
            continue
        try:
            from app.services.api_spec_ingestion_service import ingest_api_spec

            result = ingest_api_spec(db, job, spec_url=candidate, spec_type="openapi")
            if result.get("ok"):
                import logging

                logging.getLogger(__name__).info(
                    "findings_extractor: auto-ingested exposed spec %s (%d endpoints)",
                    candidate, result.get("endpoints") or 0,
                )
        except Exception:
            import logging

            logging.getLogger(__name__).debug(
                "findings_extractor: failed to auto-ingest exposed spec %s", candidate, exc_info=True
            )
        return


def persist_findings_from_work_item(
    db: Session,
    item: Any,  # ScanWorkItem
    job: Any,   # ScanJob
) -> int:
    """Extract findings from a completed work item and persist them.

    Thin wrapper: extract raw findings, then delegate to persist_finding_dicts
    (the single quality-gated persistence path). Deduplicates by
    (scan_job_id, title, domain, tool). Returns count of new findings created.
    """
    result = dict(item.result or {})
    tool = str(item.tool_name or "")
    target = str(item.target or "")
    phase_id = str(item.phase_id or "")

    raw_findings = list(result.get("findings_extracted") or [])
    if not raw_findings:
        _cdn_ctx = _resolve_cdn_context_from_state(dict(job.state_data or {}), target) if job else None
        raw_findings = extract_findings_from_work_item(tool, target, phase_id, result, cdn_context=_cdn_ctx)
    _try_ingest_spec_from_findings(db, job, raw_findings)
    meta_persisted = _persist_extractor_meta(db, item, result)
    if not raw_findings:
        if meta_persisted:
            db.commit()
        return 0

    # ── Propaga inject_to_state de ferramentas de OSINT para o job.state_data ──

    # WhatWeb: propaga edge_control_detected, allowed_http_methods, site_classes,
    # low_priority_targets e trigger_origin_discovery para o state do job.
    # Isso alimenta o caminho work-queue (persist_findings_from_work_item) com os
    # mesmos dados que o workflow.py já propaga no caminho LangGraph (Fix #04B).
    if tool in ("whatweb", "whatweb-basic") and job:
        for _rf in raw_findings:
            _inject = (_rf.get("details") or {}).get("inject_to_state") or {}
            if not _inject:
                continue
            try:
                _state_data = dict(job.state_data or {})
                if _inject.get("edge_control_detected"):
                    _state_data["edge_control_detected"] = True
                if _inject.get("allowed_http_methods"):
                    _existing_methods = list(_state_data.get("allowed_http_methods") or [])
                    for _m in _inject["allowed_http_methods"]:
                        if _m not in _existing_methods:
                            _existing_methods.append(_m)
                    _state_data["allowed_http_methods"] = _existing_methods
                if _inject.get("site_classes"):
                    _existing_classes = list(_state_data.get("site_classes") or [])
                    for _c in _inject["site_classes"]:
                        if _c not in _existing_classes:
                            _existing_classes.append(_c)
                    _state_data["site_classes"] = _existing_classes
                if _inject.get("low_priority_targets"):
                    _existing_lp = list(_state_data.get("low_priority_targets") or [])
                    for _t in _inject["low_priority_targets"]:
                        if _t not in _existing_lp:
                            _existing_lp.append(_t)
                    _state_data["low_priority_targets"] = _existing_lp
                if _inject.get("trigger_origin_discovery"):
                    _state_data["trigger_origin_discovery"] = True
                job.state_data = _state_data
                import logging as _log
                _log.getLogger(__name__).info(
                    "findings_extractor: whatweb inject_to_state → job.state_data: "
                    "edge=%s methods=%s classes=%s",
                    _state_data.get("edge_control_detected"),
                    _state_data.get("allowed_http_methods"),
                    _state_data.get("site_classes"),
                )
            except Exception:
                pass
            break  # um finding WhatWeb é suficiente para propagar

    # GAU/waybackurls emitem known_parameters quando encontram URLs com parâmetros
    # sensíveis. Esses parâmetros devem ser preservados no state do job para que
    # a fase de fuzzing (arjun/ffuf-params) os consuma.
    if tool in ("gau", "waybackurls") and job:
        for _rf in raw_findings:
            _inject = (_rf.get("details") or {}).get("inject_to_state") or {}
            _new_params = list(_inject.get("known_parameters") or [])
            if _new_params:
                try:
                    _state_data = dict(job.state_data or {})
                    _existing = list(_state_data.get("known_parameters") or [])
                    _merged = list(dict.fromkeys(_existing + _new_params))[:200]
                    _state_data["known_parameters"] = _merged
                    _state_data["param_fuzzing_pending"] = True
                    job.state_data = _state_data
                    import logging as _log
                    _log.getLogger(__name__).info(
                        "findings_extractor: %s descobriu %d parâmetros → state.known_parameters",
                        tool, len(_new_params),
                    )
                except Exception:
                    pass
                break

    # ── P3b: provenance de aprendizado — se o work item foi semeado pelos 10k
    # learnings HackerOne, marca cada finding p/ a UI mostrar a caixa de uso. ──
    _im = dict(item.item_metadata or {})
    _skill_ids = [str(s) for s in _im.get("skill_ids") or [] if str(s)]
    _skill_context = {
        "skill_ids": _skill_ids,
        "skill_id": _skill_ids[0] if _skill_ids else str(_im.get("skill_id") or ""),
        "skill_consultation_ids": list(_im.get("skill_consultation_ids") or []),
        "skill_attribution": _im.get("skill_attribution"),
        "phase_id": phase_id,
    }
    for _rf in raw_findings:
        _d = dict(_rf.get("details") or {})
        if getattr(item, "id", None) is not None:
            _d["work_item_id"] = int(item.id)
        _source_tool = str(_rf.get("source_tool") or _d.get("source_tool") or _d.get("tool") or tool).strip()
        if _source_tool:
            _d.setdefault("source_tool", _source_tool[:100])
        if str(_d.get("tool") or tool).strip().lower() == "zap-api":
            _d.setdefault("api_tested_via", "openapi_dast")
        _d["skill_context"] = _skill_context
        _rf["details"] = _d

    if str(_im.get("source") or "") == "hackerone_learnings":
        _prov = {
            "source": "hackerone_learnings",
            "vuln_family": _im.get("vuln_family"),
            "learning_count": _im.get("learning_count"),
            "tech_stack": _im.get("tech_stack") or [],
            "rationale": _im.get("rationale") or "Técnica recomendada pelos aprendizados HackerOne para o stack detectado",
            "matched_reports": list(_im.get("matched_reports") or []),
        }
        for _rf in raw_findings:
            _d = dict(_rf.get("details") or {})
            _d["learning_source"] = _prov
            _rf["details"] = _d

    _raw_stdout = str(result.get("stdout_full") or result.get("stdout_preview") or "")
    _stdout_full_path = str(result.get("stdout_full_path") or "")
    if result.get("stdout_truncated_for_parser") and _stdout_full_path:
        try:
            with open(_stdout_full_path, encoding="utf-8", errors="ignore") as _fh:
                _raw_stdout = _fh.read(10_000_000)
        except Exception:
            pass
    _parsed = result.get("parsed_result")
    if _parsed:
        try:
            _raw_stdout = f"{_raw_stdout}\n{json.dumps(_parsed, default=str)}"
        except (TypeError, ValueError):
            pass

    created = persist_finding_dicts(
        db, job, raw_findings,
        default_tool=tool, default_target=target, source_item=item,
        raw_stdout=_raw_stdout or None,
    )
    if meta_persisted and not created:
        db.commit()
    return created


# ── T1: Evidence gate stage 2 helpers ─────────────────────────────────────────

# Map tool → verification tool (more precise follow-up)
_VERIFICATION_TOOL_MAP: dict[str, str] = {
    # Generic → targeted nuclei checks
    "nmap":           "nuclei",
    "nmap-vuln":      "nuclei",
    "nmap-vulscan":   "nuclei",
    "masscan":        "nuclei",
    "shodan-cli":     "nuclei",
    "theharvester":   "nuclei",
    "tech_correlator": "nuclei",
    "curl-headers":   "nuclei-headers",
    "wafw00f":        "nuclei-headers",
    # WAF / header findings → safety check
    "shcheck":        "nuclei-headers",
    # httpx findings → dalfox/arjun
    "httpx":          "dalfox",
    "katana-js":      "dalfox",
    # arjun parameter discovery → targeted injection
    "arjun":          "sqlmap",
}

# Findings that should NOT generate verification items (already definitive)
_NO_VERIFY_TOOLS = {"sqlmap", "dalfox", "wpscan", "hydra", "nuclei-default-credentials"}

# Keywords in title that map to a specific verification tool
_TITLE_VERIFICATION: list[tuple[str, str]] = [
    ("xss",              "dalfox"),
    ("cross-site",       "dalfox"),
    ("sql injection",    "sqlmap"),
    ("sqli",             "sqlmap"),
    ("open redirect",    "nuclei-redirect"),
    ("ssrf",             "nuclei-ssrf"),
    ("lfi",              "nuclei-lfi"),
    ("rce",              "nuclei-rce"),
    ("default credentials", "nuclei-default-credentials"),
    ("exposed",          "nuclei-exposure"),
    ("header",           "nuclei-headers"),
    ("cors",             "nuclei-cors"),
    ("cve-",             "nuclei"),
]


def _seed_verification_work_item(
    db,
    job,
    source_item,
    finding,
    tool: str,
    finding_url: str | None,
) -> None:
    """Create a targeted verification ScanWorkItem for a candidate/hypothesis finding.

    The verification item runs a more precise tool against the same target,
    scoped to the finding's URL when available. On completion, the poll task
    will update the finding's verification_status to "confirmed" or "refuted".
    """
    from app.models.models import ScanWorkItem
    from app.services.scan_work_queue import _tool_profile, apply_phase_tool_metadata, resource_class_for_tool

    source_metadata = dict(getattr(source_item, "item_metadata", None) or {})
    if source_metadata.get("verifies_finding_id") or source_metadata.get("validation_wire_id"):
        return

    if str(tool or "").lower() in _NO_VERIFY_TOOLS:
        return

    target = str(
        finding_url
        or source_metadata.get("execution_target")
        or source_item.target
        or finding.domain
        or ""
    ).strip().split("#easm-wire-", 1)[0]
    if not target:
        return

    # Choose the best verification tool
    title_lower = str(finding.title or "").lower()
    verify_tool = _VERIFICATION_TOOL_MAP.get(tool.lower(), "nuclei")

    # Porta tcpwrapped/inconclusiva: a verificação correta é a sonda RAW
    # (nc -z), não scanner web. Um item por porta, alvo host:port — o profile
    # nc_probe renderiza {host} e {port} a partir do alvo.
    _f_details = dict(getattr(finding, "details", None) or {})
    verify_targets: list[str] = []
    _tw_ports = [
        int(p["port"])
        for p in list(_f_details.get("tcpwrapped_ports") or [])
        if isinstance(p, dict) and str(p.get("port") or "").isdigit()
    ][:5]
    if _tw_ports:
        from urllib.parse import urlparse as _urlparse_probe

        _host = _urlparse_probe(target if "://" in target else f"https://{target}").hostname
        _host = _host or target.split("/")[0].split(":")[0]
        if _host:
            verify_tool = "nc-probe"
            verify_targets = [f"{_host}:{_port}" for _port in _tw_ports]
    if not verify_targets:
        verify_targets = [target]

    # Title-based override
    if verify_tool != "nc-probe":
        for kw, vt in _TITLE_VERIFICATION:
            if kw in title_lower:
                verify_tool = vt
                break

    # CVE specific → nuclei with CVE template
    if verify_tool != "nc-probe" and finding.cve and finding.cve.startswith("CVE-"):
        cve_slug = finding.cve.lower().replace("-", "-")
        verify_tool = f"nuclei-{cve_slug}"

    # Build metadata linking back to the finding
    meta: dict = {
        "source": "evidence_gate_stage2",
        "verifies_finding_id": finding.id,
        "verifies_title": str(finding.title or "")[:120],
        "verifies_tool": tool,
        "verification_url": finding_url or "",
    }
    if str(target or "").startswith("__batch__"):
        batch_targets = [
            str(value).strip()
            for value in source_metadata.get("batch_targets") or []
            if str(value or "").strip()
        ]
        if batch_targets:
            meta["batch_targets"] = batch_targets
            meta["batch_count"] = len(batch_targets)

    # Determine phase: never schedule a verifier inside liveness/recon gate
    # phases. A finding discovered while P06/httpx is running still needs to be
    # verified by the phase that owns the chosen tool; otherwise tools such as
    # dalfox can be queued as P06 and pollute the HTTP-live gate ledger.
    source_phase_id = str(source_item.phase_id or "P09")
    phase_id = source_phase_id
    if source_phase_id not in {
        "P09", "P10", "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P18", "P19", "P20", "P21",
    }:
        phase_id = "P09"
        try:
            from app.services.offensive_operator_core import PHASE_CONTRACTS

            # Prefer phases where the verifier is a first-class required tool,
            # then fall back to optional ownership.
            for required_first in (True, False):
                for candidate_phase, contract in PHASE_CONTRACTS.items():
                    tools = (
                        contract.get("required_tools")
                        if required_first
                        else contract.get("optional_tools")
                    ) or []
                    if verify_tool[:120] in {str(tool) for tool in tools}:
                        phase_id = str(candidate_phase)
                        raise StopIteration
        except StopIteration:
            pass
        except Exception:
            phase_id = "P09"

    rc = resource_class_for_tool(verify_tool)

    # Use a higher priority (lower number = more urgent)
    base_priority = int(source_item.priority or 100)
    verify_priority = max(1, base_priority - 5)

    for verify_target in verify_targets:
        # Check dedup
        already = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id == phase_id,
            ScanWorkItem.tool_name == verify_tool[:120],
            ScanWorkItem.target == verify_target[:500],
        ).first()
        if already:
            continue

        verify_item = build_scan_work_item(
            parent_work_item=source_item,
            derivation_kind="verification",
            scan_job_id=job.id,
            phase_id=phase_id,
            target=verify_target[:500],
            tool_name=verify_tool[:120],
            profile=_tool_profile(verify_tool)[:120],
            resource_class=rc,
            priority=verify_priority,
            status="queued",
            max_attempts=1,  # verification runs once; no retry
            item_metadata=apply_phase_tool_metadata(meta, phase_id, verify_tool[:120], source="evidence_gate_stage2"),
            created_at=__import__("datetime").datetime.now(),
            updated_at=__import__("datetime").datetime.now(),
        )
        # The queue uniqueness contract covers every status, not only active
        # items. A terminal validator is still evidence that this exact
        # phase/tool/target was already scheduled. Use a savepoint as a final
        # concurrency guard so a duplicate can never roll back the finding that
        # requested validation.
        try:
            from sqlalchemy.exc import IntegrityError

            with db.begin_nested():
                db.add(verify_item)
                db.flush()
        except IntegrityError:
            continue
