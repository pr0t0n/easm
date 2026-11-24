---
skill_id: skill.family.recon
name: Reconhecimento & Discovery (superfície, portas, endpoints, parâmetros)
version: 1.2.0
category: reconnaissance
family_id: recon
phase_ids:
- P01
- P02
- P03
- P04
- P05
- P06
- P07
- P08
- P09
- P16
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: low
requires_authorization: true
required_tools:
- subfinder
- naabu
- httpx
- katana
- arjun
optional_tools:
- amass
- dnsx
- nmap
- whatweb
- wafw00f
- feroxbuster
- gau
- waybackurls
- linkfinder
- paramspider
- ffuf-params
fallback_tools:
- amass
- dnsx
evidence_required:
- request_response_pair
- validation_signal
exit_criteria:
  minimum_tools_attempted: 1
  minimum_evidence_items: 1
  validator_required: true
retry_policy:
  max_attempts: 2
  change_payload_on_retry: true
attack_chain_opportunities: []
allowed_execution_modes:
- safe_validation
- controlled_pentest
safety_rules:
  destructive_payloads_allowed: false
  scope_guard_required: true
legacy_skill_ids:
- skill.recon.subdomain_enumeration
- skill.recon.port_service_discovery
- skill.recon.surface_mapping
- skill.discovery.endpoint_discovery
- skill.discovery.parameter_discovery
aliases:
- recon
- subdomain enumeration
- port scan
- service discovery
- endpoint discovery
- parameter discovery
- surface mapping
- fingerprint
- crawling
- content discovery
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica recon (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Reconhecimento & Discovery (superfície, portas, endpoints, parâmetros) — Ativo/endpoint/parâmetro confirmado por fonte ativa (HTTP/DNS response real).

Família canônica `recon` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.recon.subdomain_enumeration`, `skill.recon.port_service_discovery`, `skill.recon.surface_mapping`, `skill.discovery.endpoint_discovery`, `skill.discovery.parameter_discovery`.

# When To Use

- Fase(s) primária(s): P01, P02, P03, P04, P05, P06, P07, P08, P09
- Fases relacionadas: P01, P02, P03, P04, P05, P06, P07, P08, P09, P16
- Gatilhos/aliases: recon, subdomain enumeration, port scan, service discovery, endpoint discovery, parameter discovery, surface mapping, fingerprint

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `subfinder`, `naabu`, `httpx`, `katana`, `arjun`

# Execution Strategy

1. reconciliar fontes passivas (subfinder/amass/gau) com probe ativo (httpx/dnsx) antes de promover alvo
2. crawl autenticado após captura de sessão (superfície pós-auth difere da anônima)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| httpx | confirma HTTP vivo e fingerprint | stage 1 |
| katana | expande endpoints/parâmetros | stage 2 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: resposta HTTP real com status/headers
- strong: registro DNS resolvido por fonte ativa
- weak: entrada só em arquivo passivo (gau/wayback) sem probe

Política de evidência: recon: fonte passiva única = hypothesis; nunca superfície confirmada

# Validation Logic

- **Sinal de confirmação**: Ativo/endpoint/parâmetro confirmado por fonte ativa (HTTP/DNS response real).
- **Método seguro**: Corroborar descoberta passiva com probe ativo; sem corroboração = hypothesis.
- **Ferramentas de confirmação**: `httpx`, `dnsx`, `katana`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.recon": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "recon"
}
```

# False Positive Control — porta `tcpwrapped` NÃO é serviço exposto

Caso real (2026-11-24, scan #17, vários `*.anac.gov.br`): o nmap reportou
`2000/tcp open tcpwrapped` e `5060/tcp open tcpwrapped` e a plataforma gerou
"Versão de serviço exposta: tcpwrapped ..." + "Portas abertas detectadas"
como se houvesse serviço confirmado.

`tcpwrapped` significa: o handshake TCP completou, mas o serviço encerrou a
conexão **sem enviar banner** — pode ser TCP wrapper (hosts.deny), WAF/IPS de
borda, honeypot ou serviço que só fala com probe específico. É evidência
**inconclusiva**, nunca prova de exposição. Disciplina obrigatória:

1. **Nunca** emitir "versão de serviço exposta" para porta `tcpwrapped` —
   não há versão nenhuma.
2. Porta `tcpwrapped` não eleva severidade nem entra em "portas interessantes"
   do finding agregado; se TODAS as portas forem tcpwrapped, o finding é
   `info` com título "Portas inconclusivas (tcpwrapped)".
3. Toda porta `tcpwrapped` exige **sonda RAW** antes de concluir:
   `nc -z -v -w3 <host> <porta>` (teste mínimo que refuta), banner grab com
   `ncat`, e `nmap -sV --version-all`. O ciclo de adjudicação despacha o
   profile `nc_probe` automaticamente (ver `candidate_validators.needs_nc_probe`).
4. Timeout/erro de rede na sonda RAW é "sem prova", nunca refutação.
5. O parse de saída nmap deve tratar cada linha `PORT/PROTO STATE SERVICE`
   isoladamente — separador de versão é espaço/tab, nunca `\s` (casa `\n` e
   engole a linha da porta seguinte; regressão coberta por
   `tests/test_nmap_tcpwrapped_parser.py`).

Executor: `findings_extractor._extract_nmap_findings` (classificação) +
`finding_adjudication` → profile `nc_probe` do kali-runner (sonda RAW).

# Changelog

### 1.2.0
- Added: seção "False Positive Control — porta tcpwrapped NÃO é serviço exposto" (disciplina de sonda RAW via nc/ncat + classificação inconclusiva no parser nmap)
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.recon.subdomain_enumeration, skill.recon.port_service_discovery, skill.recon.surface_mapping, skill.discovery.endpoint_discovery, skill.discovery.parameter_discovery) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.recon.subdomain_enumeration — Subdomain Enumeration

> Fonte: `skills/reconnaissance/subdomain_enumeration.md` (superseded_by skill.family.recon)

### Objective

Enumerate all subdomains of a target apex domain to expand the authorized attack surface. The goal is to discover hosts that may be running services unknown to the target's security team, including development environments, staging servers, forgotten applications, and internal tooling accidentally exposed to the internet.

### When To Use

Select this skill when:
- The target is an apex domain (e.g., `example.com`)
- No subdomain inventory exists yet in `offensive_state.known_assets`
- `pentest_phase_index` points to P01

Do NOT use when:
- Target is already a specific subdomain or IP address
- `lista_ativos` already contains >10 subdomains from a previous run

### Preconditions

- Target must be an apex domain with valid DNS
- Authorization scope must include `*.target.com`
- Internet egress must be available from the Kali runner

### Offensive Reasoning

Subdomains are the first expansion vector. A pentester thinks:

- "What assets does this company run that I don't know about?"
- "Can I find dev/staging environments with weaker controls than production?"
- "Are there forgotten subdomains pointing at abandoned cloud services (takeover candidates)?"
- "Do any subdomains resolve to internal RFC-1918 ranges that reveal network topology?"
- "Can dangling CNAMEs lead to subdomain takeover and session/credential hijacking?"

Questions to answer for every discovered subdomain:
- Does this subdomain resolve? (live vs. dead)
- What service is running on it?
- Does it have a dangling CNAME pointing to an unclaimed service?
- Is it in scope for further testing?

### Execution Strategy

1. Run `subfinder` passively — fastest, no target traffic, uses CT logs and DNS databases
2. Run `assetfinder` in parallel to supplement with Wayback Machine and certspotter sources
3. If subfinder yields < 5 results, run `amass` for active enumeration
4. Pipe all results through `dnsx` to validate DNS resolution (filters dead subdomains)
5. For known subdomains, run `alterx` permutation generation to find pattern-based subdomains
6. Run `shuffledns` if target appears to have many internal/stealth subdomains

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| subfinder | Passive CT-log and DNS-DB enumeration | Always first |
| assetfinder | Fast Wayback/certspotter supplement | Parallel with subfinder |
| amass | Deep active enumeration with ASN mapping | When passive yields < 10 results |
| dnsx | DNS resolution validation and filtering | After enumeration to filter live |
| alterx | Permutation generation from known subdomains | After base enumeration |
| shuffledns | Brute-force with massdns backend | When deep coverage required |

### Payload Candidates

Not applicable (enumeration, not injection).

Wordlists used by `shuffledns`:
- `/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt`
- Permutations from `alterx` based on discovered pattern

### MCP Execution Requirements

```json
{
  "mcp_request_id": "mcp_P01_subfinder",
  "phase_id": "P01",
  "skill_id": "skill.recon.subdomain_enumeration",
  "tool_name": "subfinder",
  "profile": "subfinder_passive",
  "target": "{{domain}}",
  "arguments": {
    "silent": true,
    "threads": 100
  },
  "expected_evidence": ["subdomain_list", "source_counts"]
}
```

#### Changelog

##### 1.0.0
- Initial version created for the offensive operator skill library.

### Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
| `subdomain_list` | List of discovered subdomains with DNS resolution status | Yes |
| `dns_resolution_proof` | DNS A/CNAME records for each live subdomain | Yes |
| `source_tool_name` | Which tool found each subdomain | Yes |
| `takeover_candidates` | Subdomains with dangling CNAMEs | If found |
| `wildcard_detection` | Whether apex domain has wildcard DNS | Recommended |

Canonical finding format consumed by the application:

```json
{
  "title": "Subdomínios descobertos (<tool>): <count> host(s)",
  "severity": "info",
  "source_worker": "recon",
  "details": {
    "tool": "<subfinder|assetfinder|amass|dnsx|...>",
    "asset": "<root-domain>",
    "discovered_subdomains": ["api.example.com", "admin.example.com"],
    "subdomains": ["api.example.com", "admin.example.com"],
    "resolved_records": [
      {"subdomain": "api.example.com", "type": "A", "value": "203.0.113.10"}
    ],
    "count": 2,
    "evidence": "api.example.com\nadmin.example.com"
  }
}
```

`discovered_subdomains` is the preferred structured field. `subdomains` is kept for legacy parsers. DNS validators should include `resolved_records` when record type/value are available. The application still supports one-host-per-line stdout as a fallback, but downstream asset registration should rely on the structured fields above.

### Validation Logic

**SUCCESS**: At least 1 subdomain resolved successfully, tool completed with exit_code=0

**PARTIAL**: Tool ran but zero subdomains resolved — may indicate wildcard DNS or restricted scope

**FAILURE**: Tool did not complete (timeout, error, no profile mapping)

**FALSE POSITIVE risk**: Wildcard DNS — all random names resolve. Detect via `dnsx` wildcard probe.

### Retry Strategy

Attempt 1: `subfinder` (passive, fast)

Attempt 2 (on failure/timeout):
- Switch to `assetfinder` as fallback
- Reduce thread count if rate-limited
- Log: "subfinder_failed, fallback=assetfinder"

Attempt 3 (if both fail):
- Mark phase as `partial` — log `mcp_unavailable` or `tool_not_found`
- Do NOT mark as `completed`
- Record `skip_reason` in `phase_ledger`

### Chaining Opportunities

| Signal | Creates Hypothesis | Feeds Skill |
|--------|-------------------|------------|
| Dangling CNAME found | `subdomain_takeover_candidate` | `attack_chains/subdomain_takeover_chain.md` |
| Dev/staging subdomain | `weaker_auth_controls` | `vulnerability_testing/auth_bypass.md` |
| Many subdomains (>50) | `broad_attack_surface` | `reconnaissance/port_service_discovery.md` |
| IP range discovered | `network_topology_exposure` | `reconnaissance/port_service_discovery.md` |

### Post-Execution Updates

After execution, update:

```json
{
  "offensive_state.known_assets": ["<all resolved subdomains>"],
  "offensive_state.known_endpoints": [],
  "cross_phase_memory.subdomains": ["<subdomain list>"],
  "cross_phase_memory.dns_records": {"<subdomain>": "<A/CNAME>"},
  "attack_paths": ["<if takeover candidate found>"],
  "active_hypotheses": ["<if dangling CNAME found>"],
  "phase_ledger.P01.status": "completed|partial|blocked",
  "phase_ledger.P01.evidence_ids": ["<evidence_id>"],
  "phase_ledger.P01.tools_success": ["subfinder"],
  "pentest_phase_index": 1
}
```

### skill.recon.port_service_discovery — Port and Service Discovery

> Fonte: `skills/reconnaissance/port_service_discovery.md` (superseded_by skill.family.recon)

### Objective

Identify all open TCP ports and running services on discovered hosts. Combine fast port scanning (naabu) with deep service/version detection (nmap) to build a service inventory that drives all subsequent exploitation phases.

### When To Use

Select this skill when:
- `offensive_state.known_assets` contains hosts from P01
- `discovered_ports` in state is empty or incomplete
- Phase P02 is the current `current_pentest_phase_id`

### Preconditions

- Live host list available from P01 (subdomain enumeration)
- Authorization scope includes active probing
- Raw socket capability available in Kali container (naabu/masscan)

### Offensive Reasoning

Every open port is a potential entry point. A pentester thinks:

- "Which services are running that shouldn't be exposed to the internet?"
- "Are there database ports (3306, 5432, 27017) open without authentication?"
- "Is there an admin panel on a non-standard port?"
- "Are there services running old versions with known CVEs?"
- "Does the service banner reveal exact version info for CVE matching?"

Questions for every open port:
- What service is running?
- What version?
- Is there a known CVE for this version?
- Is this service expected to be public-facing?
- Does this port indicate a broader internal exposure?

### Execution Strategy

1. **Pre-screen** with `naabu` (top-1000 ports, fast SYN scan) → get open port list
2. **Deep scan** with `nmap -sV -sC` on open ports only → get service/version + NSE scripts
3. **HTTP probe** with `httpx` on ports 80, 443, 8080, 8443, and any HTTP-like ports from nmap → get live web targets for P03+
4. For large networks (>50 hosts), use `masscan` for initial discovery before naabu

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| naabu | Fast TCP port pre-screen (top-1000) | Always first |
| nmap | Service/version detection + NSE scripts | On ports found by naabu |
| masscan | Internet-scale stateless scan | Large CIDR ranges |
| httpx | HTTP/HTTPS probe on discovered ports | After port scan |

### Payload Candidates

Not applicable (port scanning, not payload injection).

Port ranges:
- Top-1000 (default naabu)
- Web ports: 80, 443, 8080, 8443, 3000, 5000, 8000, 9000
- Database ports: 3306, 5432, 27017, 6379, 9200
- Admin ports: 9090, 9443, 4848, 8161, 15672

### MCP Execution Requirements

```json
{
  "mcp_request_id": "mcp_P02_naabu",
  "phase_id": "P02",
  "skill_id": "skill.recon.port_service_discovery",
  "tool_name": "naabu",
  "profile": "naabu_top1000",
  "target": "{{host_ip}}",
  "arguments": {
    "top_ports": 1000,
    "silent": true,
    "rate": 1000
  },
  "expected_evidence": ["open_ports", "host_port_pairs"]
}
```

#### Changelog

##### 1.0.0
- Initial version created for the offensive operator skill library.

### Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
| `open_ports_list` | List of open TCP ports per host | Yes |
| `service_banners` | Service name + version from nmap -sV | Yes |
| `protocol_per_port` | TCP/UDP protocol per port | Yes |
| `nse_findings` | NSE script output (default scripts) | Recommended |
| `http_live_targets` | HTTP/HTTPS URLs confirmed live by httpx | Yes (if web) |

### Validation Logic

**SUCCESS**: At least 1 open port found and service banner obtained

**PARTIAL**: Ports found but nmap service detection failed (timeout on deep scan)

**FAILURE**: naabu did not complete — log failure reason

**FALSE POSITIVE risk**: Filtered ports (RST vs. DROP) may appear closed under firewall rate limiting. Adjust scan rate.

### Retry Strategy

Attempt 1: `naabu` at rate=1000

Attempt 2 (on timeout/filtered):
- Reduce rate to 200
- Try `nmap --top-ports 200 -T3` as fallback
- Log: "naabu_timeout, rate_reduced, fallback=nmap"

### Chaining Opportunities

| Signal | Creates Hypothesis | Feeds Skill |
|--------|-------------------|------------|
| Port 22 open (SSH) | `brute_force_ssh_viable` | `vulnerability_testing/auth_bypass.md` |
| Port 3306/5432 open | `database_exposed_to_internet` | `vulnerability_testing/auth_bypass.md` |
| Port 27017 open (MongoDB) | `noauth_mongodb_candidate` | `vulnerability_testing/auth_bypass.md` |
| Port 6379 open (Redis) | `unauthenticated_redis` | `vulnerability_testing/auth_bypass.md` |
| Port 8080/9090 open | `admin_panel_on_alt_port` | `discovery/endpoint_discovery.md` |

### Post-Execution Updates

```json
{
  "discovered_ports": ["<port list>"],
  "offensive_state.known_assets": ["<host:port pairs>"],
  "cross_phase_memory.services": {"<host:port>": "<service/version>"},
  "cross_phase_memory.http_targets": ["<live web targets from httpx>"],
  "active_hypotheses": ["<per chaining signal>"],
  "phase_ledger.P02.status": "completed|partial|blocked",
  "phase_ledger.P02.evidence_ids": ["<evidence_id>"],
  "pentest_phase_index": 2
}
```

### skill.recon.surface_mapping — Complete Surface Mapping & Environment Analysis

> Fonte: `skills/reconnaissance/surface_mapping.md` (superseded_by skill.family.recon)

### Objective

Build a complete environmental profile of the target before any exploitation phase begins. This skill answers the question: **what is this target, how is it built, what does it expose, and what secrets has it leaked?** Output drives skill selection — you cannot choose the right vulnerability skill without knowing the technology stack, WAF presence, exposed attack surface, and historical endpoints.

### When To Use

Run this skill ONCE per target host/domain before any vulnerability testing phase. It is the mandatory prerequisite for:
- Choosing the correct injection payloads (tech stack determines SQLi syntax, SSTI engine, deserialization gadgets)
- Knowing whether a WAF is present (affects payload encoding strategy)
- Finding hidden endpoints that wordlist fuzzing alone misses (JS analysis, archives)
- Detecting already-leaked secrets in exposed repositories or JS bundles
- Understanding certificate scope for subdomain attack surface

Run AGAIN after significant new subdomains are discovered in P01.

### Preconditions

- Target host/URL is confirmed in scope
- At minimum one HTTP/HTTPS live URL available (from httpx_probe in P01/P02)
- Internet egress available from Kali runner

### Offensive Reasoning

Before attacking, a pentester needs to answer:

- **What technology runs here?** Ruby on Rails → mass assignment risk. PHP → type juggling, LFI. Java → deserialization. Node.js → prototype pollution. Python → SSTI with Jinja2.
- **What framework and version?** Known CVEs depend on exact version — Spring Boot 2.2.x has actuator exposure, WordPress 5.x has specific plugin CVEs.
- **Is there a WAF?** Cloudflare/Akamai/AWS WAF = payloads must be encoded differently. No WAF = raw payloads work.
- **What does the TLS certificate reveal?** SAN extensions expose ALL subdomains and internal hostnames. Certificate issuer reveals hosting provider.
- **What security headers are missing?** Missing CSP = XSS easier to exploit. Missing HSTS = downgrade possible. Missing X-Frame-Options = clickjacking viable.
- **What endpoints exist in JS bundles?** SPAs put API routes in JS — these are NOT found by directory brute-force.
- **What has been cached in Wayback Machine?** Old parameter names, deprecated endpoints, old API versions still running.
- **Are there secrets in exposed .git or JS bundles?** API keys, tokens, hardcoded passwords — immediate critical finding.
- **What does email/OSINT reveal?** Employee emails → credential stuffing, phishing, password reset attacks.

### Execution Strategy

#### Phase A: Technology Fingerprinting

**HOW to fingerprint technology stack:**
```bash
TARGET="https://target.com"
HOST="target.com"

### Full HTTP probe with tech detection — most important single command
httpx -u "$TARGET" \
  -status-code -title -tech-detect -tls-probe \
  -server -content-type -web-server \
  -follow-redirects -no-color -json \
  -silent 2>/dev/null | tee /tmp/httpx_fingerprint.json
cat /tmp/httpx_fingerprint.json | python3 -m json.tool 2>/dev/null | \
  grep -E '"tech"|"server"|"title"|"status_code"|"webserver"'

### WhatWeb deep fingerprint (level 3 = aggressive — sends more probes)
whatweb --no-errors -a 3 --log-json=/tmp/whatweb.json "$TARGET" 2>/dev/null
cat /tmp/whatweb.json | python3 -m json.tool 2>/dev/null | \
  grep -A2 '"string"' | head -60

### Banner grab via curl — server header + X-Powered-By + framework hints
curl -sI "$TARGET" | grep -iE \
  "server:|x-powered-by:|x-aspnet|x-generator|x-drupal|x-wp|via:|x-varnish:|x-cache:"

### Identify CMS / framework from HTML meta tags and JS file names
curl -s "$TARGET" | grep -iE \
  'wordpress|drupal|joomla|laravel|django|rails|symfony|nextjs|nuxtjs|gatsby|react|angular|vue|wp-content|/wp-|Powered by' \
  | head -20
```

**HOW to detect server-side language and framework version:**
```bash
### Check generator meta tag
curl -s "$TARGET" | grep -i '<meta.*generator' | head -5

### PHP version disclosure (X-Powered-By: PHP/7.4.3)
curl -sI "$TARGET" | grep -i "php"

### ASP.NET version disclosure
curl -sI "$TARGET" | grep -iE "X-AspNet|X-AspNetMvc|__ViewState"

### WordPress version via readme.html or meta
curl -s "$TARGET/readme.html" | grep -i "version" | head -5
curl -s "$TARGET/?v=" | grep -io 'ver=[0-9.]*' | head -5

### Node.js / Express hints
curl -sI "$TARGET" | grep -iE "express|node|x-powered-by"

### Spring Boot actuator exposure (critical)
for path in /actuator /actuator/health /actuator/env /actuator/mappings /actuator/beans; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET$path")
  echo "Spring actuator $path: $status"
done

### Django debug mode (stack traces)
curl -s "$TARGET/DOESNOTEXIST_1337" | grep -i "django\|settings.py\|INSTALLED_APPS" | head -5
```

**HOW to detect CDN and hosting infrastructure:**
```bash
### CDN detection from response headers
curl -sI "$TARGET" | grep -iE \
  "cf-ray:|x-cache:|x-amz|cloudfront|fastly|akamai|x-sucuri|incapsula|x-cdn"

### Reverse DNS and hosting provider
dig +short "$HOST" | while read ip; do
  echo "IP: $ip"
  host "$ip" 2>/dev/null | grep -v "not found"
  # ASN lookup
  curl -s "https://ipinfo.io/${ip}" 2>/dev/null | python3 -m json.tool | grep -E '"org"|"asn"' || true
done
```

#### Phase B: WAF Detection

**HOW to detect WAF and understand bypass requirements:**
```bash
### Primary WAF detection
wafw00f "$TARGET" 2>/dev/null | tee /tmp/waf_detection.txt
cat /tmp/waf_detection.txt | grep -iE "waf|firewall|detected|behind"

### Manual WAF detection via probe payloads (check if blocked)
### If WAF is present, these return 403/406/429/503 or WAF challenge page
WAF_PROBE='<script>alert(1)</script>'
status=$(curl -s -o /dev/null -w "%{http_code}" \
  "${TARGET}/?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${WAF_PROBE}')")")
echo "WAF probe response: $status"
### 200 = no WAF filtering; 403/406 = WAF present and blocking

### WAF fingerprint from error page
curl -s "${TARGET}/?q=%27%3Cscript%3E" | grep -iE \
  "cloudflare|sucuri|incapsula|imperva|barracuda|f5|fortiweb|modsecurity|akamai|fastly" | head -5

### Check rate limiting headers (WAF vs application-level)
curl -sI "$TARGET" | grep -iE "x-ratelimit|retry-after|x-sucuri|x-fw-|server:.*nginx" | head -10
```

#### Phase C: HTTP Security Headers Audit

**HOW to perform complete security header audit:**
```bash
### Full header capture
curl -sI "$TARGET" -L | tee /tmp/response_headers.txt

### Parse each security header — presence and value
echo "=== SECURITY HEADERS AUDIT: $TARGET ==="

### HSTS
HSTS=$(grep -i "strict-transport-security" /tmp/response_headers.txt)
[ -n "$HSTS" ] && echo "[+] HSTS: $HSTS" || echo "[-] HSTS: MISSING — downgrade attack possible"

### Content-Security-Policy
CSP=$(grep -i "content-security-policy:" /tmp/response_headers.txt)
[ -n "$CSP" ] && echo "[+] CSP: $CSP" || echo "[-] CSP: MISSING — XSS exploitation easier"

### X-Frame-Options
XFO=$(grep -i "x-frame-options" /tmp/response_headers.txt)
[ -n "$XFO" ] && echo "[+] X-Frame-Options: $XFO" || echo "[-] X-Frame-Options: MISSING — clickjacking viable"

### X-Content-Type-Options
XCTO=$(grep -i "x-content-type-options" /tmp/response_headers.txt)
[ -n "$XCTO" ] && echo "[+] X-Content-Type-Options: $XCTO" || echo "[-] X-Content-Type-Options: MISSING"

### Permissions-Policy / Feature-Policy
PP=$(grep -i "permissions-policy\|feature-policy" /tmp/response_headers.txt)
[ -n "$PP" ] && echo "[+] Permissions-Policy: found" || echo "[-] Permissions-Policy: MISSING"

### Referrer-Policy
RP=$(grep -i "referrer-policy" /tmp/response_headers.txt)
[ -n "$RP" ] && echo "[+] Referrer-Policy: $RP" || echo "[-] Referrer-Policy: MISSING — token leakage in Referer"

### CORS headers (check if overly permissive)
CORS=$(grep -i "access-control-allow-origin" /tmp/response_headers.txt)
[ -n "$CORS" ] && echo "[!] CORS: $CORS — VERIFY if wildcard or arbitrary"

### Cache-Control on sensitive pages
CACHE=$(grep -i "cache-control" /tmp/response_headers.txt)
[ -n "$CACHE" ] && echo "[+] Cache-Control: $CACHE" || echo "[-] Cache-Control: check on authenticated endpoints"

### Cookie attributes — check login endpoint specifically
echo "=== COOKIE SECURITY ==="
curl -s -X POST "$TARGET/login" \
  -d "user=test&pass=test" \
  -D - -o /dev/null 2>/dev/null | grep -i "set-cookie" | while read -r ck; do
  echo "Cookie header: $ck"
  echo "$ck" | grep -qi "HttpOnly" || echo "  [!] MISSING HttpOnly — XSS session theft possible"
  echo "$ck" | grep -qi "Secure" || echo "  [!] MISSING Secure — cookie sent over HTTP"
  echo "$ck" | grep -qi "SameSite" || echo "  [!] MISSING SameSite — CSRF risk"
done
```

#### Phase D: TLS and Certificate Analysis

**HOW to perform full TLS/certificate audit:**
```bash
### Protocol version and cipher suite audit
sslscan --no-colour "${HOST}:443" 2>/dev/null | tee /tmp/sslscan.txt
grep -E "SSL|TLS|WARN|FATAL|Accepted|Rejected" /tmp/sslscan.txt | head -30

### Key findings to flag:
grep -E "SSLv|TLSv1\.0|TLSv1\.1|RC4|DES|EXPORT|NULL|anon" /tmp/sslscan.txt && \
  echo "[!] WEAK PROTOCOL OR CIPHER DETECTED" || echo "[+] No deprecated protocols found"

### Certificate details — SAN = ALL SCOPE SUBDOMAINS
echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" 2>/dev/null \
  | openssl x509 -noout -text 2>/dev/null \
  | grep -A5 "Subject Alternative Name\|Subject:\|Issuer:\|Not Before\|Not After\|DNS:" \
  | head -40

### Extract ALL SANs (Subject Alternative Names) — expands scope
echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" 2>/dev/null \
  | openssl x509 -noout -text 2>/dev/null \
  | grep -oP 'DNS:[^,\s]+' | sort -u | tee /tmp/cert_sans.txt
echo "[+] Certificate SANs (potential scope expansion):"
cat /tmp/cert_sans.txt

### Certificate expiry
echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" 2>/dev/null \
  | openssl x509 -noout -dates 2>/dev/null

### Full testssl audit (comprehensive — run if time allows)
testssl --fast --color 0 "$TARGET" 2>/dev/null | \
  grep -E "CRITICAL|HIGH|MEDIUM|WARN|OK " | head -40
```

#### Phase E: Web Crawling and Spidering

**HOW to crawl and spider the application to discover all linked URLs:**
```bash
### Katana — JS-aware active crawler (most comprehensive)
### -jc: parse JavaScript; -kf all: find all forms; -d 3: depth 3
katana -u "$TARGET" -d 3 -jc -kf all -silent \
  -o /tmp/katana_urls.txt 2>/dev/null
echo "[+] Katana found $(wc -l < /tmp/katana_urls.txt) URLs"
cat /tmp/katana_urls.txt | sort -u | head -30

### Hakrawler — fast crawler (links, robots.txt, sitemap.xml, forms)
echo "$TARGET" | hakrawler -d 3 -u 2>/dev/null \
  | tee /tmp/hakrawler_urls.txt | wc -l | xargs echo "[+] Hakrawler found:"

### Gospider — form and sitemap spider
gospider -s "$TARGET" -d 3 -c 5 --quiet 2>/dev/null \
  | grep -oP 'https?://[^\s"]+' | sort -u \
  | tee /tmp/gospider_urls.txt | wc -l | xargs echo "[+] Gospider found:"

### Combine all crawler results
cat /tmp/katana_urls.txt /tmp/hakrawler_urls.txt /tmp/gospider_urls.txt 2>/dev/null \
  | grep -oP 'https?://[^\s"]+' | sort -u | tee /tmp/all_crawled_urls.txt
echo "[+] Total unique crawled URLs: $(wc -l < /tmp/all_crawled_urls.txt)"

### Identify interesting patterns in crawled URLs
echo "=== HIGH-INTEREST CRAWLED PATHS ==="
grep -iE "/admin|/api/|/graphql|/upload|/file|/download|/export|/backup|/config|\\.env|\\.git" \
  /tmp/all_crawled_urls.txt | sort -u

### Extract parameter names from crawled URLs (feeds parameter_discovery)
grep -oP '[\?&][a-zA-Z_0-9-]+=?' /tmp/all_crawled_urls.txt | \
  sed 's/[?&]//' | sed 's/=//' | sort | uniq -c | sort -rn | head -30
```

#### Phase F: Archive URL Mining

**HOW to mine historical URLs from web archives:**
```bash
### GetAllURLs — mines Wayback, CommonCrawl, AlienVault OTX, URLScan
gau "$HOST" --threads 5 --subs 2>/dev/null \
  | tee /tmp/gau_urls.txt | wc -l | xargs echo "[+] GAU URLs found:"

### Wayback Machine specifically
waybackurls "$HOST" 2>/dev/null \
  | tee /tmp/wayback_urls.txt | wc -l | xargs echo "[+] Wayback URLs found:"

### Combine archive results
cat /tmp/gau_urls.txt /tmp/wayback_urls.txt 2>/dev/null \
  | sort -u | tee /tmp/all_archive_urls.txt
echo "[+] Total archive URLs: $(wc -l < /tmp/all_archive_urls.txt)"

### Find old API versions, deprecated endpoints (HIGH VALUE)
echo "=== DEPRECATED/OLD ENDPOINTS ==="
grep -iE "/api/v[0-9]|/v[0-9]/|/api/[0-9]|\.php\?|\.asp\?|\.aspx\?|\.jsp\?" \
  /tmp/all_archive_urls.txt | sort -u | head -20

### Find sensitive file types in archive
echo "=== SENSITIVE FILE TYPES IN ARCHIVES ==="
grep -iE "\.(sql|bak|backup|config|cfg|conf|env|log|key|pem|cert|zip|tar|gz|json|yaml|xml|csv|xls)" \
  /tmp/all_archive_urls.txt | sort -u | head -20

### Extract ALL historical parameter names (attack surface mapping)
echo "=== HISTORICAL PARAMETERS ==="
cat /tmp/all_archive_urls.txt | grep -oP '[?&][a-zA-Z0-9_-]+=' | \
  sed 's/[?&]//' | sed 's/=//' | sort | uniq -c | sort -rn | head -40

### Find subdomains in archived URLs (scope expansion)
grep -oP 'https?://[a-zA-Z0-9.-]+\.' /tmp/all_archive_urls.txt | \
  sed 's|https\?://||' | sed 's/\.//' | sort -u | \
  grep -v "^$" | tee /tmp/archive_subdomains.txt | head -20
```

#### Phase G: JavaScript Analysis

**HOW to extract hidden endpoints, API routes, and secrets from JavaScript:**
```bash
### Step 1: Find all JS file URLs
JS_URLS=$(curl -s "$TARGET" | grep -oP '(src|href)="[^"]*\.js[^"]*"' | \
  sed 's/(src|href)="//;s/"//' | \
  grep -v "^//" | sed "s|^/|${TARGET%/}/|")
echo "[+] JS files found: $(echo "$JS_URLS" | wc -l)"
echo "$JS_URLS" | head -10

### Step 2: Download and analyze each JS file
mkdir -p /tmp/js_analysis
for jsurl in $(echo "$JS_URLS" | head -20); do
  filename=$(echo "$jsurl" | md5sum | cut -c1-8)
  curl -s "$jsurl" -o "/tmp/js_analysis/${filename}.js" 2>/dev/null
done

### Step 3: Extract API endpoints from JS bundles
echo "=== API ENDPOINTS IN JS ==="
grep -roP '("|'"'"')(/api/[a-zA-Z0-9/_-]+|/v[0-9]+/[a-zA-Z0-9/_-]+)("|'"'"')' \
  /tmp/js_analysis/ | grep -oP '/[a-zA-Z0-9/_-]+' | sort -u | head -40

### Step 4: Extract hardcoded secrets (API keys, tokens, passwords)
echo "=== POTENTIAL SECRETS IN JS ==="
grep -roiEh \
  '(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|bearer|private[_-]?key)\s*[:=]\s*["\x27][a-zA-Z0-9+/=_-]{8,}' \
  /tmp/js_analysis/ | head -20
### IMPORTANT: Redact any real values before recording as evidence

### Step 5: Extract domain/host patterns (internal services, endpoints)
echo "=== HOSTS AND DOMAINS IN JS ==="
grep -roP 'https?://[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}[/a-zA-Z0-9._-]*' \
  /tmp/js_analysis/ | grep -v "schemas\|example\.com\|w3\.org\|mozilla\|jquery\|google" | \
  sort -u | head -30

### Step 6: GraphQL schema patterns
echo "=== GRAPHQL PATTERNS ==="
grep -roiE 'query\s|mutation\s|subscription\s|__typename|gql`|graphql' \
  /tmp/js_analysis/ | head -10

### Alternative: use katana with JS crawl and extract API paths from output
katana -u "$TARGET" -jc -silent 2>/dev/null | \
  grep -E "^https?://$HOST" | \
  grep -iE "/api/|/graphql|/rpc|/v[0-9]" | sort -u | head -20
```

#### Phase H: Secret Scanning

**HOW to scan for leaked secrets in exposed code repositories:**
```bash
### Check if .git is exposed
GIT_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET/.git/HEAD")
if [ "$GIT_STATUS" = "200" ]; then
  echo "[CRITICAL] .git/ EXPOSED — source code accessible"
  
  # Dump the repo config
  curl -s "$TARGET/.git/config" | head -20
  
  # Scan for secrets using trufflehog on the exposed git
  trufflehog git "$TARGET/.git/" --no-verification --json 2>/dev/null | \
    python3 -m json.tool | grep -A5 '"DetectorName"\|"Raw"' | head -40
  # IMPORTANT: Redact actual secret values in evidence
  
  # Scan with gitleaks if repo can be cloned
  git clone --depth 1 "$TARGET/.git/" /tmp/exposed_git_repo 2>/dev/null && \
    gitleaks detect --source /tmp/exposed_git_repo \
      --report-format json \
      --report-path /tmp/gitleaks_report.json \
      --no-git 2>/dev/null && \
    cat /tmp/gitleaks_report.json | python3 -m json.tool | \
      grep -E '"RuleID"|"File"|"Match"' | head -40
else
  echo "[+] .git/ not directly exposed (HTTP $GIT_STATUS)"
fi

### Scan downloaded JS files for secrets with trufflehog
trufflehog filesystem /tmp/js_analysis/ --no-verification --json 2>/dev/null | \
  python3 -m json.tool | grep -E '"DetectorName"|"SourceMetadata"' | head -20

### Scan for common secret patterns in all collected content
grep -rioEh \
  '(AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36}|xoxb-[0-9]+-[a-zA-Z0-9]+|sk-[a-zA-Z0-9]{32,}|AIza[0-9A-Za-z_-]{35})' \
  /tmp/js_analysis/ /tmp/exposed_git_repo/ 2>/dev/null | head -10
### AWS AKIA: IAM key; ghp/ghr: GitHub token; xoxb: Slack; sk-: OpenAI; AIza: Google API
```

#### Phase I: SAST on Exposed Source Code

**HOW to run SAST if source code is accessible:**
```bash
### Only run if .git was exposed or source code downloaded
if [ -d "/tmp/exposed_git_repo" ]; then
  echo "=== SAST SCAN ON EXPOSED SOURCE ==="
  
  # Semgrep: detect injection patterns, misconfigs, hardcoded secrets
  semgrep scan /tmp/exposed_git_repo \
    --config auto \
    --severity WARNING \
    --severity ERROR \
    --json \
    --output /tmp/semgrep_results.json \
    --quiet 2>/dev/null
  
  # Parse results: count by severity and category
  python3 -c "
import json, sys
try:
  data = json.load(open('/tmp/semgrep_results.json'))
  results = data.get('results', [])
  print(f'Total findings: {len(results)}')
  from collections import Counter
  cats = Counter(r['check_id'].split('.')[0] for r in results)
  for cat, count in cats.most_common(10):
    print(f'  {cat}: {count}')
  # Show top 5 HIGH severity
  high = [r for r in results if r.get('extra', {}).get('severity') in ['ERROR', 'WARNING']][:5]
  for r in high:
    print(f\"  [{r['extra']['severity']}] {r['check_id']}: {r['path']}:{r['start']['line']}\")
except Exception as e:
  print(f'SAST parse error: {e}')
" 2>/dev/null

  # Bandit for Python code
  bandit -r /tmp/exposed_git_repo \
    -f json \
    -o /tmp/bandit_results.json \
    --severity-level medium \
    --confidence-level medium \
    2>/dev/null
  python3 -c "
import json
try:
  data = json.load(open('/tmp/bandit_results.json'))
  issues = data.get('results', [])
  print(f'Bandit findings: {len(issues)}')
  for i in issues[:10]:
    print(f\"  [{i['issue_severity']}] {i['test_name']}: {i['filename']}:{i['line_number']}\")
except: pass
" 2>/dev/null
fi
```

#### Phase J: OSINT Collection

**HOW to collect email and organizational OSINT:**
```bash
### theHarvester — emails, names, hosts from public sources
theharvester -d "$HOST" -b google,bing,linkedin,certspotter,crtsh \
  -l 100 -f /tmp/theharvester_results 2>/dev/null
cat /tmp/theharvester_results.json 2>/dev/null | python3 -m json.tool | \
  grep -E '"emails"|"hosts"' | head -30

### Extract emails for credential stuffing intelligence
python3 -c "
import json
try:
  data = json.load(open('/tmp/theharvester_results.json'))
  emails = data.get('emails', [])
  print(f'Emails found: {len(emails)}')
  for e in emails[:20]:
    print(f'  {e}')
except: pass
" 2>/dev/null

### Certificate Transparency for additional subdomains
curl -s "https://crt.sh/?q=%.${HOST}&output=json" 2>/dev/null | \
  python3 -c "
import json, sys
try:
  data = json.load(sys.stdin)
  names = sorted(set(
    name.strip().lstrip('*.')
    for entry in data
    for name in entry.get('name_value', '').split('\n')
    if '.' in name and not name.startswith('@')
  ))
  print(f'crt.sh subdomains: {len(names)}')
  for n in names[:30]: print(f'  {n}')
except Exception as e:
  print(f'crt.sh parse error: {e}')
" 2>/dev/null
```

#### Phase K: Shodan OSINT

**HOW to query Shodan for infrastructure intelligence:**
```bash
### Initialize Shodan CLI with API key from environment (injected by docker-compose)
shodan init "$SHODAN_API_KEY" 2>/dev/null
shodan info 2>/dev/null | head -3  # Confirm key is valid and show plan/credits

### Resolve target IPs first (Shodan queries are IP or filter based)
TARGET_IPS=$(dig +short "$HOST" | grep -oP '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
echo "[+] Resolved IPs for $HOST: $TARGET_IPS"
```

**HOW to get full host intelligence per IP:**
```bash
### Full Shodan host report — open ports, banners, vulns, ASN, org, geo
for IP in $TARGET_IPS; do
  echo "=== Shodan host: $IP ==="
  shodan host "$IP" 2>/dev/null | tee "/tmp/shodan_${IP}.txt"
  # Key sections in output:
  #   Organization: who owns this IP block
  #   OS: detected OS
  #   Ports: all open ports Shodan last saw
  #   Vulns: CVE IDs Shodan correlated (e.g. CVE-2021-44228)
  #   Data: service banners per port (HTTP headers, SSH banner, FTP banner)
done
```

**HOW to search Shodan by hostname and SSL certificate:**
```bash
### All Shodan-indexed hosts matching the domain (includes subdomains, CDN IPs)
echo "=== Shodan search: hostname:$HOST ==="
shodan search --fields ip_str,port,org,product,version "hostname:$HOST" 2>/dev/null \
  | tee /tmp/shodan_hostname.txt | head -30

### SSL certificate search — finds all hosts presenting certs for this domain
### This exposes infrastructure hidden behind CDN (real origin IPs)
echo "=== Shodan search: ssl.cert.subject.CN:$HOST ==="
shodan search --fields ip_str,port,org,ssl.cert.subject.cn \
  "ssl.cert.subject.CN:$HOST" 2>/dev/null \
  | tee /tmp/shodan_ssl.txt | head -20

### SAN-based search — finds wildcards and related certs
echo "=== Shodan search: ssl.cert.subject.CN:*.$HOST ==="
shodan search --fields ip_str,port,org,ssl.cert.subject.cn \
  "ssl.cert.subject.CN:*.$HOST" 2>/dev/null | head -20

### Count total results before downloading
shodan count "hostname:$HOST" 2>/dev/null | xargs echo "[+] Total Shodan results for hostname:"
```

**HOW to enumerate org infrastructure and ASN:**
```bash
### Get ASN from resolved IP
for IP in $TARGET_IPS; do
  ASN_INFO=$(shodan host "$IP" 2>/dev/null | grep -iE "ASN:|Organization:" | head -2)
  echo "IP $IP: $ASN_INFO"
  
  # Extract ASN number for broader infrastructure mapping
  ASN=$(shodan host "$IP" 2>/dev/null | grep -oP 'AS\d+')
  if [ -n "$ASN" ]; then
    echo "=== All hosts in $ASN (sample: top 20) ==="
    shodan search --fields ip_str,port,product,hostnames \
      "asn:$ASN" --limit 100 2>/dev/null | head -20
    shodan count "asn:$ASN" 2>/dev/null | xargs echo "[+] Total IPs in $ASN:"
  fi
done
```

**HOW to find exposed services and misconfigurations via Shodan:**
```bash
### Check for specific high-value exposed services on target IPs/org
ORG=$(shodan host $(echo $TARGET_IPS | awk '{print $1}') 2>/dev/null | grep "Organization:" | cut -d: -f2- | xargs)

if [ -n "$ORG" ]; then
  # Exposed databases (immediate critical finding)
  for DB_PORT in "3306" "5432" "27017" "6379" "9200" "9042"; do
    COUNT=$(shodan count "org:\"$ORG\" port:$DB_PORT" 2>/dev/null)
    [ "$COUNT" -gt 0 ] 2>/dev/null && \
      echo "[!] EXPOSED DB port $DB_PORT in org \"$ORG\": $COUNT hosts"
  done

  # Exposed admin interfaces
  for ADMIN in "8080" "8443" "9090" "9443" "4848" "15672" "5601"; do
    COUNT=$(shodan count "org:\"$ORG\" port:$ADMIN" 2>/dev/null)
    [ "$COUNT" -gt 0 ] 2>/dev/null && \
      echo "[!] Admin port $ADMIN in org: $COUNT hosts"
  done

  # RDP / VNC exposed
  shodan count "org:\"$ORG\" port:3389" 2>/dev/null | xargs echo "[!] RDP exposed:"
  shodan count "org:\"$ORG\" port:5900" 2>/dev/null | xargs echo "[!] VNC exposed:"
fi
```

**HOW to extract CVE intelligence from Shodan:**
```bash
### Shodan automatically correlates service banners to CVEs
for IP in $TARGET_IPS; do
  echo "=== CVEs for $IP ==="
  shodan host "$IP" 2>/dev/null | grep -A2 "Vulns:" | head -10
  # If CVEs appear: cross-reference with component_memory_corruption.md
  # Example output: CVE-2021-44228 (Log4Shell), CVE-2022-22965 (Spring4Shell)
done

### Search specifically for known-vulnerable products on org IPs
if [ -n "$ORG" ]; then
  shodan search --fields ip_str,port,product,version \
    "org:\"$ORG\" has_vuln:true" --limit 20 2>/dev/null | head -20
fi
```

**HOW to discover real origin IPs behind CDN/WAF:**
```bash
### Many targets use Cloudflare/Akamai but Shodan indexes the REAL origin
### Search for server header patterns that bypass CDN
echo "=== Origin IP detection via Shodan SSL ==="
shodan search --fields ip_str,port,org,ssl.cert.subject.cn,hostnames \
  "ssl.cert.subject.CN:$HOST -org:Cloudflare -org:Fastly -org:Akamai" 2>/dev/null \
  | head -10
### Any result NOT in CDN ASN = potential real origin IP

### Historical DNS via Shodan (shows past IPs before CDN migration)
shodan search --fields ip_str,port,hostnames,timestamp \
  "hostname:$HOST" 2>/dev/null | \
  awk '{print $1}' | sort -u | head -20
```

### Tool Mapping

| Tool | Purpose | Phase |
|------|---------|-------|
| httpx | HTTP probe + technology detection | A |
| whatweb | CMS/framework fingerprint | A |
| curl | Header audit, cookie check, manual probes | A, C, D |
| wafw00f | WAF/firewall vendor detection | B |
| sslscan | TLS protocol/cipher audit | D |
| testssl | Comprehensive TLS vulnerability scan | D |
| openssl | Certificate SAN extraction | D |
| katana | JS-aware active crawling | E |
| hakrawler | Fast link/form crawler | E |
| gospider | Sitemap/form/spider | E |
| gau | Archive URL mining (multi-source) | F |
| waybackurls | Wayback Machine URL extraction | F |
| gitleaks | Secret detection in git repos | H |
| trufflehog | Secret detection in git/filesystem | H |
| semgrep | SAST pattern scanning | I |
| bandit | Python-specific SAST | I |
| theharvester | Email/host OSINT (Google, LinkedIn, crtsh) | J |
| shodan | Infrastructure OSINT: open ports, CVEs, origin IPs, ASN, exposed services | K |

### Expected Evidence

- `tech_fingerprint`: technology stack from httpx/whatweb — CMS, framework, language, version, hosting provider
- `waf_detection_result`: WAF vendor (or "none detected") — affects all subsequent payload strategy
- `security_headers_audit`: table of present/absent security headers with severity impact
- `tls_certificate_profile`: protocol versions supported, weak ciphers, certificate expiry, SAN list
- `crawl_url_list`: unique URLs found by katana/hakrawler/gospider — count and high-interest paths
- `archive_url_list`: URLs from gau/wayback — old endpoints, deprecated API versions, historical parameters
- `js_endpoints_found`: API routes and hosts extracted from JS bundles
- `secrets_scan_result`: gitleaks/trufflehog findings — REDACTED values, only pattern types and locations
- `sast_findings`: semgrep/bandit result counts and categories (only if source accessible)
- `osint_emails`: email addresses found via theHarvester (feed credential attack intelligence)
- `cert_sans`: all Subject Alternative Names from TLS certificate (scope expansion)
- `shodan_host_report`: open ports, banners, OS, org, geo and Shodan-correlated CVEs per IP
- `shodan_origin_ips`: real origin IPs found behind CDN/WAF via SSL cert search
- `shodan_exposed_services`: databases/admin panels/RDP/VNC open on org ASN

### Validation Logic

**HOW to validate — step by step:**

1. **Tech fingerprint obtained**: httpx output contains at least `tech` array and `server` field.
2. **WAF status known**: wafw00f ran and reported either vendor or "no WAF detected" — both are valid.
3. **Security headers audited**: curl -I ran and output parsed for all 7 key headers.
4. **TLS audited**: sslscan ran on port 443; any deprecated protocols flagged.
5. **Crawl completed**: katana/hakrawler ran and produced URL list (even 0 results = valid for SPAs).
6. **Archives mined**: gau/waybackurls ran and output written.
7. **JS analyzed**: at least one JS file downloaded and scanned for endpoints and secrets.
8. **Secret scan ran**: gitleaks/trufflehog ran on any discovered code — even 0 findings is valid.
9. **theHarvester ran**: email/host collection attempted — even 0 emails is valid.
10. **Shodan queried**: `shodan host` ran on at least one resolved IP — confirms or expands Shodan-indexed surface.

Status decisions:
- `validated`: At least 3 of the 8 phases completed with evidence collected per phase.
- `partial`: Fewer than 3 phases completed; tool failures blocked key data collection.
- `inconclusive`: Target behind strict WAF blocking all probes; all tool timeouts.
- `blocked`: Target requires auth before any content visible — escalate to authenticated recon.

### Skill Selection Output

Based on surface mapping output, drive the following vulnerability skill selection:

| Finding | Recommended Next Skill |
|---------|----------------------|
| PHP detected | `sqli.md`, `path_traversal.md`, `command_injection.md` |
| Java/Spring detected | `deserialization.md`, `ssrf.md` (actuator), `ssti.md` |
| Node.js/Express detected | `ssti.md` (EJS), `prototype_pollution` |
| Python/Django/Flask detected | `ssti.md` (Jinja2), `sqli.md` |
| WordPress detected | `component_memory_corruption.md`, `sqli.md` |
| No CSP header | `xss.md`, `stored_xss_testing.md` (easier exploitation) |
| No X-Frame-Options | `clickjacking.md` |
| Missing HSTS | `crypto_storage.md` |
| Cookie without HttpOnly | `xss.md` → session theft viable |
| No WAF detected | All payload variants — no encoding needed |
| WAF detected (Cloudflare) | Use encoded/obfuscated payloads in all injection skills |
| `.git/` exposed | Immediate: `information_disclosure.md`, secret scan |
| `/actuator` 200 | `ssrf.md`, `information_disclosure.md` |
| GraphQL in JS | `graphql.md` |
| JWT in JS or headers | `jwt_oauth.md` |
| Old API versions in archive | Regression test with `api_security.md` |
| Emails found | Input to `account_takeover.md` credential stuffing path |
| Shodan CVEs on IP | `component_memory_corruption.md` (verify and exploit) |
| Shodan origin IP behind CDN | Re-test all skills directly on origin (bypasses WAF) |
| Shodan: DB port open on org | `auth_bypass.md` (unauthenticated DB access) |
| TLS 1.0/1.1 supported | `crypto_storage.md` (critical finding) |
| Weak cipher suite | `crypto_storage.md` |
| SAN reveals new subdomains | Re-run `subdomain_enumeration.md` with new scope |
| Secrets in JS/git | Immediate escalation to human review |

### Post-Execution Updates

Update `offensive_state`, `cross_phase_memory`, `hypothesis_engine`, `attack_path_engine`, and `phase_ledger`:

```json
{
  "cross_phase_memory.tech_stack": {
    "cms": "<WordPress|Drupal|custom>",
    "language": "<PHP|Java|Python|Node|Ruby>",
    "framework": "<Laravel|Spring|Django|Express|Rails>",
    "version": "<detected version or null>",
    "hosting": "<AWS|GCP|Azure|Cloudflare>"
  },
  "cross_phase_memory.waf": "<vendor or none>",
  "cross_phase_memory.security_headers": {
    "hsts": true,
    "csp": false,
    "x_frame_options": false
  },
  "cross_phase_memory.tls": {
    "weak_protocols": [],
    "weak_ciphers": [],
    "cert_expiry": "<date>",
    "san_list": []
  },
  "cross_phase_memory.crawled_endpoints": [],
  "cross_phase_memory.archive_params": [],
  "cross_phase_memory.js_api_routes": [],
  "cross_phase_memory.secrets_found": false,
  "cross_phase_memory.git_exposed": false,
  "cross_phase_memory.shodan": {
    "open_ports": [],
    "cves_found": [],
    "origin_ips_behind_cdn": [],
    "exposed_services_org": []
  },
  "active_hypotheses": [],
  "attack_paths": [],
  "phase_ledger.surface_mapping.status": "completed|partial|blocked",
  "phase_ledger.surface_mapping.evidence_ids": []
}
```

#### Changelog

##### 1.0.0
- Source: manual-seed + profiles/reconnaissance.yaml audit
- Change type: initial_skill
- Added: Complete 11-phase surface mapping covering technology fingerprinting, WAF detection, security headers audit, TLS/certificate analysis, web crawling/spidering, archive URL mining, JavaScript endpoint extraction, secret scanning, SAST on exposed code, theHarvester OSINT (email/host collection), and Shodan OSINT (IP intelligence, CVEs, origin IP discovery, exposed service enumeration per ASN/org).
- Gap addressed: Existing recon skills (subdomain_enumeration, port_service_discovery, endpoint_discovery, parameter_discovery) do NOT cover tech fingerprinting, WAF detection, JS analysis, secret scanning, SAST, or Shodan infrastructure intelligence — this skill fills those critical gaps.
- Shodan requires SHODAN_API_KEY env variable (injected via docker-compose from host environment).
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

### skill.discovery.endpoint_discovery — Endpoint and Content Discovery

> Fonte: `skills/discovery/endpoint_discovery.md` (superseded_by skill.family.recon)

### Objective

Discover all accessible endpoints, directories, files, and administrative panels on HTTP/HTTPS targets. Map the complete application attack surface by combining wordlist fuzzing with crawling, focusing on endpoints that expose functionality, sensitive data, or administrative access.

### When To Use

Select this skill when:
- `cross_phase_memory.http_targets` contains live HTTP/HTTPS URLs from P02
- `discovered_paths` in state is empty or incomplete
- Phase P03 is the current `current_pentest_phase_id`

### Preconditions

- Live HTTP/HTTPS targets from P02 httpx probe
- Authorization scope includes directory/content enumeration
- SecLists wordlists available in Kali container

### Offensive Reasoning

Every web application has hidden endpoints. A pentester thinks:

- "Is there an `/admin` or `/wp-admin` panel accessible without authentication?"
- "Are there backup files like `config.php.bak`, `database.sql`, `.env` exposed?"
- "Does the app have a `.git/` directory that leaks source code?"
- "Are there API endpoints at `/api/v1/`, `/api/v2/`, `/graphql`?"
- "Are there file upload endpoints at `/upload`, `/files`, `/attachments`?"
- "Does `/actuator/` or `/metrics` expose Spring Boot internals?"

Questions for every discovered path:
- What HTTP methods does it accept? (GET, POST, PUT, DELETE)
- Does it require authentication? (200 vs 401 vs 302 to login)
- What does the response size tell us? (same size = soft 404, different = real content)
- Does this path reveal framework, version, or technology?
- Is this path linked from the homepage or entirely hidden?

### Execution Strategy

1. **Fast wordlist fuzz** with `ffuf` on top-level paths (common directories, admin panels, backup extensions)
2. **Recursive fuzz** with `feroxbuster` on interesting paths found in step 1
3. **Crawl** with `katana` or `hakrawler` to find JS-linked paths that wordlists miss
4. **Filter false positives** — exclude same-size responses, WAF catch-alls
5. For APIs, run dedicated API wordlists (`/api/v1`, `/v2`, `/graphql`, `/swagger`, `/openapi`)

Priority wordlists:
- `raft-large-directories.txt` — 60k+ directories
- `common.txt` — quick wins (admin, backup, config, etc.)
- `api-endpoints.txt` — REST/GraphQL API paths
- `backup-ext.txt` — `.bak`, `.old`, `.orig`, `.swp`, `.zip`

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| ffuf | Fast HTTP fuzzer with wordlist | Always first |
| feroxbuster | Recursive directory brute-force | After initial ffuf hits |
| gobuster | Alternate directory brute-forcer | Fallback when ffuf unavailable |
| dirsearch | Python-based directory scanner | Fallback |
| katana | Active JS-aware crawler | After fuzzing for linked paths |
| hakrawler | Fast passive crawler | Alternative to katana |

### Payload Candidates

Not injection-focused (content discovery). Key file/path targets:

```

#### Changelog

##### 1.0.0
- Initial version created for the offensive operator skill library.
### Admin panels
/admin, /administrator, /wp-admin, /cpanel, /panel

### Sensitive files
/.env, /.git/HEAD, /.git/config, /config.php, /database.sql
/backup.zip, /backup.tar.gz, /.htpasswd, /web.config

### API paths
/api, /api/v1, /api/v2, /graphql, /swagger-ui.html, /openapi.json, /v1, /v2

### Framework paths
/actuator, /actuator/env, /actuator/health, /metrics, /health
/phpinfo.php, /info.php, /server-status, /server-info

### File upload
/upload, /uploads, /files, /attachments, /media
```

### MCP Execution Requirements

```json
{
  "mcp_request_id": "mcp_P03_ffuf",
  "phase_id": "P03",
  "skill_id": "skill.discovery.endpoint_discovery",
  "tool_name": "ffuf",
  "profile": "ffuf_dirs",
  "target": "{{http_target_url}}",
  "arguments": {
    "wordlist": "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt",
    "threads": 50,
    "timeout": 10,
    "filter_status": "404,400,403",
    "output_format": "json"
  },
  "expected_evidence": ["discovered_paths", "http_status_codes", "response_sizes"]
}
```

### Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
| `discovered_paths` | List of valid URLs with status codes | Yes |
| `http_status_codes` | HTTP response code per path | Yes |
| `response_sizes` | Content-Length per response (dedup filter) | Yes |
| `interesting_files` | Backup/config/source files found | If found |
| `admin_panels` | Admin/management interfaces discovered | If found |
| `api_endpoints` | REST/GraphQL API paths discovered | If found |
| `redirect_targets` | 301/302 redirect destinations | Recommended |

### Validation Logic

**SUCCESS**: At least 5 valid paths discovered (status 200/301/302/403), at least 1 non-homepage response

**PARTIAL**: ffuf completed but < 5 unique paths found — may indicate WAF filtering or sparse app

**FAILURE**: ffuf failed to connect, all responses same size (WAF catch-all), or tool not found

**FALSE POSITIVE risk**: WAF returns 200 for every path with same content. Detect by checking response size variance. Use `ffuf` `-fs` to filter by size.

### Retry Strategy

Attempt 1: `ffuf` with `raft-large-directories.txt` at 50 threads

Attempt 2 (on WAF/rate-limit):
- Reduce threads to 10, add delay
- Switch wordlist to `common.txt` (smaller, less noisy)
- Try `gobuster` as fallback
- Log: "ffuf_rate_limited, threads_reduced, fallback=gobuster"

### Chaining Opportunities

| Signal | Creates Hypothesis | Feeds Skill |
|--------|-------------------|------------|
| `.git/HEAD` accessible | `git_source_code_exposed` | `attack_chains/exposed_git_to_credential_leak.md` |
| `/admin` returns 200 | `admin_panel_no_auth` | `vulnerability_testing/auth_bypass.md` |
| `/upload` endpoint found | `file_upload_attack_surface` | `vulnerability_testing/file_upload.md` |
| `/.env` accessible | `env_credentials_exposed` | `attack_chains/exposed_git_to_credential_leak.md` |
| `/api/v1` found | `api_surface_found` | `discovery/parameter_discovery.md` |
| `/actuator/env` returns 200 | `spring_boot_internals_exposed` | `vulnerability_testing/ssrf.md` |
| `phpinfo.php` found | `tech_fingerprint_phpinfo` | `vulnerability_testing/sqli.md` |

### Post-Execution Updates

```json
{
  "offensive_state.known_endpoints": ["<discovered URLs>"],
  "cross_phase_memory.http_targets": ["<updated with new endpoints>"],
  "cross_phase_memory.interesting_paths": ["<admin/upload/api paths>"],
  "active_hypotheses": ["<per chaining signal>"],
  "attack_paths": ["<if .git or .env found>"],
  "phase_ledger.P03.status": "completed|partial|blocked",
  "phase_ledger.P03.evidence_ids": ["<evidence_id>"],
  "pentest_phase_index": 3
}
```

### skill.discovery.parameter_discovery — Parameter and Input Discovery

> Fonte: `skills/discovery/parameter_discovery.md` (superseded_by skill.family.recon)

### Objective

Discover all HTTP request parameters (GET, POST, JSON, headers) that an application accepts. Parameter discovery is the prerequisite for all injection testing — you cannot test what you cannot find. Focus on finding hidden parameters, non-documented API fields, and parameters that suggest dangerous processing (file paths, URLs, SQL IDs).

### When To Use

Select this skill when:
- `offensive_state.known_endpoints` contains web application URLs from P03
- Parameter inventory is empty in `cross_phase_memory`
- Phase P04 is the current `current_pentest_phase_id`

### Preconditions

- HTTP/HTTPS endpoints from P03 endpoint discovery
- Authorization scope includes parameter fuzzing
- Arjun and paramspider available in Kali container

### Offensive Reasoning

Parameters are injection points. A pentester thinks:

- "Does this endpoint accept a `url=` or `redirect=` parameter I can use for SSRF?"
- "Is there a hidden `debug=` or `admin=` parameter that changes application behavior?"
- "Does the search endpoint accept a `q=` parameter? That's an XSS/SQLi candidate."
- "Is there an `id=` or `user_id=` parameter that I can enumerate (IDOR)?"
- "Does the file download have a `path=` or `file=` parameter? Path traversal candidate."
- "Are there parameters in JavaScript files that aren't in the HTML forms?"

Parameter naming patterns that signal vulnerability classes:
- `url=`, `redirect=`, `next=`, `return_to=` → SSRF/Open Redirect
- `id=`, `user_id=`, `account=` → IDOR
- `file=`, `path=`, `include=`, `page=` → LFI/Path Traversal
- `q=`, `search=`, `query=`, `name=` → XSS/SQLi
- `cmd=`, `exec=`, `command=` → RCE (critical priority)
- `template=`, `view=`, `lang=` → SSTI

### Execution Strategy

1. **Historical parameter mining** with `gau` and `waybackurls` → mine archived URLs for parameter names
2. **Active parameter discovery** with `arjun` → smart wordlist + behavior difference detection
3. **Spider for form parameters** with `katana` → extract form fields, JS-injected params
4. **POST body fuzzing** with `ffuf` on API endpoints → discover JSON/form body keys
5. Deduplicate and classify by parameter name patterns (see offensive reasoning)

Arjun strategy:
- GET params: default scan with `--get`
- POST params: `--post` with `application/x-www-form-urlencoded`
- JSON params: `--json` for API endpoints returning `Content-Type: application/json`
- Headers: check for `X-Forwarded-For`, `X-Real-IP`, `X-Original-URL` behavior changes

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| arjun | Active parameter discovery via behavior diff | Always first |
| paramspider | Historical parameter mining from web archives | Parallel with arjun |
| gau | GetAllURLs — mine URLs from multiple sources | For URL parameter harvest |
| waybackurls | Wayback Machine URL parameter harvest | Supplement gau |
| ffuf | POST/JSON body parameter fuzzing | API endpoints |
| katana | Active crawler for form/JS parameters | After fuzzing |

### Payload Candidates

Not injection testing (parameter discovery only). Detection signals:

```

#### Changelog

##### 1.0.0
- Initial version created for the offensive operator skill library.
### Parameters that indicate dangerous processing:
url, redirect, return, next, dest, destination, forward, target
file, path, include, page, view, template, load
id, uid, user_id, account_id, order_id, invoice_id
cmd, exec, command, shell, run, ping, test
q, query, search, keyword, term, input, name
callback, jsonp, domain, host, endpoint
```

### MCP Execution Requirements

```json
{
  "mcp_request_id": "mcp_P04_arjun",
  "phase_id": "P04",
  "skill_id": "skill.discovery.parameter_discovery",
  "tool_name": "arjun",
  "profile": "arjun_param_discover",
  "target": "{{http_endpoint_url}}",
  "arguments": {
    "stable": true,
    "rate": 100,
    "delay": 0,
    "timeout": 10
  },
  "expected_evidence": ["discovered_parameters", "parameter_types", "endpoints_with_params"]
}
```

### Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
| `discovered_parameters` | List of parameter names per endpoint | Yes |
| `parameter_types` | GET/POST/JSON/header classification | Yes |
| `endpoints_with_params` | Full URL + param pairs | Yes |
| `dangerous_param_patterns` | Parameters matching high-risk naming patterns | If found |
| `historical_params` | Params from web archive mining | Recommended |
| `js_parameters` | Parameters extracted from JavaScript files | Recommended |

### Validation Logic

**SUCCESS**: At least 1 parameter discovered per target endpoint, parameter type classified

**PARTIAL**: Tool ran but 0 parameters found — may indicate server-side rendering with no params, or strict WAF

**FAILURE**: Arjun did not complete or target unreachable

**FALSE POSITIVE risk**: Arjun may report parameters that don't actually change behavior. Verify by comparing baseline vs. parameter response sizes.

### Retry Strategy

Attempt 1: `arjun` with stable mode, rate=100

Attempt 2 (on timeout/WAF blocking):
- Reduce rate to 20, add delay between requests
- Switch to `paramspider` (passive, no active probing)
- Log: "arjun_blocked, rate_reduced, fallback=paramspider"

### Chaining Opportunities

| Signal | Creates Hypothesis | Feeds Skill |
|--------|-------------------|------------|
| `url=` or `redirect=` found | `ssrf_candidate_parameter` | `vulnerability_testing/ssrf.md` |
| `id=` or `user_id=` found | `idor_candidate_parameter` | `vulnerability_testing/auth_bypass.md` |
| `q=` or `search=` found | `xss_sqli_candidate_parameter` | `vulnerability_testing/xss.md`, `vulnerability_testing/sqli.md` |
| `file=` or `path=` found | `lfi_traversal_candidate` | `vulnerability_testing/ssrf.md` |
| `cmd=` or `exec=` found | `rce_candidate_parameter` | `vulnerability_testing/auth_bypass.md` |
| `template=` or `view=` found | `ssti_candidate_parameter` | `vulnerability_testing/xss.md` |

### Post-Execution Updates

```json
{
  "cross_phase_memory.parameters": {"<endpoint>": ["<param_list>"]},
  "cross_phase_memory.dangerous_params": ["<high_risk_parameter_endpoints>"],
  "active_hypotheses": ["<per chaining signal>"],
  "attack_paths": ["<if cmd= or exec= found>"],
  "phase_ledger.P04.status": "completed|partial|blocked",
  "phase_ledger.P04.evidence_ids": ["<evidence_id>"],
  "pentest_phase_index": 4
}
```
