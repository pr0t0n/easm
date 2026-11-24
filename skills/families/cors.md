---
skill_id: skill.family.cors
name: CORS Misconfiguration
version: 1.1.0
category: vulnerability_testing
family_id: cors
phase_ids:
- P05
- P06
- P13
- P19
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- nuclei-cors
optional_tools:
- curl-headers
- httpx
fallback_tools:
- curl-headers
- httpx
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
- skill.vuln.cors_misconfiguration
aliases:
- cors
- cross origin
- access-control-allow-origin
- wildcard origin
- cors with credentials
- cors misconfiguration
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica cors (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

CORS Misconfiguration — ACAO refletindo Origin arbitrária com ACAC:true.

Família canônica `cors` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.cors_misconfiguration`.

# When To Use

- Fase(s) primária(s): P19
- Fases relacionadas: P05, P06, P13, P19
- Gatilhos/aliases: cors, cross origin, access-control-allow-origin, wildcard origin, cors with credentials, cors misconfiguration

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei-cors`

# Execution Strategy

1. reflexão de origem arbitrária + ACAC:true = leitura cross-origin autenticada
2. null origin (sandbox iframe) e sufixo/prefixo de domínio confiável

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nuclei-cors | templates CORS | stage 1 |

# Payload Candidates

- `Origin: https://attacker.example`
- `Origin: null`
- `Origin: https://target.com.attacker.example`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: ACAO = origem arbitrária + ACAC:true em endpoint autenticado
- weak: ACAO:* sem credenciais (risco baixo)

Política de evidência: cors: sem ACAC:true em endpoint com dado = informational

# Validation Logic

- **Sinal de confirmação**: ACAO refletindo Origin arbitrária com ACAC:true.
- **Método seguro**: Requisição cross-origin de teste confirma leitura de resposta autenticada.
- **Ferramentas de confirmação**: `nuclei-cors`, `curl`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.cors": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "cors"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.cors_misconfiguration) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.cors_misconfiguration — CORS Misconfiguration Risk Validation

> Fonte: `skills/vulnerability_testing/cors_misconfiguration.md` (superseded_by skill.family.cors)

### Objective

Validate CORS policy risk by checking whether arbitrary or attacker-controlled origins are reflected in `Access-Control-Allow-Origin` (ACAO), especially when `Access-Control-Allow-Credentials: true` is present. CORS misconfiguration + credentialed APIs allow cross-origin JavaScript to read authenticated API responses — enabling ATO and data exfiltration in browser-based attacks.

### When To Use

Use when reports or memory mention:
- CORS bypass, `Access-Control-Allow-Origin: *` on authenticated endpoints
- Origin reflection — ACAO mirrors back the `Origin` header value sent by the client
- Wildcard + credentials (this combination is browser-blocked but misconfigured app logic is still wrong)
- `Access-Control-Allow-Origin: null` (exploitable via sandboxed iframes)
- Subdomain CORS trust (`*.target.com`) — combined with XSS or subdomain takeover → full trust bypass
- API returning sensitive data (tokens, PII) with overly permissive CORS

### Preconditions

- API endpoint is in scope.
- Origin canary is approved.
- No browser credential exfiltration is performed.
- Test accounts available for authenticated endpoint testing.

### Offensive Reasoning

- O que essa descoberta pode permitir? Attacker-controlled JS on another origin reads sensitive API responses from authenticated users.
- Isso pode gerar pivo? Yes, if credentialed APIs trust arbitrary origins → ATO without any XSS needed.
- Isso pode expor credenciais? It can expose tokens/data in browser context, but exfiltration is prohibited during testing.
- Isso pode aumentar superficie? Yes, it reveals browser trust-boundary mistakes across API endpoints.
- Isso pode virar attack path? Yes, CORS misconfiguration + subdomain takeover = very high severity chain.

Common HackerOne patterns:
- **Reflected origin**: `Origin: https://attacker.com` → `ACAO: https://attacker.com` + `ACAC: true` → attacker can read any authenticated response.
- **Null origin**: `Origin: null` → `ACAO: null` + `ACAC: true` → sandboxed iframe exploit triggers this.
- **Prefix/suffix bypass**: CORS checks `target.com` but accepts `evil-target.com` (prefix/suffix validation bug).
- **Subdomain wildcard abuse**: CORS trusts `*.target.com` → subdomain takeover + CORS trust = ATO chain.
- **HTTP downgrade**: `Origin: http://target.com` (HTTP, not HTTPS) accepted when only HTTPS should be trusted.

### Execution Strategy

**HOW to test arbitrary origin reflection:**
```bash
### Test 1: Arbitrary attacker origin (most critical case)
curl -s "https://target.com/api/user" \
  -H "Origin: https://evil.attacker.com" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I | grep -iE "access-control-allow-origin|access-control-allow-credentials"
### CRITICAL if:
### Access-Control-Allow-Origin: https://evil.attacker.com
### Access-Control-Allow-Credentials: true

### Test 2: Null origin (sandboxed iframe attack)
curl -s "https://target.com/api/user" \
  -H "Origin: null" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I | grep -iE "access-control-allow-origin|access-control-allow-credentials"
### HIGH if: Access-Control-Allow-Origin: null + ACAC: true

### Test 3: HTTP downgrade (app only checks domain, not scheme)
curl -s "https://target.com/api/user" \
  -H "Origin: http://target.com" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I | grep -iE "access-control-allow-origin"
### MEDIUM if: ACAO: http://target.com (HTTP origin accepted for HTTPS app)
```

**HOW to test origin validation bypass patterns:**
```bash
LEGITIMATE_ORIGIN="https://target.com"

### Test suffix bypass: evil-target.com should NOT be trusted
curl -s "https://target.com/api/sensitive" \
  -H "Origin: https://evil${LEGITIMATE_ORIGIN#https://}" \
  -I | grep -i "access-control-allow-origin"
### If "evil-target.com" reflected: suffix-bypass vulnerability

### Test prefix bypass: target.com.attacker.com should NOT be trusted
curl -s "https://target.com/api/sensitive" \
  -H "Origin: https://target.com.attacker.com" \
  -I | grep -i "access-control-allow-origin"

### Test subdomain trust: sub.target.com should only be trusted if intended
curl -s "https://target.com/api/sensitive" \
  -H "Origin: https://sub.target.com" \
  -I | grep -i "access-control-allow-origin"
### If reflected AND sub.target.com is takeable (see subdomain_takeover skill): HIGH chain
```

**HOW to test unauthenticated endpoint CORS (lower severity):**
```bash
### Without auth token — CORS on public data is low severity even if misconfigured
curl -s "https://target.com/api/public" \
  -H "Origin: https://attacker.com" \
  -I | grep -iE "access-control-allow-origin|access-control-allow-credentials"
### Wildcard ACAO (*) without credentials on public data: INFORMATIONAL
### Wildcard ACAO (*) WITH ACAC: true is impossible (browsers block it) — but note it as logic bug
```

**HOW to determine actual exploitability:**
```bash
### The dangerous combination: arbitrary origin reflected AND credentials allowed
### Check both in one request:
curl -s "https://target.com/api/user/profile" \
  -H "Origin: https://attacker.com" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I 2>&1 | grep -iE "access-control-allow-origin|access-control-allow-credentials|access-control-expose-headers"

### Exploitable chain explanation:
### 1. Attacker hosts JavaScript at https://attacker.com
### 2. Victim visits https://attacker.com (via phishing)
### 3. Attacker's JS sends: fetch('https://target.com/api/user', {credentials: 'include'})
### 4. Browser attaches victim's session cookies
### 5. CORS allows attacker.com origin with credentials
### 6. Response is readable by attacker's JavaScript
### 7. Attacker extracts tokens, PII, or takes account actions
```

**Negative control — confirm origin checking exists:**
```bash
### Confirm the server correctly rejects clearly malicious origins
### (This validates the CORS check isn't just broken for ALL origins)
curl -s "https://target.com/api/user" \
  -H "Origin: https://definitely-not-trusted-canary-12345.example.org" \
  -H "Authorization: Bearer VALID_TOKEN" \
  -I | grep -i "access-control-allow-origin"
### Should NOT reflect the canary origin if CORS is properly configured
### If it does: CORS reflection is completely unrestricted → CRITICAL
```

### Tool Mapping

- curl-headers: CORS header capture with Origin injection.
- curl: body capture when endpoint sensitivity needs confirming.
- nuclei: optional CORS template validation.
- manual_http_probe: fallback for browser-based credentialed CORS PoC.

### Payload Candidates

Origin test values:
```
Origin: https://attacker.com                   # arbitrary external
Origin: null                                   # sandboxed iframe
Origin: https://evil-target.com                # suffix bypass
Origin: https://target.com.attacker.com        # suffix bypass 2
Origin: https://sub.target.com                 # subdomain trust
Origin: http://target.com                      # HTTP downgrade
Origin: https://target.com:8080               # port variation
Origin: https://TARGET.COM                    # case variation
```

### MCP Execution Requirements

Compile a Tool Plan for `curl-headers` via MCP. Expected evidence must include Origin used, CORS response headers, credential mode, and endpoint sensitivity context.

### Expected Evidence

For each CORS test:

- `origin_tested`: exact `Origin` header value sent.
- `acao_response`: `Access-Control-Allow-Origin` value in response.
- `acac_response`: `Access-Control-Allow-Credentials` value (true/false/absent).
- `endpoint_sensitivity`: is the endpoint authenticated? Does it return PII/tokens?
- `exploit_chain`: if reflected origin + ACAC: true — describe the full JS-based exploit chain.
- `negative_control`: origin that should NOT be trusted was also rejected (or was it reflected too?).

**HOW to determine severity:**
- **Critical**: Arbitrary external origin reflected + `ACAC: true` + authenticated sensitive endpoint
- **High**: `null` origin reflected + `ACAC: true`, OR subdomain trust + subdomain is takeable
- **Medium**: Prefix/suffix bypass allows attacker-controlled subdomain, OR HTTP origin accepted
- **Low**: Wildcard ACAO on authenticated endpoint without credentials (session-cookie-only auth)
- **Informational**: Wildcard ACAO on unauthenticated public endpoint

### Validation Logic

**HOW to validate — step by step:**

1. **Inject attacker origin**: `curl -H "Origin: https://attacker.com" ... -I`
2. **Check ACAO header**: does it reflect back `https://attacker.com`?
3. **Check ACAC header**: is `Access-Control-Allow-Credentials: true` present?
4. **Check endpoint auth**: is this an authenticated endpoint with sensitive data?
5. **Run negative control**: inject clearly fake origin — is it also reflected? (Confirms unrestricted reflection)
6. **Test null origin**: `Origin: null` — important for sandboxed iframe attack vector.

Status decisions:
- `validated`: Arbitrary external origin reflected in ACAO AND endpoint is authenticated with sensitive data. If `ACAC: true` also present: direct exploitation in browser context.
- `partial`: Origin reflected but endpoint is unauthenticated/public data only, OR CORS header reflects origin but `ACAC` is false/absent (limited exploitability — no session cookie access).
- `inconclusive`: Server does not set ACAO header in response; origin not reflected; appears to use server-side rendering without CORS requirement.
- `blocked`: Browser-side PoC not available; credential exfiltration out of scope for automated testing.

### Retry Strategy

If `Origin` header is stripped by WAF, try:
- `X-Forwarded-Origin: https://attacker.com`
- Remove `Origin` and add `Referer: https://attacker.com/page`
- Try preflight OPTIONS request instead of simple request

If only authenticated endpoints show CORS reflection, confirm with test account.

#### reddelexc Techniques (2.1.0)

##### CORS + Cache Poisoning → CSRF Token Theft Chain (CloudFlare)
The most severe CORS impact escalation: if a CDN caches a CORS-unrestricted response containing CSRF tokens:
```
1. Target page: GET /account/settings returns CSRF token in body + CORS: allow-origin: *
2. CloudFlare caches this response
3. Attacker's page fetches /account/settings via XHR (allowed by CORS) → reads CSRF token from cached response
4. Uses CSRF token to perform state-changing action on behalf of victim
5. Full ATO without any user interaction beyond visiting the attacker's page
```
Check: `Cache-Control: no-store, no-cache` must be on ALL authenticated pages.

##### CORS Misconfiguration → Internal API Data Theft
When CORS misconfiguration exposes internal/microservice APIs:
```bash
### If internal API at api.internal.target.com has CORS: * with credentials
curl -sS 'https://api.internal.target.com/v1/admin/users'   -H 'Origin: https://evil.com'   -H 'Cookie: session=valid_session'
### Check: Access-Control-Allow-Origin: https://evil.com + Access-Control-Allow-Credentials: true
```
Cross-account access confirmed in NewRelic (NR-wide cross-account access via CORS).

#### codebygk Techniques (3.0.0)

##### Email Hijacking via Cloudflare Email Forwarding + CORS ($6,000)
CORS misconfiguration on email change endpoint combined with email forwarding:
```bash
### Pattern: CORS allows Origin: https://sub.target.com where sub can be controlled
### Step 1: check CORS reflection on sensitive endpoints
curl -s "https://api.target.com/user/email" \
  -H "Origin: https://evil.com" \
  -H "Cookie: $VICTIM_SESSION" -I | grep -i "access-control"
### Step 2: check if email forwarding allows setting custom From-domain
### Cloudflare Email Routing allows catch-all forwarding to external address
### If CORS reflects unvalidated origin AND email verification trusts forwarded mail
### → attacker sets up forwarding, changes victim email via CORS exploit

### Test: does CORS reflect Origin header with credentials?
curl -s "https://api.target.com/account" \
  -H "Origin: https://attacker.controlled.com" \
  -H "Cookie: $SESSION" -v 2>&1 | grep -i "access-control-allow-origin\|access-control-allow-credentials"
```

##### CORS on Internal Microservice (NewRelic Cross-Account — $0 but critical pattern)
Internal APIs between microservices may have overly permissive CORS:
```bash
### Internal APIs accessible via the main app's authenticated session
### Pattern: internal API at api-internal.target.com allows Origin: *.target.com
### Attacker's subdomain (XSS or takeover) can make credentialed requests
curl -s "https://api-internal.target.com/v1/accounts/OTHER_ACCOUNT_ID/data" \
  -H "Origin: https://attacker-sub.target.com" \
  -H "Cookie: $SESSION" -I | grep "Access-Control"
### If ACAO reflects sub.target.com with ACAC: true → cross-account data access
```

### Chaining Opportunities

- CORS reflected origin + subdomain takeover → full ATO chain without any XSS.
- CORS + XSS → CORS restriction bypassed by XSS in trusted origin.
- CORS + `null` origin → sandboxed iframe clickjacking escalation.
- CORS on OAuth callback → authorization code extraction from another origin.
- CORS on `/api/user` with PII → privacy breach without any session compromise.

### False Positive Controls

- Confirm browser-enforceable headers (ACAO + ACAC).
- Confirm `ACAC: true` is actually present — wildcard without credentials is much lower risk.
- Confirm the endpoint returns sensitive data (not just a ping/health endpoint).
- Wildcard ACAO (`*`) + `ACAC: true` is IMPOSSIBLE to exploit (browsers block this combination by spec) — but it indicates broken server logic.

### Post-Execution Updates

Update headers memory, browser trust hypotheses and attack path candidates.

#### Changelog

##### 3.0.0
- Source: codebygk/hackerone-bug-bounty-reports
- Change type: technique_enrichment
- Added: Email hijacking via Cloudflare Email Forwarding + CORS ($6k), internal microservice CORS leading to cross-account access (NewRelic pattern).
- Approved by: human_review
- Approved at: 2026-05-25T00:00:00Z

##### 2.1.0
- Source: reddelexc/hackerone-reports
- Change type: technique_enrichment
- Added: CORS + CloudFlare cache poisoning → CSRF token theft chain, CORS on internal microservice APIs (NewRelic pattern) from reddelexc.
- Approved by: human_review
- Approved at: 2026-05-25T00:00:00Z

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: Origin reflection patterns, null origin exploit, prefix/suffix bypass, subdomain trust chain, severity classification with ACAC impact analysis, exact curl commands, exploit chain explanation.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: gist-risk-coverage-2026-05-20
- Change type: initial_skill
- Added learning: HackerOne manifest includes CORS bypass and misconfiguration reports.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
