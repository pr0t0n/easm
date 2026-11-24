---
skill_id: skill.family.web_cache
name: Web Cache Poisoning / Deception
version: 1.1.0
category: vulnerability_testing
family_id: web_cache
phase_ids:
- P05
- P12
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- cache_deception_validator
optional_tools:
- curl-headers
- nuclei
fallback_tools:
- curl-headers
- nuclei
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
- skill.vuln.web_cache
aliases:
- web cache
- cache poisoning
- cache deception
- unkeyed header
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica web_cache (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Web Cache Poisoning / Deception — Resposta envenenada servida a partir do cache (Age/hit) para parâmetro/header unkeyed.

Família canônica `web_cache` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.web_cache`.

# When To Use

- Fase(s) primária(s): P12
- Fases relacionadas: P05, P12
- Gatilhos/aliases: web cache, cache poisoning, cache deception, unkeyed header

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `cache_deception_validator`

# Execution Strategy

1. identificar cache (Age, X-Cache, CDN) e unkeyed inputs (headers/cookies/params)
2. cache deception: /conta.css servindo conteúdo de /conta cacheado

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| cache_deception_validator | decepção com canário | stage 1 |

# Payload Candidates

- `X-Forwarded-Host: canary.example`
- `?cachebuster=<rand>`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: canário servido do cache para URL sem o parâmetro
- weak: resposta cacheada sem input refletido

Política de evidência: web_cache: exigir canário próprio servido do cache

# Validation Logic

- **Sinal de confirmação**: Resposta envenenada servida a partir do cache (Age/hit) para parâmetro/header unkeyed.
- **Método seguro**: Injetar canário em header unkeyed e confirmar que resposta cacheada o contém — canário inócuo.
- **Ferramentas de confirmação**: `cache_deception_validator`, `curl-headers`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.web_cache": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "web_cache"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.web_cache) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.web_cache — Web Cache Security Risk Assessment

> Fonte: `skills/vulnerability_testing/web_cache.md` (superseded_by skill.family.web_cache)

### Objective

Assess web cache poisoning and web cache deception risk without poisoning the shared cache for real users. Use canary-only techniques to identify whether the cache key excludes security-relevant headers or whether private responses can be cached.

**Cache Poisoning**: Attacker injects a malicious payload into a cached response that is served to other users.
**Cache Deception**: Attacker tricks a victim into caching their private response, then retrieves it.

### When To Use

Use when reports or memory mention:
- Web cache poisoning (Host header, X-Forwarded-Host, X-Forwarded-Scheme injection)
- Web cache deception (private page accessible at `.css`, `.js` suffixed URL)
- HTTP request smuggling → cache poisoning combo
- Cache key confusion (CDN vs backend key mismatch)
- Cached CSRF tokens
- Cached `Set-Cookie` or authentication tokens in shared cache
- CDN misconfiguration (Cloudflare, Fastly, Akamai, Varnish, Nginx)

### Preconditions

- Target cache behavior can be observed safely.
- Validation uses canary paths — no shared-user impact.
- Sensitive data is redacted and not collected at scale.
- Web cache deception tests use test account only, never real user data.

### Offensive Reasoning

- O que essa descoberta pode permitir? Serving attacker-controlled or private content from cache.
- Isso pode gerar pivo? Yes, cache issues can expose tokens or enable stored client-side impact.
- Isso pode expor credenciais? It may expose tokens or personal data if private pages are cached.
- Isso pode aumentar superficie? Yes, cache key behavior affects many routes.
- Isso pode virar cadeia de risco? Yes, cache deception → information disclosure; cache poisoning → stored XSS.

Common HackerOne Web Cache patterns (TOPWEBCACHE):
- **X-Forwarded-Host poisoning**: Include `X-Forwarded-Host: attacker.com` — if the response uses this host in a URL (e.g., password reset, CDN asset URL, script src) and gets cached, all users receive the attacker's version.
- **X-Forwarded-Scheme poisoning**: `X-Forwarded-Scheme: javascript` → triggers protocol-relative URL issue in some apps.
- **Cache deception via path extension**: `/account/settings.css` — CDN caches it as static; authenticated content served from cache to attacker.
- **Unkeyed header injection**: The cache key doesn't include a header that affects the response (e.g., `Accept-Language`, `X-Forwarded-For`).
- **Cache poisoning + XSS**: The cached response includes an attacker-controlled value that executes JS for all users.
- **HTTP Request Smuggling → cache poisoning**: Smuggled request poisons the cache for legitimate users' next requests.

### Execution Strategy

**HOW to detect cache behavior:**
```bash
### Step 1: Determine if the response is cached
curl -sI "https://target.com/page" | grep -iE "cache-control|age|x-cache|cf-cache-status|via|x-varnish"
### Indicators:
### Age: >0 → response is from cache, not origin
### X-Cache: HIT → CDN served from cache
### CF-Cache-Status: HIT → Cloudflare cache hit
### Via: varnish → Varnish proxy
```

**HOW to test cache key exclusion (poisoning precondition):**
```bash
### Step 2: Test if X-Forwarded-Host changes the response but is NOT part of the cache key
### Send request WITH canary header — use unique canary value
curl -s "https://target.com/page" \
  -H "X-Forwarded-Host: canary-1337.example.com" \
  | grep -i "canary-1337"
### If canary appears in response: X-Forwarded-Host influences response

### Step 3: Check if the response gets cached by sending a second request WITHOUT the header
curl -sI "https://target.com/page" | grep -iE "age:|x-cache"
### If Age: >0 and X-Cache: HIT without the canary header on second request:
### → The poisoned response was cached and served without the header
### CRITICAL: This means others would receive the canary value in the response
```

**Specific header tests (safe canary values only):**
```bash
### Test headers for cache key exclusion
for header in "X-Forwarded-Host" "X-Forwarded-Scheme" "X-Forwarded-For" \
              "X-Host" "X-Forwarded-Proto" "Forwarded"; do
  response=$(curl -s "https://target.com/" -H "$header: canary1337.test.com")
  if echo "$response" | grep -q "canary1337"; then
    echo "UNKEYED HEADER FOUND: $header"
  fi
done
```

**HOW to test web cache deception:**
```bash
### Authenticated as test user — check if private page caches with static extension
### Step 1: Access private page with .css extension
curl -s "https://target.com/account/profile.css" \
  -H "Cookie: session=TEST_ACCOUNT_SESSION" \
  -w "\n--- STATUS: %{http_code} Cache: %{http_code} ---\n" \
  | tee cache_deception_step1.txt

### Step 2: Access the same URL WITHOUT cookies (attacker perspective)
curl -sI "https://target.com/account/profile.css" \
  | grep -iE "age:|x-cache"
### If Age: >0 → the private page was cached as a "static" resource
### Attacker can now access the cached private content without authentication

### Extensions to try:
### .css, .js, .png, .jpg, .gif, .ico, .woff, .svg, /..;/, /.json
```

**Cache key difference test:**
```bash
### Same URL path, different Host header — does the CDN treat them as the same cache key?
curl -sI "https://target.com/api/user" -H "Host: target.com" | grep -i age
curl -sI "https://target.com/api/user" -H "Host: www.target.com" | grep -i age
### If both return Age: >0 but different bodies → cache key confusion
```

### Tool Mapping

- curl-headers: cache and CDN header capture.
- curl: body hash and canary response capture.
- manual_review: assess shared-cache safety before any active check.
- manual_http_probe: fallback for authenticated browser flows.

### Payload Candidates

Cache poisoning canary headers:
```
X-Forwarded-Host: canary.example.com
X-Forwarded-Scheme: javascript
X-Forwarded-For: 127.0.0.1
X-Host: canary.example.com
Forwarded: host=canary.example.com
```

Cache deception path suffixes:
```
/account/profile.css
/account/settings.js
/api/user/me.png
/admin/dashboard/..;/
/private-page/.well-known/
```

### MCP Execution Requirements

Compile a Tool Plan for `curl-headers` via MCP with strict canary controls. Evidence must include baseline, canary and cache header comparison. Never use non-canary values in poisoning tests; never store real user data.

### Expected Evidence

For cache poisoning tests:

- `baseline_cache_headers`: Age, X-Cache, CF-Cache-Status, Cache-Control on normal request.
- `canary_response`: response body with canary header injected — does it appear in response?
- `cache_hit_after_poison`: second request (without canary header) showing Age:>0 or X-Cache:HIT.
- `unkeyed_header_identified`: the specific header that influences response but is not in cache key.
- `reflected_value_in_cached_response`: exact field/URL where the canary appears (script src, form action, etc.).
- `safety_boundary`: confirmation that the canary was a harmless value and no real poisoning occurred.

For cache deception tests:

- `private_page_with_extension`: response to `/account/profile.css` with authentication.
- `cache_status_after_access`: cache headers showing the private page was stored.
- `unauthenticated_access`: second request without cookie — Age:>0 means attacker can retrieve it.
- `data_sensitivity`: what data would be exposed from the cached private page.

**HOW to confirm cache poisoning risk:**
- Canary value appears in the response body (e.g., in a `<script src="//canary.example.com/...">` tag).
- A subsequent request without the canary header returns the same poisoned response (Age: >0).
- The affected field is actionable: script src, form action, redirect URL, password reset link.

**HOW to confirm cache deception risk:**
- Private endpoint returns 200 with authenticated content when accessed with `.css`/`.js` extension.
- CDN caches the response (Age: >0 on second request without cookies).
- Unauthenticated request returns the cached private content.

### Validation Logic

**HOW to validate — step by step:**

1. **Identify caching layer**: Check response headers for CDN/proxy indicators.
2. **Confirm cache key**: Does the response change based on a header NOT in the cache key?
3. **Test canary injection**: Send canary-valued header, check if it appears in response.
4. **Test cache persistence**: Check if the canary-polluted response gets cached (Age: >0 on follow-up request without canary header).
5. **Assess impact**: Is the reflected value in a security-sensitive field (script src, link, redirect URL)?
6. **For deception**: Verify private data is accessible unauthenticated via the extension-suffixed URL.

Status decisions:
- `validated`: (Poisoning) Canary reflected AND cached AND in actionable field. (Deception) Private page cached and accessible without authentication.
- `partial`: Canary reflected but not cached OR cache hit but value not in actionable field.
- `inconclusive`: No cache indicators found, canary not reflected, or all headers are keyed.
- `blocked`: Shared cache poisoning would affect real users without canary safety; test not permitted.

### Retry Strategy

Retry only with a different canary header or path. Do not attempt persistent poisoning.

If initial canary headers fail:
- Try query parameter as cache buster: `?cb=1337` with the canary in the header.
- Try fat GET: send body with GET request (unkeyed body injection).
- Try pragma/cache-control variants: `Pragma: akamai-x-check-cacheable`.

### Chaining Opportunities

- Cache deception to information disclosure (private data exposed).
- Cache poisoning to stored XSS (script injection served from cache to all users).
- Cached CSRF token to account risk (victim's CSRF token served to attacker).
- HTTP request smuggling to cache poisoning.

### False Positive Controls

- Confirm response came from cache (Age: >0), not origin (Age: 0 or absent).
- Compare private and public routes.
- Use canary values unique to the test run to avoid confusion with other requests.
- Confirm the caching layer is actually serving the poisoned response (not just reflecting the header once).

### Post-Execution Updates

Update cache behavior memory, risk hypotheses and report limitations.

#### Changelog

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: X-Forwarded-Host/Scheme poisoning, cache deception via path extension, unkeyed header identification, CDN cache key analysis from TOPWEBCACHE.
- Added: exact curl commands, HOW to confirm cache hit vs miss, canary methodology, deception test steps, cache indicator headers per CDN.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: reddelexc-hackerone-toplists-2026-05-20
- Change type: initial_skill
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
