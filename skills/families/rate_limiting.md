---
skill_id: skill.family.rate_limiting
name: Rate Limiting / Resource Consumption
version: 1.1.0
category: vulnerability_testing
family_id: rate_limiting
phase_ids:
- P14
- P16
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
- nuclei
optional_tools:
- curl-headers
- wfuzz
fallback_tools:
- curl-headers
- wfuzz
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
- skill.vuln.resource_consumption
aliases:
- rate limiting
- no rate limit
- brute force
- account lockout bypass
- captcha bypass
- missing rate limit
- unlimited attempts
- resource consumption
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica rate_limiting (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Rate Limiting / Resource Consumption — N requisições consecutivas aceitas sem 429/bloqueio em endpoint sensível (login/OTP/reset).

Família canônica `rate_limiting` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.resource_consumption`.

# When To Use

- Fase(s) primária(s): P14
- Fases relacionadas: P14, P16, P19
- Gatilhos/aliases: rate limiting, no rate limit, brute force, account lockout bypass, captcha bypass, missing rate limit, unlimited attempts, resource consumption

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei`

# Execution Strategy

1. login/OTP: N tentativas com canário; ausência de 429/lockout = finding
2. bypass: X-Forwarded-For rotativo, header case variation — reportar bypass, não só ausência

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| curl-headers | rajada mínima controlada | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: sequência documentada de N respostas 200 sem throttling
- weak: ausência de header RateLimit-* (informativo)

Política de evidência: rate_limiting: prova é comportamental (rajada), não header ausente

# Validation Logic

- **Sinal de confirmação**: N requisições consecutivas aceitas sem 429/bloqueio em endpoint sensível (login/OTP/reset).
- **Método seguro**: Rajada pequena e documentada (≤20) em endpoint sensível — sem DoS.
- **Ferramentas de confirmação**: `curl-headers`, `nuclei`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.rate_limiting": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "rate_limiting"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.resource_consumption) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.resource_consumption — Resource Consumption Risk Analysis

> Fonte: `skills/vulnerability_testing/resource_consumption.md` (superseded_by skill.family.rate_limiting)

### Objective

Analyze resource-consumption and rate-limit risk without performing stress testing or degradation. Key focus: missing rate limits on sensitive endpoints (OTP, login, password reset), ReDoS (Regex Denial of Service) patterns, amplification via expensive operations, and absence of operational controls — identified via passive header analysis and minimal safe requests only.

### When To Use

Use when reports or memory mention:
- No rate limiting on OTP verification, login attempts, or password reset codes
- Brute-forceable 4-6 digit codes (PIN, OTP, 2FA)
- Regex Denial of Service (ReDoS) — user input matched against complex regex
- GraphQL queries without depth/complexity limits
- File upload processing without size/type limits
- Expensive API operations (export, report generation, bulk search) without throttling
- Account enumeration via response timing differences
- Missing `Retry-After`, `X-RateLimit-*`, or `X-Rate-Limit-*` headers on sensitive endpoints

### Preconditions

- Explicit authorization allows availability risk analysis.
- Validation uses at most 5 minimal requests.
- No flood, stress, amplification or destructive payload is executed.
- OTP/PIN brute force reproduction requires human review.

### Offensive Reasoning

- O que essa descoberta pode permitir? Brute force login/OTP/PIN codes, exhaust resources, degrade availability.
- Isso pode gerar pivo? Missing OTP rate limit → account takeover via brute force.
- Isso pode expor credenciais? Missing login rate limit → credential stuffing amplification.
- Isso pode aumentar superficie? Identifies expensive endpoints and missing operational controls.
- Isso pode virar attack path? OTP brute force → 2FA bypass → account takeover is a high-severity chain.

Common HackerOne patterns (TOPRACECONDITION + TOPBUSINESSLOGIC):
- **OTP brute force**: 6-digit code = 1,000,000 combinations; no rate limit = brutable in minutes.
- **PIN/code reset**: 4-digit code + no limit + no lockout = brutable in seconds.
- **Login rate limit missing**: No lockout on password attempts → credential stuffing viable.
- **Password reset token**: Short numeric token (4-6 digits) without rate limit = easily bruted.
- **ReDoS**: `/^(a+)+$/` regex on user input → exponential backtracking with crafted string.
- **GraphQL no depth limit**: Deeply nested query `{ user { friends { friends { friends { ... } } } } }` → O(n^depth) DB load.
- **Expensive export**: `POST /api/export?format=pdf&records=ALL` → no limit on records count.

### Execution Strategy

**HOW to detect missing rate limit on OTP/login:**
```bash
### Step 1: Check if rate limit headers exist on the login endpoint
curl -s -X POST "https://target.com/api/login" \
  -H "Content-Type: application/json" \
  -d '{"username": "test@example.com", "password": "wrong_password_1"}' \
  -I | grep -iE "x-ratelimit|retry-after|x-rate-limit|x-request-limit"
### No rate limit headers AND status 401 = rate limit check needed

### Step 2: Send 5 consecutive requests and check if behavior changes
### (Max 5 requests per policy)
for i in {1..5}; do
  status=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "https://target.com/api/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\": \"test@example.com\", \"password\": \"wrong_password_$i\"}")
  echo "Request $i: $status"
done
### If all 5 return 401 with no 429/rate-limit: missing rate limit evidence
### If 429 appears: rate limit IS present (correct behavior)

### Step 3: Check for OTP/PIN endpoint specifically
curl -s -X POST "https://target.com/api/verify-otp" \
  -H "Content-Type: application/json" \
  -d '{"otp": "000000"}' \
  -I | grep -iE "x-ratelimit|retry-after|ratelimit"
```

**HOW to detect missing rate limit on password reset:**
```bash
### Check if resending password reset is rate limited
for i in {1..3}; do
  status=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "https://target.com/api/forgot-password" \
    -H "Content-Type: application/json" \
    -d '{"email": "test@yourdomain.com"}')
  echo "Reset request $i: $status"
done
### If all 3 return 200: no rate limit on reset email flooding
### High email flood risk → check if this leads to account enumeration too
```

**HOW to test account enumeration via timing (response time comparison):**
```bash
### Time response for known user vs unknown user
### Known user account:
time curl -s -X POST "https://target.com/api/login" \
  -H "Content-Type: application/json" \
  -d '{"username": "known_user@target.com", "password": "wrong_pass"}' \
  -o /dev/null

### Unknown user account:
time curl -s -X POST "https://target.com/api/login" \
  -H "Content-Type: application/json" \
  -d '{"username": "does_not_exist_1337@target.com", "password": "wrong_pass"}' \
  -o /dev/null

### If existing user takes >100ms longer: timing oracle for user enumeration
### This means an attacker can enumerate valid emails before brute forcing
```

**HOW to test for ReDoS patterns (safe single request):**
```bash
### Craft a string that triggers catastrophic backtracking
### Test against input fields that might use regex validation

### Email validation ReDoS: many valid-looking prefix parts
REDOS_EMAIL="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@"

time curl -s "https://target.com/api/users?email=${REDOS_EMAIL}" \
  -H "Authorization: Bearer TOKEN" \
  -o /dev/null -w "STATUS: %{http_code} TIME: %{time_total}s\n"

### Baseline: same endpoint with normal email
time curl -s "https://target.com/api/users?email=normal@example.com" \
  -H "Authorization: Bearer TOKEN" \
  -o /dev/null -w "STATUS: %{http_code} TIME: %{time_total}s\n"

### ReDoS signal: crafted input takes 2-10x longer than baseline
### Note: Only 1 request — per safety_rules max_requests_per_validation
```

**HOW to test GraphQL query depth limit:**
```bash
### Test if deeply nested GraphQL query is rejected
curl -s -X POST "https://target.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "{ user { friends { friends { friends { friends { id email } } } } } }"
  }' \
  -w "\nSTATUS: %{http_code} TIME: %{time_total}s\n" | head -5

### Safe nesting level (should work): 3 levels
curl -s -X POST "https://target.com/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query": "{ user { id email } }"}' \
  -w "Baseline TIME: %{time_total}s\n" -o /dev/null

### If deeply nested takes significantly longer and returns 200: no depth limit
### If returns error "Query too complex" or 400: depth limit exists (correct)
```

**HOW to check rate limit headers on any sensitive endpoint:**
```bash
### Universal rate limit header check
curl -sI "https://target.com/api/sensitive-endpoint" \
  -H "Authorization: Bearer TOKEN" | grep -iE \
  "x-ratelimit-limit|x-ratelimit-remaining|x-ratelimit-reset|x-rate-limit|retry-after|ratelimit"
### Good: X-RateLimit-Limit: 100, X-RateLimit-Remaining: 99
### Bad: No rate limit headers at all on a sensitive mutation endpoint
```

### Tool Mapping

- curl: one controlled request and timing capture.
- curl-headers: rate limit and cache header capture.
- manual_http_probe: fallback when reproduction must remain manual/reviewed.

### Payload Candidates

- Minimal authentication attempt (wrong credential) to probe rate limit.
- ReDoS string: repeated character cluster (safe, single use): `aaaaaaaaaaaaaaaaaaaaaaaa@`.
- Invalid OTP: `000000` (clearly wrong, not close to real values).
- GraphQL depth probe: 5-level nested query (single request).

### MCP Execution Requirements

Compile a Tool Plan for `curl` via MCP with strict timeout and expected evidence. Policy engine must block repeated or destructive validation.

### Expected Evidence

For each resource consumption test:

- `endpoint_tested`: exact URL and method.
- `rate_limit_headers_present`: yes/no — include header values if present.
- `requests_sent`: how many requests were sent and what statuses were received (max 5).
- `timing_baseline`: response time for normal input.
- `timing_crafted_input`: response time for ReDoS/expensive input (single request).
- `rate_limit_behavior`: does the server return 429 or respond with `Retry-After` after multiple failures?
- `account_lockout_behavior`: does the account lock after N failures?
- `explicit_limitation`: if unable to fully test (would require > 5 requests), state explicitly.

**HOW to classify severity:**
- **Critical**: Missing rate limit on OTP/PIN code ≤6 digits (brutable in under 1 hour with automation)
- **High**: Missing rate limit on login (credential stuffing viable); missing rate limit on password reset token ≤8 digits
- **Medium**: ReDoS with measurable timing delta; GraphQL without depth limit (expensive but not trivially exploitable)
- **Low**: No rate limit on non-sensitive public endpoint; slow response on large but bounded query

### Validation Logic

**HOW to validate — step by step:**

1. **Check rate limit headers**: `curl -I` on the sensitive endpoint — look for `X-RateLimit-*` or `Retry-After`.
2. **Send 3-5 requests**: does the server block at any point? Does it return 429?
3. **Time the response**: compare normal input vs crafted expensive input (for ReDoS/timing).
4. **Assess the code space**: OTP=4 digits (10,000 combinations), 6 digits (1,000,000) — is this brutable without lockout?
5. **Negative control**: confirm the 401/error response isn't a disguised rate limit (check body for lockout messages).

Status decisions:
- `validated`: Sensitive endpoint returns same error status across 5 attempts with no 429/lockout — rate limit demonstrably absent. OR ReDoS timing delta >2x baseline confirmed in single request comparison.
- `partial`: Headers absent but only 1-2 requests sent (unable to confirm sustained lack of rate limiting); OR timing variance too small to conclude ReDoS.
- `inconclusive`: Rate limit may exist at a higher threshold (WAF-level), or test account got locked after 1 attempt obscuring the result.
- `blocked`: Actual brute force demonstration would require > 5 requests — documented as risk analysis only.

### Retry Strategy

No automatic retry. Escalate to human review for any further testing. If initial check shows rate limit headers, record them as evidence that controls exist.

### Chaining Opportunities

- Missing OTP rate limit → 2FA bypass → account takeover (high severity chain).
- Missing login rate limit → credential stuffing → mass account compromise.
- ReDoS + no auth required → unauthenticated DoS.
- GraphQL depth limit missing → complex query → database overload.
- Missing rate limit on password reset + 4-digit code → password reset brute force.

### False Positive Controls

- Compare baseline timing (normal input) to avoid network jitter conclusions.
- Do not infer DoS from a single slow request without context.
- Confirm rate limit headers are absent (not just unusual names).
- Account lockout after 3 attempts is different from "no rate limit" — document both.

### Post-Execution Updates

Update learning engine with blocked payloads, operational limits and review requirement.

#### Changelog

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: Specific curl commands for rate limit detection, OTP/login/password-reset rate limit probing, account enumeration timing, ReDoS single-request test, GraphQL depth limit, severity classification based on code space vs time-to-brute, max 5 request policy enforcement.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: gist-risk-coverage-2026-05-20
- Change type: initial_skill
- Added learning: HackerOne manifest includes resource consumption classes that must be handled as risk analysis, not stress testing.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
