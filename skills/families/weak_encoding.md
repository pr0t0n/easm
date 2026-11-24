---
skill_id: skill.family.weak_encoding
name: Weak Encoding / Crypto Misuse
version: 1.1.0
category: vulnerability_testing
family_id: weak_encoding
phase_ids:
- P11
- P14
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- jwt_tool
optional_tools:
- trufflehog
- curl-headers
fallback_tools:
- trufflehog
- curl-headers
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
- skill.vuln.crypto_storage
aliases:
- broken cryptography
- encoding misuse
- base64 cookie
- rot13
- z85
- base85
- md5 rainbow
- weak hash
- weak encoding
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica weak_encoding (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Weak Encoding / Crypto Misuse — Dado sensível protegido apenas por encoding reversível (base64/rot13) ou hash fraco identificado.

Família canônica `weak_encoding` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.crypto_storage`.

# When To Use

- Fase(s) primária(s): P14
- Fases relacionadas: P11, P14
- Gatilhos/aliases: broken cryptography, encoding misuse, base64 cookie, rot13, z85, base85, md5 rainbow, weak hash

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `jwt_tool`

# Execution Strategy

1. cookie base64: decodificar e identificar estrutura (user_id+role previsível)
2. hash sem sal: identificar formato (md5/sha1) e cruzar com rainbow conhecida do padrão

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| jwt_tool | análise local de token/cookie | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: conteúdo decodificado com estrutura sensível previsível
- weak: presença de base64 sem conteúdo sensível

Política de evidência: encoding ≠ criptografia: reportar quando o dado decodificado é sensível

# Validation Logic

- **Sinal de confirmação**: Dado sensível protegido apenas por encoding reversível (base64/rot13) ou hash fraco identificado.
- **Método seguro**: Decodificar artifact observado (cookie/token) e demonstrar reversibilidade — sem forjar sessão.
- **Ferramentas de confirmação**: `jwt_tool`, `curl-headers`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.weak_encoding": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "weak_encoding"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.crypto_storage) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.crypto_storage — Cryptographic Storage and Transport Risk Analysis

> Fonte: `skills/vulnerability_testing/crypto_storage.md` (superseded_by skill.family.weak_encoding)

### Objective

Assess cleartext storage, missing encryption and weak cryptographic control risk by checking TLS configuration, cookie security attributes, HSTS, mixed content, and API responses for sensitive data transmitted or stored without adequate protection. Evidence collection is minimal and redacted — no credential collection or reuse.

### When To Use

Use when reports or memory mention:
- Password or session token transmitted over HTTP (not HTTPS)
- Cookie without `Secure` or `HttpOnly` attribute
- Missing HSTS (`Strict-Transport-Security` header absent)
- Weak TLS cipher suites (RC4, DES, 3DES, export ciphers, SSLv3, TLSv1.0)
- Mixed content (HTTPS page loading HTTP resources)
- Sensitive API response over HTTP (login, account data)
- Password stored as MD5 or SHA1 hash (unsalted, weak algorithm)
- Session token in URL parameters (visible in server logs)
- Base64-encoded passwords in API responses or logs (not actually encrypted)
- Cleartext protocol used where encrypted should be mandated (FTP instead of SFTP)

### Preconditions

- Evidence source is in authorized scope.
- Sensitive values are redacted.
- No credential collection or reuse occurs.

### Offensive Reasoning

- O que essa descoberta pode permitir? Exposure of sensitive values at rest or in transit — session hijacking, credential theft.
- Isso pode gerar pivo? Yes, if secrets or tokens are stored without adequate protection.
- Isso pode expor credenciais? Yes, therefore only redacted proof is collected.
- Isso pode aumentar superficie? Yes, it reveals weak data-protection boundaries.
- Isso pode virar attack path? Yes, cleartext tokens over HTTP → session hijacking on open networks.

Common patterns:
- **Cookie without Secure flag**: Session cookie sent over HTTP if user accesses HTTP URL — MITM captures cookie.
- **Cookie without HttpOnly**: JavaScript-accessible session cookie → XSS escalation to session theft.
- **Missing HSTS**: User browses HTTP version first → protocol downgrade → MITM intercepts credentials.
- **Weak TLS (TLS 1.0/1.1)**: BEAST, POODLE attacks possible → downgrade attack on old clients.
- **Session token in URL**: `/dashboard?session=TOKEN123` → token leaks in server logs, Referer header, browser history.
- **MD5 passwords**: Rainbow table attacks on leaked hash database → instant password recovery.

### Execution Strategy

**HOW to check TLS configuration with testssl:**
```bash
### Full TLS audit (passive, no exploitation)
testssl --fast --color 0 "https://target.com" 2>/dev/null | grep -E "CRITICAL|HIGH|MEDIUM|OK|NOT"

### Key checks:
testssl --protocols "https://target.com" 2>/dev/null
### Should NOT show: SSLv3, TLSv1, TLSv1.1 as supported (deprecated/insecure)
### Should show: TLSv1.2 and TLSv1.3 as supported

### Cipher suite check
testssl --cipher-per-proto "https://target.com" 2>/dev/null | grep -E "RC4|DES|EXPORT|NULL|anon"
### Any of these appearing = weak cipher supported (HIGH/CRITICAL)
```

**HOW to check HSTS and security headers:**
```bash
### Check HSTS header
curl -sI "https://target.com/" | grep -i "strict-transport-security"
### GOOD: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
### BAD: Header absent → missing HSTS → protocol downgrade possible

### Check if HTTP redirects to HTTPS (required)
curl -sI "http://target.com/" | grep -i "location"
### GOOD: Location: https://target.com/ (301/302 redirect to HTTPS)
### BAD: HTTP response served directly → credentials sent over HTTP if user uses HTTP

### Check all security headers at once
curl -sI "https://target.com/" | grep -iE "strict-transport-security|x-content-type|x-frame-options|content-security-policy|x-xss-protection|referrer-policy"
```

**HOW to check cookie security attributes:**
```bash
### Capture Set-Cookie headers from login
curl -s -X POST "https://target.com/login" \
  -d "user=test&pass=test" \
  -D - | grep -i "set-cookie"
### GOOD: Set-Cookie: session=TOKEN; Path=/; HttpOnly; Secure; SameSite=Strict
### BAD: Set-Cookie: session=TOKEN; Path=/  (missing HttpOnly, Secure, SameSite)

### Check if the same cookie is sent over HTTP
curl -sI "http://target.com/" | grep -i "set-cookie"
### If the app sends session cookies over HTTP: MISSING SECURE FLAG RISK

### Parse specific attributes
curl -sI "https://target.com/" | grep -i "set-cookie" | while read -r cookie; do
  echo "Cookie: $cookie"
  echo "$cookie" | grep -qi "HttpOnly" || echo "  ⚠ MISSING HttpOnly"
  echo "$cookie" | grep -qi "Secure" || echo "  ⚠ MISSING Secure"
  echo "$cookie" | grep -qi "SameSite" || echo "  ⚠ MISSING SameSite"
done
```

**HOW to check for session token in URL:**
```bash
### Watch for tokens/sessions in URL parameters during authentication flows
curl -sv "https://target.com/dashboard?session=TOKEN" 2>&1 | grep -i "location\|session\|token"

### Check if the app sends the auth token as a URL parameter
curl -s -X POST "https://target.com/login" \
  -d "user=test&pass=test" \
  -L -v 2>&1 | grep -iE "location:|token=|session=|auth=|key=" | head -10
### Token in URL → visible in server logs, Referer header, browser history
```

**HOW to check for mixed content:**
```bash
### Fetch the HTTPS page and check for HTTP resource loads
curl -s "https://target.com/" | grep -iE 'src="http://|href="http://|url(http://' | head -10
### Any http:// resources on an https:// page = mixed content
### Browsers may block these but they indicate crypto design issues

### Check main page + common pages
for path in / /login /dashboard /account; do
  echo "=== $path ==="
  curl -s "https://target.com$path" | grep -c 'src="http://'
done
```

**HOW to check API response for sensitive data in cleartext:**
```bash
### Check if sensitive endpoints work over HTTP (should redirect or refuse)
curl -s -X POST "http://target.com/api/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"test","password":"test"}' \
  -w "\nSTATUS: %{http_code}\n" | head -5
### Status 200 over HTTP for login = CRITICAL: credentials sent in cleartext

### Check if session tokens are returned in HTTP responses
curl -s "http://target.com/api/user/profile" \
  -H "Authorization: Bearer TOKEN" \
  -w "\nSTATUS: %{http_code}\n"
### 200 over HTTP = auth token readable by network observers
```

### Tool Mapping

- curl-headers: TLS, HSTS, cookie and transport-control headers.
- testssl: passive TLS configuration audit (cipher suites, protocol versions, certificate).
- curl: minimal request/response capture over HTTP to confirm downgrade risk.
- manual_http_probe: fallback for authenticated evidence capture.

### Payload Candidates

- No exploit payload by default.
- Redacted sample marker.
- TLS/header observation.
- HTTP (non-HTTPS) request to same endpoint.

### MCP Execution Requirements

Compile a Tool Plan for `curl-headers` or `testssl` via MCP. Expected evidence must include control state, context and redaction.

### Expected Evidence

For each cryptographic control test:

- `tls_configuration`: testssl output showing protocol versions and cipher suites supported. Flag any SSLv3, TLS 1.0/1.1, or weak ciphers.
- `hsts_status`: `Strict-Transport-Security` header value (or its absence). `max-age`, `includeSubDomains`, and `preload` status.
- `cookie_attributes`: for each session cookie — `Secure`, `HttpOnly`, `SameSite` attribute presence.
- `http_redirect_behavior`: does `http://target.com` redirect to `https://`? Status code.
- `sensitive_endpoint_over_http`: test `/login`, `/api/auth` over HTTP — does the server accept or redirect?
- `mixed_content_check`: count of HTTP resources on HTTPS pages.
- `token_in_url`: whether session/auth tokens appear in URL parameters.
- `redacted_sample`: any credential-like value found must be redacted before recording.

**HOW to classify severity:**
- **Critical**: Login endpoint accepts credentials over HTTP (HTTPS not enforced)
- **High**: Missing `Secure` flag on session cookie (cookie sent over HTTP); TLS 1.0/SSLv3 supported
- **Medium**: Missing HSTS; missing `HttpOnly` flag; session token in URL
- **Low**: Weak TLS cipher in non-default negotiation; missing `SameSite` attribute; mixed content on low-sensitivity pages

### Validation Logic

**HOW to validate — step by step:**

1. **Check HTTPS enforcement**: send request to `http://` version — expect 301 redirect to HTTPS.
2. **Check TLS**: run `testssl --protocols` — flag SSLv3, TLS 1.0, TLS 1.1 as deprecated/insecure.
3. **Check HSTS**: look for `Strict-Transport-Security` header — absence = downgrade attack risk.
4. **Check cookies**: verify `Secure`, `HttpOnly`, `SameSite` attributes present.
5. **Check token-in-URL**: review auth flow redirects for tokens in query parameters.
6. **Confirm sensitivity**: is the missing control on a sensitive endpoint (login, session) or a public page?

Status decisions:
- `validated`: Sensitive endpoint (login, auth, profile) accessible over HTTP with credentials or session tokens, OR session cookie missing Secure flag AND app serves over HTTP too.
- `partial`: Security header missing but no practical exploitation path identified (e.g., HSTS missing on non-critical path, SameSite absent with no CSRF risk).
- `inconclusive`: Cannot test over HTTP (firewall blocks port 80); testssl fails to connect; auth required before reaching sensitive endpoint.
- `blocked`: Content is credential-like — stop after header/status check, create human review item.

### Retry Strategy

Retry only with safer metadata collection. Test both direct HTTP access and via proxy (`curl -x http://proxy:8080`). If testssl fails, try OpenSSL directly:
```bash
echo | openssl s_client -connect target.com:443 -ssl3 2>&1 | grep -i "protocol"
echo | openssl s_client -connect target.com:443 -tls1 2>&1 | grep -i "protocol"
```

### Chaining Opportunities

- Cleartext session cookie over HTTP + public WiFi → session hijacking.
- Missing HSTS + email phishing → SSL stripping attack → credential capture.
- Token in URL → server access log exposure → token reuse.
- Weak TLS cipher → BEAST/POODLE → decryption of captured traffic (theoretical, high-complexity).
- Cookie without HttpOnly + XSS → session token theft via JavaScript.

### False Positive Controls

- Confirm the data is sensitive (not just a static resource over HTTP).
- Confirm the control is absent or ineffective (not just different from expected format).
- For TLS: distinguish supported cipher suites from negotiated cipher suites — a weak cipher supported but never negotiated has lower practical risk.
- Redact values and avoid bulk samples.

### Post-Execution Updates

Update evidence, memory, credential exposure hypotheses and review queue.

#### Changelog

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: Specific testssl commands, cookie attribute checking methodology, HSTS validation, HTTP-over-HTTPS downgrade testing, session-token-in-URL detection, mixed content scanning, severity classification with practical attack context.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: gist-risk-coverage-2026-05-20
- Change type: initial_skill
- Added learning: HackerOne manifest includes cleartext, plaintext and cryptographic control reports.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
