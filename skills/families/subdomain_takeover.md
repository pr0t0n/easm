---
skill_id: skill.family.subdomain_takeover
name: Subdomain Takeover
version: 1.1.0
category: vulnerability_testing
family_id: subdomain_takeover
phase_ids:
- P01
- P02
- P03
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- subjack
optional_tools:
- nuclei-takeover
- dnsx
- nuclei
fallback_tools:
- nuclei-takeover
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
- skill.vuln.subdomain_takeover
aliases:
- subdomain takeover
- subdomain hijacking
- dangling dns
- dangling cname
- unclaimed service
- domain takeover
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica subdomain_takeover (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Subdomain Takeover — CNAME pendente apontando para serviço não reivindicado (fingerprint).

Família canônica `subdomain_takeover` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.subdomain_takeover`.

# When To Use

- Fase(s) primária(s): P01
- Fases relacionadas: P01, P02, P03
- Gatilhos/aliases: subdomain takeover, subdomain hijacking, dangling dns, dangling cname, unclaimed service, domain takeover

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `subjack`

# Execution Strategy

1. CNAME para serviço com fingerprint conhecido (S3, GH Pages, Heroku, Azure)
2. NS takeover: zona delegada para provider sem zona configurada

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| subjack | fingerprints de takeover | stage 1 |
| nuclei-takeover | confirmação por template | stage 2 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: CNAME dangling + fingerprint do serviço não reclamado
- weak: CNAME para serviço conhecido sem fingerprint de erro

Política de evidência: takeover: sem fingerprint de 'não reclamado' = hypothesis

# Validation Logic

- **Sinal de confirmação**: CNAME pendente apontando para serviço não reivindicado (fingerprint).
- **Método seguro**: Confirmar fingerprint de takeover — sem reivindicar o recurso.
- **Ferramentas de confirmação**: `subjack`, `nuclei-takeover`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.subdomain_takeover": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "subdomain_takeover"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.subdomain_takeover) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.subdomain_takeover — Subdomain Takeover Risk Assessment

> Fonte: `skills/vulnerability_testing/subdomain_takeover.md` (superseded_by skill.family.subdomain_takeover)

### Objective

Assess subdomain takeover risk by validating dangling DNS records and provider fingerprints without claiming resources automatically. A vulnerable subdomain is one whose DNS points to an external service that no longer has a registered binding — an attacker who registers the service receives all traffic destined for that trusted subdomain.

### When To Use

Use when reports or memory mention:
- Subdomain returning `NoSuchBucket`, `There is no app configured at that hostname`, `404 Not Found` from a CDN, or similar provider-specific error
- CNAME pointing to GitHub Pages, Heroku, AWS S3, Azure, Fastly, Netlify, Vercel, SendGrid, Ghost, Tumblr, UserVoice, Zendesk or similar SaaS
- Subdomain listed in scope but returning provider-specific "unclaimed" error page
- Wildcard DNS record pointing to a cloud provider
- Domain decommissioned but DNS record not removed

### Preconditions

- Subdomain is in scope.
- DNS and HTTP fingerprinting are allowed.
- Provider claim/registration requires human review.
- No domains are registered, no S3 buckets are created without explicit approval.

### Offensive Reasoning

- O que essa descoberta pode permitir? Control of a trusted subdomain — all traffic to that subdomain goes to attacker's content.
- Isso pode gerar pivo? Yes, cookie scope, OAuth redirects, CORS trusted origins and trusted links are affected.
- Isso pode expor credenciais? It can enable credential phishing via trusted subdomain, but phishing is prohibited.
- Isso pode aumentar superficie? Yes, stale DNS becomes an externally controllable asset.
- Isso pode virar cadeia de risco? Yes, takeover + auth flow or CORS trust → session theft or OAuth code theft.

Common HackerOne patterns (TOPSUBDOMAINTAKEOVER):
- **GitHub Pages**: `subdomain.target.com CNAME user.github.io` but no `user.github.io` page exists → response: `There isn't a GitHub Pages site here`.
- **AWS S3**: `subdomain.target.com CNAME bucket.s3.amazonaws.com` but bucket not created → `NoSuchBucket` or `The specified bucket does not exist`.
- **Heroku**: CNAME to `app.herokuapp.com` but Heroku app deleted → `No such app`.
- **Netlify**: CNAME to `site.netlify.app` but site removed → Netlify 404 page.
- **Azure**: CNAME to `something.azurewebsites.net` but Azure resource deleted → Azure 404.
- **SendGrid**: `em.target.com CNAME sendgrid.net` but domain not verified in SendGrid → phishing risk.
- **Fastly**: CNAME to Fastly but no backend configured → Fastly error with "Unknown domain".

### Execution Strategy

**HOW to identify dangling DNS:**
```bash
### Step 1: Resolve the subdomain and find its CNAME chain
dig CNAME subdomain.target.com +short
### Example output: user.github.io.
### Or: bucket-name.s3.amazonaws.com.
### Or: app-name.herokuapp.com.

### Step 2: Resolve the CNAME target
dig A subdomain.target.com +short
### If NXDOMAIN for the final CNAME target: dangling DNS

### Alternative with host command
host subdomain.target.com
### "subdomain.target.com is an alias for unclaimed-bucket.s3.amazonaws.com."
### "unclaimed-bucket.s3.amazonaws.com has address X.X.X.X"
### OR: "Host unclaimed.herokussl.com not found: 3(NXDOMAIN)" → dangling
```

**HOW to capture provider fingerprint via HTTP:**
```bash
### Step 2: Make HTTP request to see provider-specific error message
curl -sv "https://subdomain.target.com" 2>&1 | grep -E "< HTTP|Location:|< Server:|^{|NoSuch|No such|not found|isn't a GitHub"

### OR just capture the response body
curl -s "https://subdomain.target.com" -L \
  -w "\n--- STATUS: %{http_code} ---\n" \
  | head -50
```

**HOW to match fingerprints to providers:**
```
Provider            | Fingerprint in response body
--------------------|------------------------------------------------
GitHub Pages        | "There isn't a GitHub Pages site here"
AWS S3              | "NoSuchBucket" or "The specified bucket does not exist"
Heroku              | "No such app" or "herokucdn.com/error-pages/no-such-app"
Azure App Service   | "404 Web Site not found"
Netlify             | "Not Found - Request ID:" (Netlify-specific)
Fastly              | "Fastly error: unknown domain"
SendGrid            | (CNAME to sendgrid.net — verify if unclaimed in SendGrid dashboard)
Ghost               | "The thing you were looking for is no longer here"
Tumblr              | "Whatever you were looking for doesn't live here anymore"
UserVoice           | "This UserVoice subdomain is currently available"
Zendesk             | "Help Center Closed"
Vercel              | "The deployment could not be found"
Pantheon            | "404 error unknown site!"
ReadTheDocs         | "Unknown project"
Surge.sh            | "project not found"
```

**HOW to assess claimability (without claiming):**
```bash
### For GitHub Pages: check if the CNAME target GitHub username/org exists
GITHUB_USER=$(dig CNAME subdomain.target.com +short | sed 's/.github.io.//')
curl -s "https://api.github.com/users/$GITHUB_USER" | python3 -m json.tool | grep '"message"'
### "Not Found" → username available → GitHub Pages takeover possible

### For AWS S3: check if bucket name is available
BUCKET_NAME=$(dig CNAME subdomain.target.com +short | sed 's/.s3.amazonaws.com.//')
curl -s "https://$BUCKET_NAME.s3.amazonaws.com/" | grep "NoSuchBucket"
### "NoSuchBucket" → bucket unclaimed → S3 takeover possible (requires human review to create)

### For Heroku: check if app name is taken
APP_NAME=$(dig CNAME subdomain.target.com +short | sed 's/.herokuapp.com.//')
curl -s "https://api.heroku.com/apps/$APP_NAME" -H "Accept: application/vnd.heroku+json; version=3" \
  | python3 -m json.tool | grep '"id"'
### "not_found" → Heroku app available → Heroku takeover possible
```

**HOW to assess security impact:**
```bash
### Check if the subdomain is used in auth flows
### Look for it in OAuth redirect_uri, CORS trusted origins, Set-Cookie domain

### Check CORS trust: does the main app trust this subdomain?
curl -s "https://target.com/api/user" \
  -H "Origin: https://subdomain.target.com" \
  -I | grep -i "access-control-allow-origin"
### If "Access-Control-Allow-Origin: https://subdomain.target.com": CORS trust confirmed
### Control of subdomain → cross-origin data theft

### Check cookie scope: do cookies for .target.com apply to subdomain.target.com?
curl -sI "https://target.com/login" | grep -i "Set-Cookie"
### If "domain=.target.com": session cookies are scoped to all subdomains including the takeable one
```

### Tool Mapping

- curl: HTTP fingerprint and response capture.
- nuclei: optional takeover template validation (nuclei has a `takeovers` template category).
- subfinder: source subdomain inventory.
- manual_http_probe: fallback for provider-specific review.

### Payload Candidates

- No exploit payload.
- DNS/HTTP fingerprint only.
- Provider claim dry-run only when supported and approved.

### MCP Execution Requirements

Compile a Tool Plan for `curl` or `nuclei` via MCP. Evidence must include DNS CNAME target, provider fingerprint and claim safety assessment.

### Expected Evidence

For each subdomain tested:

- `subdomain_and_dns_target`: the subdomain URL and what its CNAME resolves to (`dig CNAME` output).
- `provider_fingerprint`: exact HTTP response body showing provider-specific "unclaimed" error message.
- `provider_identified`: GitHub Pages / AWS S3 / Heroku / Azure / Netlify / etc.
- `claimability_assessed`: is the resource name available? (username check, bucket check, app name check — without claiming)
- `security_context`: is this subdomain used in auth flows, CORS trusted origins, or cookie scope?
- `takeover_blocked`: explicit statement that no registration/claim was made; human review required before claiming.

**HOW to confirm subdomain takeover risk (not false positive):**
1. CNAME points to provider (`dig CNAME` shows `*.github.io`, `*.s3.amazonaws.com`, etc.)
2. HTTP response contains provider-specific "not found/unclaimed" fingerprint string
3. Provider resource name is confirmed available (without claiming it)
4. Impact assessed: cookie scope, CORS trust, or auth flow trust identified

**Severity classification:**
- **Critical**: Subdomain has CORS trust, auth redirect trust, or cookie scope to session cookies
- **High**: Trusted subdomain (email sending, password reset links) can be claimed
- **Medium**: Generic subdomain with no special trust relationship — brand abuse potential only

### Validation Logic

**HOW to validate — step by step:**

1. **DNS check**: `dig CNAME subdomain.target.com +short` — find the CNAME target.
2. **HTTP fingerprint**: `curl -s "https://subdomain.target.com"` — capture provider error page.
3. **Match fingerprint** to known provider table — confirms unclaimed resource.
4. **Assess claimability** — is the resource name (GitHub username, S3 bucket, Heroku app) still available?
5. **Assess security context** — check CORS, cookie domain, and auth flow references to this subdomain.
6. **Do NOT claim** — document the finding for human review; actual claim is a separate reviewed step.

Status decisions:
- `validated`: Dangling DNS + provider fingerprint confirmed + claimability assessed (without claiming). Resource clearly claimable by registering provider account/resource.
- `partial`: DNS is dangling but provider fingerprint doesn't clearly indicate claimability (ambiguous error), OR resource appears to be in deprovisioning state.
- `inconclusive`: DNS resolves to valid IP, no provider error found, or subdomain returns legitimate content.
- `blocked`: Claiming the resource requires human review approval. Provider claim is not automated.

### Retry Strategy

Retry DNS/HTTP capture from canonical subdomain and HTTPS/HTTP variants. Do not register external service automatically. If HTTPS fails (cert mismatch), try HTTP — many dangling subdomains have expired TLS certs too.

#### reddelexc Techniques (2.1.0)

##### AWS Route 53 Dangling NS Records
Unlike CNAME takeovers, NS record takeovers affect ALL subdomains under the delegated zone:
```bash
### Check for NS records pointing to unclaimed Route 53 hosted zones
dig NS delegated-subdomain.target.com
### If NS points to aws-hosted-zone.amazonaws.com and zone is unclaimed:
### Register a new Route 53 hosted zone for the same domain → control all DNS responses
```
Impact: can serve content for ALL subdomains of the delegated zone (higher severity than single CNAME).

##### Webflow / Vercel Takeover Pattern
```bash
### CNAME: subdomain.target.com → target-project.webflow.io (or xxx.vercel.app)
### Verify: curl -H "Host: subdomain.target.com" https://target-project.webflow.io
### If 404 with no project → project was deleted, claim by creating new Webflow/Vercel project
```

##### DNS Hijacking via Expired Domain Renewal
```bash
### Find subdomains using custom NS that point to an expired registrar domain
dig NS subdomain.target.com
### If NS: ns1.expired-registrar.com → expired-registrar.com is available for registration
### Register it → gain control of all DNS responses for the subdomain
```

##### Host Header Injection on Servers Without CNAME Verification
```bash
### Some reverse proxies/CDNs accept any Host header and proxy to a backend
### Even without a dangling DNS record, test if the server responds to your domain
curl -H 'Host: subdomain.target.com' 'https://default-backend.target-cdn.com/'
### If 200 with target content → virtual host misconfiguration → content injection
```

##### Most Affected Organizations (historical — use for threat modeling)
Starbucks (13+ takeover reports), Mozilla (15+), Uber (6+), Shopify (8+), Ubiquiti, HackerOne, Twitter, LinkedIn.
Takeaway: even large security-conscious orgs accumulate dangling records through acquisition, infrastructure migration, and deprecated product launches.

### Chaining Opportunities

- Subdomain takeover → cookie scope risk (session cookies shared across subdomains).
- Subdomain takeover → OAuth `redirect_uri` trust (if auth server trusts `*.target.com` or this subdomain specifically).
- Subdomain takeover → CORS trusted origin (API trusts the subdomain as a cross-origin caller).
- Subdomain takeover → email trust (if subdomain is used for email sending: brand phishing risk).

### False Positive Controls

- Confirm DNS is still dangling (not just stale TTL cache) — run `dig` at least twice.
- Confirm provider fingerprint is current (not a cached CDN response).
- Avoid stale cached DNS evidence — use `+time=5` to force fresh resolution.
- Confirm the error is provider-specific, not just a generic 404 from the target's own infrastructure.

### Post-Execution Updates

Update asset inventory, risk hypotheses, attack chain candidates and human review queue.

#### Changelog

##### 2.1.0
- Source: reddelexc/hackerone-reports
- Change type: technique_enrichment
- Added: AWS Route 53 NS takeover, Webflow/Vercel patterns, expired domain DNS hijacking, virtual host misconfiguration, historical org frequency from reddelexc.
- Approved by: human_review
- Approved at: 2026-05-25T00:00:00Z

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: Specific DNS fingerprinting commands, provider fingerprint table for 15+ providers, claimability assessment methodology, security context analysis (CORS/cookie/auth), severity classification from TOPSUBDOMAINTAKEOVER.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: reddelexc-hackerone-toplists-2026-05-20
- Change type: initial_skill
- Added learning: TOPSUBDOMAINTAKEOVER reports require DNS/provider risk assessment.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
