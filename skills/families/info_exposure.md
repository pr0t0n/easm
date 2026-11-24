---
skill_id: skill.family.info_exposure
name: Information Exposure
version: 1.1.0
category: vulnerability_testing
family_id: info_exposure
phase_ids:
- P03
- P05
- P07
- P15
- P21
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- nuclei-exposure
optional_tools:
- gau
- waybackurls
- ffuf-files
- nikto
fallback_tools:
- gau
- waybackurls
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
- skill.vuln.information_disclosure
aliases:
- information exposure
- information disclosure
- information leak
- debug information
- directory listing
- error message
- stack trace
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica info_exposure (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Information Exposure — Dado interno (stack trace, versão, caminho, e-mail, listagem) exposto em resposta/página.

Família canônica `info_exposure` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.information_disclosure`.

# When To Use

- Fase(s) primária(s): P15
- Fases relacionadas: P03, P05, P07, P15, P21
- Gatilhos/aliases: information exposure, information disclosure, information leak, debug information, directory listing, error message, stack trace

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei-exposure`

# Execution Strategy

1. provocar erro controlado (parâmetro malformado) e observar stack trace
2. gau/wayback: endpoints antigos com debug ativo

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nuclei-exposure | templates de exposição | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: stack trace/versão/caminho interno na resposta
- weak: banner de servidor genérico (Server: nginx)

Política de evidência: info_exposure: banner genérico = informational

# Validation Logic

- **Sinal de confirmação**: Dado interno (stack trace, versão, caminho, e-mail, listagem) exposto em resposta/página.
- **Método seguro**: Inspeção passiva da resposta — evidência com dados sensíveis redigidos.
- **Ferramentas de confirmação**: `nuclei-exposure`, `nikto`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.info_exposure": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "info_exposure"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.information_disclosure) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.information_disclosure — Information Disclosure Risk Validation

> Fonte: `skills/vulnerability_testing/information_disclosure.md` (superseded_by skill.family.info_exposure)

### Objective

Validate information disclosure risk by accessing exposed resources with minimal read-only requests, capturing redacted evidence and classifying sensitivity. Covers exposed source code, credentials, config files, debug endpoints, server status pages, backup archives and API data over-exposure.

### When To Use

Use when reports or memory mention:
- Exposed `.git/`, `.svn/`, `.env`, `config.php`, `web.config`, `*.bak`, `*.sql` files
- Prometheus `/metrics`, Spring Actuator `/actuator/**`, Laravel Telescope
- Apache Server-Status (`/server-status`), phpinfo (`/phpinfo.php`), debug pages
- Directory listing enabled (HTML page with `[DIR]` or `Index of /` pattern)
- AWS S3 bucket public listing / GCS bucket misconfig
- API returning full user objects with PII when only basic fields needed
- Swagger/OpenAPI UI exposed at `/api-docs`, `/swagger-ui.html`, `/openapi.json`
- Source code disclosure via backup extensions (`.php~`, `.php.bak`, `.orig`)
- Git repository exposed: `/.git/config`, `/.git/HEAD` returns valid git config

### Preconditions

- Resource URL is in scope.
- Evidence collection is minimal (one request per resource) and redacted.
- Bulk download, scraping and credential use are not allowed without explicit approval.

### Offensive Reasoning

- O que essa descoberta pode permitir? Unauthorized visibility into sensitive data, config or operational metadata.
- Isso pode gerar pivo? Yes, exposed config or source can lead to credentials and attack paths.
- Isso pode expor credenciais? Yes, but collection must stop at minimal proof and trigger review.
- Isso pode aumentar superficie? Yes, it reveals hidden services, paths and data flows.
- Isso pode virar attack path? Yes, disclosure can chain to credential reuse or source-assisted exploitation.

Common HackerOne patterns (TOPINFODISCLOSURE):
- **Git repository exposure**: `/.git/config` accessible → full source code recovery via `git-dumper`.
- **Spring Actuator**: `/actuator/env` leaks environment variables including DB passwords and API keys.
- **Backup files**: `config.php.bak`, `database.yml.orig` — developers forget to clean up backups.
- **Directory listing**: `/uploads/` shows user data; `/backup/` shows archive files.
- **AWS S3 public**: bucket objects listable without auth → user PII, backups, source code.
- **Swagger UI exposed**: API documentation reveals all endpoints, parameters, and auth flows to unauthenticated users.
- **Debug/phpinfo**: `phpinfo()` dumps server configuration, PHP variables, file paths, DB credentials.

### Execution Strategy

**HOW to check for exposed git repository:**
```bash
### Step 1: Check if .git/config is accessible
curl -s "https://target.com/.git/config" -w "\nSTATUS: %{http_code}\n"
### Expected: 404 (not found) = safe; 200 with "[core]" content = GIT EXPOSED

### Step 2: Confirm it's a real git config, not a WAF bypass
curl -s "https://target.com/.git/config" | head -5
### Real git config starts with: [core]
###   repositoryformatversion = 0
###   filemode = true

### Step 3: Check HEAD to confirm branch exposure
curl -s "https://target.com/.git/HEAD"
### Real: ref: refs/heads/main
### If accessible: full source code is recoverable — STOP, do not dump, create human review item
```

**HOW to check for exposed debug endpoints:**
```bash
### Spring Actuator endpoints (HIGH VALUE)
for path in /actuator /actuator/env /actuator/health /actuator/beans /actuator/mappings /actuator/metrics; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  echo "$path → $status"
done
### 200 on /actuator/env = credentials in environment variables (HIGH severity)
### 200 on /actuator/health = internal component status (LOW-MEDIUM)

### Laravel Telescope (unauthenticated access)
curl -s -o /dev/null -w "Telescope: %{http_code}\n" "https://target.com/telescope"

### phpinfo
curl -s -o /dev/null -w "phpinfo: %{http_code}\n" "https://target.com/phpinfo.php"
curl -s "https://target.com/phpinfo.php" | grep -i "DATABASE_URL\|DB_PASSWORD\|SECRET_KEY" 
```

**HOW to check for exposed config/backup files:**
```bash
### Common sensitive file paths
for path in \
  "/.env" "/.env.local" "/.env.production" \
  "/config.php" "/config.php.bak" "/config.php~" \
  "/database.yml" "/database.yml.orig" \
  "/wp-config.php" "/wp-config.php.bak" \
  "/web.config" "/web.config.bak" \
  "/backup.sql" "/dump.sql" "/db.sql"; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  [ "$status" = "200" ] && echo "EXPOSED: $path → $status"
done
```

**HOW to check for directory listing:**
```bash
### Check common directories that might have listing enabled
for dir in /uploads /images /files /backup /logs /static /assets /media; do
  response=$(curl -s "https://target.com$dir/")
  if echo "$response" | grep -qiE "Index of|Directory listing|Parent Directory|\[DIR\]"; then
    echo "DIRECTORY LISTING: $dir"
    echo "$response" | grep -oP 'href="[^"]*"' | head -10
  fi
done
```

**HOW to check for API over-exposure:**
```bash
### Request a user object and check what fields are returned
curl -s "https://target.com/api/v1/users/me" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  | python3 -m json.tool
### Document ALL fields returned — any fields not needed by the client are over-exposed
### High risk fields: password_hash, ssn, dob, credit_card, api_key, internal_id, role

### Check if unauthenticated access returns data it shouldn't
curl -s "https://target.com/api/v1/users/1" \
  | python3 -m json.tool
### If user data returned without auth: auth control missing
```

**HOW to check for exposed Swagger/API documentation:**
```bash
for path in \
  "/swagger-ui.html" "/swagger-ui/" "/api-docs" \
  "/openapi.json" "/api/swagger.json" \
  "/v1/swagger.json" "/v2/api-docs" \
  "/api/openapi.yaml"; do
  status=$(curl -s -o /dev/null -w "%{http_code}" "https://target.com$path")
  [ "$status" = "200" ] && echo "SWAGGER EXPOSED: $path"
done
### Exposed Swagger = all internal API endpoints documented for attackers
```

**HOW to classify sensitivity:**
```bash
### For any exposed resource, capture minimal evidence
curl -s "https://target.com/EXPOSED_PATH" \
  -H "Accept: application/json" \
  | head -c 500  # Only first 500 bytes for evidence — DO NOT download full file

### Check if anonymous vs authenticated difference exists
### First: anonymous request
curl -s -o /dev/null -w "Anon: %{http_code}\n" "https://target.com/RESOURCE"
### Then: authenticated request  
curl -s -o /dev/null -w "Auth: %{http_code}\n" "https://target.com/RESOURCE" \
  -H "Authorization: Bearer VALID_TOKEN"
### If Anon=200 and resource is sensitive: auth control missing
### If Anon=401 and Auth=200: properly gated
```

### Tool Mapping

- curl: minimal resource retrieval and auth state comparison.
- curl-headers: header and cache-control capture.
- gitleaks: optional local scan only after authorized artifact collection.
- nuclei: optional exposed-panel/template validation.
- manual_http_probe: fallback for authenticated access checks.

### Payload Candidates

Common exposed resource paths:
```
/.git/config
/.git/HEAD
/.env
/actuator/env
/server-status
/phpinfo.php
/swagger-ui.html
/api-docs
/config.php.bak
/backup.sql
```

### MCP Execution Requirements

Compile a Tool Plan for `curl` via MCP. Expected evidence must include URL, auth state, headers and redacted sample path.

### Expected Evidence

For each exposed resource:

- `exposed_url`: exact URL tested (`https://target.com/.git/config`).
- `http_status`: response code — 200 (accessible), 403 (blocked), 404 (not found).
- `response_headers`: Server, Content-Type, Cache-Control headers.
- `redacted_sample`: first 200-500 bytes of response with any credentials/secrets replaced with `[REDACTED]`.
- `auth_state`: whether the resource was accessible anonymously, with valid auth, or only with specific roles.
- `sensitivity_classification`: see below.

**HOW to classify sensitivity:**
- **Critical**: Credentials, API keys, DB passwords, private keys in exposed files (`.env`, `actuator/env`, `config.php.bak`)
- **High**: Source code disclosure (`.git/`), full SQL dump, full user PII in API response
- **Medium**: API schema/Swagger exposed, server config metadata (`phpinfo`), directory listing without credentials
- **Low/Informational**: Server version in headers, generic error messages, public API docs

**HOW to confirm unauthorized exposure (not intentional):**
1. Test same resource without auth — if 200: no access control.
2. Confirm content is sensitive (not just a public marketing page).
3. Check `robots.txt` or `sitemap.xml` — if the path isn't there and returns 200 with sensitive content: likely unintentional exposure.

### Validation Logic

**HOW to validate — step by step:**

1. **Access the resource**: `curl -s "URL" -w "\nSTATUS: %{http_code}"`.
2. **Check auth state**: repeat without auth token — if still accessible: control missing.
3. **Confirm sensitivity**: is the exposed data actually sensitive? (Not a public health check page.)
4. **Redact evidence**: replace any actual credentials/keys with `[REDACTED]` before recording.
5. **Stop at minimal proof**: first 500 bytes is sufficient evidence — do NOT download the full file.

Status decisions:
- `validated`: Sensitive resource accessible anonymously (or at lower privilege than expected). Credentials, source code, PII, or internal API exposed.
- `partial`: Resource accessible but content sensitivity is unclear, OR requires auth but auth is too broad (e.g., any authenticated user can access admin-only data).
- `inconclusive`: Resource returns generic content, identical to error pages, or WAF blocks access.
- `blocked`: Content is credential-like — stop after first 500 bytes, create human review item.

### Retry Strategy

Retry with authenticated and anonymous comparison, canonical URL and HEAD/GET difference. Do not enumerate large directories. If WAF blocks path-based checks, try header-based leaks (e.g., verbose error responses).

#### reddelexc Techniques (2.1.0)

##### Sentry Auth Tokens in Public Docker Hub Images
```bash
### Pull a public Docker image from the target's Docker Hub org
docker pull targetcompany/api-service:latest
### Inspect environment variables and image layers
docker inspect targetcompany/api-service:latest | grep -iE 'sentry|secret|token|key|password'
docker history --no-trunc targetcompany/api-service:latest
### Extract filesystem layers for secrets
docker save targetcompany/api-service:latest | tar -x -C /tmp/img/
grep -r 'SENTRY_DSN\|SECRET_KEY\|API_KEY' /tmp/img/
```

##### Netlify/CI Auth Tokens in Public Build Logs
Check if CI build logs are publicly accessible:
```bash
### Common patterns:
### https://app.netlify.com/sites/{site-name}/deploys/{deploy-id}
### GitHub Actions: https://github.com/{org}/{repo}/actions/runs/{run-id}
### Check for leaked env vars in build output:
grep -i 'NETLIFY_AUTH_TOKEN\|token\|secret' build.log
```

##### Kubernetes API Exposure → Credential Dump
If SSRF or misconfigured network access reaches the Kubernetes API server:
```bash
### Check if K8s API is accessible (usually port 6443 or 8443)
curl -k 'https://k8s-master.internal:6443/api/v1/namespaces/default/secrets'
### Extract service account tokens and database credentials from secrets
```

##### Android APK API Key Extraction
```bash
### Decompile APK and search for hardcoded secrets
apktool d target_app.apk -o /tmp/decompiled/
grep -r 'api_key\|secret\|token\|password\|client_id' /tmp/decompiled/res/values/
grep -r 'Bearer\|Basic\|Authorization' /tmp/decompiled/smali/
```

### Chaining Opportunities

- `.git/` exposure → source code recovery → hardcoded credentials → credential reuse.
- `actuator/env` → DB password → SQL injection target identified → credential access.
- Swagger exposed → all API endpoints documented → targeted IDOR/auth bypass testing.
- Directory listing in `/uploads/` → user PII bulk access.

### False Positive Controls

- Confirm content is not intentionally public (check `robots.txt`, site documentation).
- Compare anonymous and authenticated access — if same for public content: not a finding.
- Redact values and avoid bulk samples.
- For `.git/config`: confirm it returns real git config format, not a static page with that filename.

### Post-Execution Updates

Update memory with resource type, sensitivity, access state, evidence IDs and review requirements.

#### Changelog

##### 2.1.0
- Source: reddelexc/hackerone-reports
- Change type: technique_enrichment
- Added: Sentry tokens in Docker Hub images, Netlify/CI token leaks, Kubernetes API credential dump, Android APK key extraction from reddelexc TOPINFODISCLOSURE.
- Approved by: human_review
- Approved at: 2026-05-25T00:00:00Z

##### 2.0.0
- Source: hackerone-tops-reports-2026-05-20
- Change type: major_improvement
- Added learning: Specific HOW-TO execution for .git exposure, Spring Actuator, backup files, directory listing, API over-exposure, Swagger/OpenAPI discovery from TOPINFODISCLOSURE. Added sensitivity classification guide and exact curl commands.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z

##### 1.0.0
- Source: gist-risk-coverage-2026-05-20
- Change type: initial_skill
- Added learning: HackerOne manifest contains frequent information disclosure and exposed file reports.
- Approved by: human_review
- Approved at: 2026-05-20T00:00:00Z
