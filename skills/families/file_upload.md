---
skill_id: skill.family.file_upload
name: Unrestricted File Upload
version: 1.0.0
category: vulnerability_testing
family_id: file_upload
phase_ids:
- P04
- P12
- P15
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- nuclei-file-upload
optional_tools:
- ffuf
- curl
fallback_tools:
- ffuf
- curl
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
legacy_skill_ids: []
aliases:
- file upload
- unrestricted upload
- webshell upload
- svg xss upload
- malicious upload
- file upload bypass
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica file_upload (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Unrestricted File Upload — Upload de arquivo com extensão/tipo perigoso aceito e acessível.

Família canônica `file_upload` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P15
- Fases relacionadas: P04, P12, P15
- Gatilhos/aliases: file upload, unrestricted upload, webshell upload, svg xss upload, malicious upload, file upload bypass

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei-file-upload`

# Execution Strategy

1. bypass de MIME/extensão: .phtml, .php5, case variation, null byte
2. conteúdo: magic bytes vs extensão — servidor confia em qual?

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nuclei-file-upload | templates de upload | stage 1 |

# Payload Candidates

- `canary.txt com extensão dupla (.txt.php — somente lab autorizado)`
- `SVG com script (XSS stored via upload)`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: arquivo canário acessível via URL pós-upload
- weak: upload aceito sem URL de acesso confirmada

Política de evidência: file_upload: NUNCA subir webshell; canário inócuo apenas

# Validation Logic

- **Sinal de confirmação**: Upload de arquivo com extensão/tipo perigoso aceito e acessível.
- **Método seguro**: Confirmar aceitação de upload inócuo (arquivo de texto canário) — sem webshell.
- **Ferramentas de confirmação**: `nuclei-file-upload`, `nuclei-exposure`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.file_upload": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "file_upload"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
