---
skill_id: skill.family.cloud_exposure
name: Cloud / S3 Exposure
version: 1.0.0
category: vulnerability_testing
family_id: cloud_exposure
phase_ids:
- P07
- P15
- P18
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- nuclei-cloud
optional_tools:
- nuclei-exposure
- trufflehog
- curl-headers
fallback_tools:
- nuclei-exposure
- trufflehog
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
- s3 bucket
- open bucket
- aws metadata
- instance metadata
- gcp bucket
- azure blob
- cloud misconfiguration
- kubernetes api
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica cloud_exposure (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Cloud / S3 Exposure — Bucket/objeto cloud listável ou metadata endpoint acessível sem autenticação.

Família canônica `cloud_exposure` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P18
- Fases relacionadas: P07, P15, P18
- Gatilhos/aliases: s3 bucket, open bucket, aws metadata, instance metadata, gcp bucket, azure blob, cloud misconfiguration, kubernetes api

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei-cloud`

# Execution Strategy

1. permutações de nome do bucket (empresa-dev, empresa-backup)
2. metadata 169.254.169.254 só via SSRF — nunca direto

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nuclei-cloud | templates cloud | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: listagem XML do bucket com objetos (nomes redigidos)
- weak: bucket existe mas 403 (existe ≠ exposto)

Política de evidência: cloud: 403 = existe mas protegido; não reportar como exposição

# Validation Logic

- **Sinal de confirmação**: Bucket/objeto cloud listável ou metadata endpoint acessível sem autenticação.
- **Método seguro**: Listagem read-only de bucket público; sem escrever/apagar objetos.
- **Ferramentas de confirmação**: `nuclei-cloud`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.cloud_exposure": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "cloud_exposure"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
