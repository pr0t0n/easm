---
skill_id: skill.family.excessive_data_exposure
name: Exposição Excessiva de Dados (API)
version: 1.0.0
category: vulnerability_testing
family_id: excessive_data_exposure
phase_ids:
- P16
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
- api_probe
optional_tools:
- api-skill-top20
- curl
fallback_tools:
- api-skill-top20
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
- excessive data exposure
- over-fetch
- excessive data
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica excessive_data_exposure (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Exposição Excessiva de Dados (API) — Endpoint retorna campos sensíveis além do necessário (PII, hashes, tokens) na resposta JSON.

Família canônica `excessive_data_exposure` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P16
- Fases relacionadas: P16, P21
- Gatilhos/aliases: excessive data exposure, over-fetch, excessive data

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `api_probe`

# Execution Strategy

1. comparar resposta da API com o que a UI efetivamente exibe
2. endpoints de lista/export são os mais propensos a vazar campos extras

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| api_probe | campos sensíveis na resposta | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: campo sensível (hash/token/PII) presente na resposta, com amostra redigida
- weak: campo interno não sensível (id numérico)

Política de evidência: exposure: evidência sempre com valores redigidos; nunca registrar PII

# Validation Logic

- **Sinal de confirmação**: Endpoint retorna campos sensíveis além do necessário (PII, hashes, tokens) na resposta JSON.
- **Método seguro**: Inspecionar o corpo da resposta por campos sensíveis — somente leitura, amostra redigida.
- **Ferramentas de confirmação**: `api_probe`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.excessive_data_exposure": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "excessive_data_exposure"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
