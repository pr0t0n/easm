---
skill_id: skill.family.type_juggling
name: Type Juggling / Type Confusion (API)
version: 1.0.0
category: vulnerability_testing
family_id: type_juggling
phase_ids:
- P10
- P14
- P16
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- type_juggling_probe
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
- type juggling
- loose comparison
- php type
- type confusion
- 0e hash
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica type_juggling (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Type Juggling / Type Confusion (API) — Comparação frouxa aceita tipo inesperado (array/0e…/true) contornando autenticação ou validação.

Família canônica `type_juggling` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P14
- Fases relacionadas: P10, P14, P16
- Gatilhos/aliases: type juggling, loose comparison, php type, type confusion, 0e hash

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `type_juggling_probe`

# Execution Strategy

1. JSON body: trocar string por boolean/array em campos de auth
2. PHP magic hash: sha1/md5 com prefixo 0e\d+ comparado com ==

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| type_juggling_probe | diferencial de tipo em campos de auth | stage 1 |

# Payload Candidates

- `{"password": true}`
- `{"password": [""]}`
- `0e123456789 (magic hash)`
- `{"id": {"$gt": ""}}`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: bypass de autenticação/validação com tipo alternativo
- weak: erro 500 com tipo alternativo (indica ausência de validação, não bypass)

Política de evidência: type_juggling: 500 = hypothesis; bypass exige resposta de sucesso

# Validation Logic

- **Sinal de confirmação**: Comparação frouxa aceita tipo inesperado (array/0e…/true) contornando autenticação ou validação.
- **Método seguro**: Enviar tipo alternativo (array, booleano, string '0e…') e checar bypass — sem persistir acesso.
- **Ferramentas de confirmação**: `type_juggling_probe`, `curl`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.type_juggling": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "type_juggling"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
