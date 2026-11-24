---
skill_id: skill.family.user_enum
name: User Enumeration
version: 1.0.0
category: vulnerability_testing
family_id: user_enum
phase_ids:
- P07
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
- user_enum_probe
optional_tools:
- nuclei
- curl-headers
fallback_tools:
- nuclei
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
legacy_skill_ids: []
aliases:
- user enumeration
- username enumeration
- account enumeration
- email enumeration
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica user_enum (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

User Enumeration — Resposta diferencial (mensagem, status ou timing) entre usuário existente e inexistente em login/reset/registro.

Família canônica `user_enum` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P14
- Fases relacionadas: P07, P14, P16
- Gatilhos/aliases: user enumeration, username enumeration, account enumeration, email enumeration

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `user_enum_probe`

# Execution Strategy

1. login: mensagem 'usuário não existe' vs 'senha incorreta'
2. reset de senha: resposta diferente para e-mail cadastrado
3. timing: usuário existente passa por hash da senha (resposta mais lenta)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| user_enum_probe | diferencial mensagem/status/timing | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: diferencial reproduzível em ≥3 tentativas com controles
- weak: uma diferença de timing isolada

Política de evidência: user_enum: exigir controle negativo (canário inexistente) no evidence pack

# Validation Logic

- **Sinal de confirmação**: Resposta diferencial (mensagem, status ou timing) entre usuário existente e inexistente em login/reset/registro.
- **Método seguro**: Par de probes com identificador canário inexistente vs padrão conhecido; diferencial reproduzível.
- **Ferramentas de confirmação**: `user_enum_probe`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.user_enum": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "user_enum"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
