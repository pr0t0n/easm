---
skill_id: skill.family.prototype_pollution
name: Prototype Pollution (JS)
version: 1.0.0
category: vulnerability_testing
family_id: prototype_pollution
phase_ids:
- P08
- P12
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: high
noise_level: medium
requires_authorization: true
required_tools:
- prototype_pollution_probe
optional_tools:
- nuclei
- dalfox
fallback_tools:
- nuclei
- dalfox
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
- prototype pollution
- __proto__
- constructor.prototype
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica prototype_pollution (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Prototype Pollution (JS) — Reflexão de propriedade poluída (__proto__) altera comportamento/canário observável.

Família canônica `prototype_pollution` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P12
- Fases relacionadas: P08, P12
- Gatilhos/aliases: prototype pollution, __proto__, constructor.prototype

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `prototype_pollution_probe`

# Execution Strategy

1. server-side: body JSON com __proto__ e resposta/reflexão indicando merge
2. client-side: URL fragment + análise de sinks (lodash merge, jQuery extend)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| prototype_pollution_probe | canário __proto__ read-only | stage 1 |

# Payload Candidates

- `?__proto__[canary]=polluted`
- `{"__proto__":{"canary":"polluted"}}`
- `?constructor.prototype.canary=polluted`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: canário observado em comportamento/resposta após poluição
- weak: __proto__ refletido sem efeito

Política de evidência: prototype_pollution: reflexão sem efeito = candidate

# Validation Logic

- **Sinal de confirmação**: Reflexão de propriedade poluída (__proto__) altera comportamento/canário observável.
- **Método seguro**: Injetar canário via __proto__/constructor e confirmar poluição — sem impacto.
- **Ferramentas de confirmação**: `prototype_pollution_probe`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.prototype_pollution": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "prototype_pollution"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
