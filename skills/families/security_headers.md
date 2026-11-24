---
skill_id: skill.family.security_headers
name: OWASP Security Headers
version: 1.0.0
category: vulnerability_testing
family_id: security_headers
phase_ids:
- P05
- P06
- P12
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- curl-headers
optional_tools:
- nuclei-headers
- nikto
- whatweb
fallback_tools:
- nuclei-headers
- nikto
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
- security headers
- hsts
- content security policy
- csp
- x-content-type-options
- referrer-policy
- permissions-policy
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica security_headers (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

OWASP Security Headers — Ausência de header de segurança na resposta HTTP do ORIGIN.

Família canônica `security_headers` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P05
- Fases relacionadas: P05, P06, P12
- Gatilhos/aliases: security headers, hsts, content security policy, csp, x-content-type-options, referrer-policy, permissions-policy

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `curl-headers`

# Execution Strategy

1. re-probe direta ao ORIGIN (Host header / IP) — a borda injeta headers que a origem não tem

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| curl-headers | observação inicial | stage 1 |
| nuclei-headers | confirmação por template | stage 2 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: header ausente na resposta do ORIGIN direto
- weak: header ausente só na borda CDN

Política de evidência: config: confirmar no origin antes de reportar como finding da aplicação

# Validation Logic

- **Sinal de confirmação**: Ausência de header de segurança na resposta HTTP do ORIGIN.
- **Método seguro**: Inspeção direta dos headers da resposta; confirmar no origin (borda CDN mascara).
- **Ferramentas de confirmação**: `nuclei-headers`, `curl-headers`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.security_headers": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "security_headers"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
