---
skill_id: skill.family.nosql_injection
name: NoSQL Injection
version: 1.0.0
category: vulnerability_testing
family_id: nosql_injection
phase_ids:
- P04
- P10
- P14
- P16
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: high
noise_level: medium
requires_authorization: true
required_tools:
- nosql_probe
optional_tools:
- nuclei-sqli
- sqlmap
fallback_tools:
- nuclei-sqli
- sqlmap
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
- nosql
- nosql injection
- mongodb injection
- $where
- $ne
- $gt
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica nosql_injection (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

NoSQL Injection — Resposta diferencial a operadores NoSQL ([$ne], [$gt], $where) — bypass de auth ou retorno alterado.

Família canônica `nosql_injection` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P10
- Fases relacionadas: P04, P10, P14, P16
- Gatilhos/aliases: nosql, nosql injection, mongodb injection, $where, $ne, $gt

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nosql_probe`

# Execution Strategy

1. [$where] — JS no banco; NUNCA auto-executar; requer autorização específica e análise manual
2. login bypass: {"user":"admin","pass":{"$ne":""}} no body JSON
3. [$regex]=^a com timing — booleano por tempo quando o corpo é idêntico

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nosql_probe | injeção de operador read-only; erro de banco = prova forte | stage 1 |
| nosql_probe | diferencial só conta com REGISTROS no corpo | stage 2 |

# Payload Candidates

- `[$ne]`
- `[$gt]`
- `[$regex]`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: erro de banco NoSQL/Mongo na resposta (MongoError/CastError/BSON)
- strong: registros na resposta diferencial, com amostra redigida
- weak: delta de tamanho isolado
- weak: status code diferente sem conteúdo probante

Política de evidência: injection: sem evidência forte = hypothesis; nunca confirmed por delta

# Validation Logic

- **Sinal de confirmação**: Resposta diferencial a operadores NoSQL ([$ne], [$gt], $where) — bypass de auth ou retorno alterado.
- **Método seguro**: Enviar operadores NoSQL inócuos e comparar resposta; sem extrair conteúdo.
- **Ferramentas de confirmação**: `nosql_probe`, `nuclei`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.nosql_injection": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "nosql_injection"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
