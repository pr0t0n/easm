---
skill_id: skill.family.governance
name: Escopo & Autorização
version: 1.1.0
category: governance
family_id: governance
phase_ids:
- P12
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: low
requires_authorization: true
required_tools: []
optional_tools: []
fallback_tools: []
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
- skill.scope_authorization
aliases:
- scope
- authorization
- rules of engagement
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica governance (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Escopo & Autorização — Todo alvo testado está dentro do escopo autorizado.

Família canônica `governance` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.scope_authorization`.

# When To Use

- Fase(s) primária(s): —
- Fases relacionadas: P12
- Gatilhos/aliases: scope, authorization, rules of engagement

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: n/a

# Execution Strategy

1. Executar as ferramentas da família contra a superfície descoberta e coletar evidência.

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| n/a | ferramenta primária | sempre |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|



Política de evidência: fora de escopo = nunca testar

# Validation Logic

- **Sinal de confirmação**: Todo alvo testado está dentro do escopo autorizado.
- **Método seguro**: Validação de escopo antes de qualquer probe ativo.
- **Ferramentas de confirmação**: n/a

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.governance": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "governance"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.scope_authorization) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.scope_authorization — Scope Authorization

> Fonte: `skills/governance/scope_authorization.md` (superseded_by skill.family.governance)

### Objective

Validate that the campaign target, mode, tools and techniques are authorized before any offensive action executes.

### When To Use

Use at P01 for every campaign and whenever a later phase expands target scope.

### Preconditions

- A target is present.
- A scope object declares allowed domains, protocols and intensity.

### Offensive Reasoning

- O que essa descoberta pode permitir? It prevents accidental work against unauthorized assets.
- Isso pode gerar pivo? No, it gates pivots before they execute.
- Isso pode expor credenciais? No.
- Isso pode aumentar superficie? It may authorize known surface only.
- Isso pode virar attack path? No, but it constrains attack paths.

### Execution Strategy

1. Compare target host, protocol and port against authorized scope.
2. Compare execution mode against allowed engagement rules.
3. Confirm post-exploitation and credential testing flags before later phases.
4. Persist the authorization evidence.

### Tool Mapping

- manual_scope_review: controlled scope validation and evidence capture.

### Payload Candidates

No payloads are executed.

### MCP Execution Requirements

Create an MCP execution contract for `manual_scope_review`; if MCP is unavailable, mark P01 blocked.

### Expected Evidence

- Scope record.
- Authorization record.
- Execution mode record.

### Validation Logic

Success requires scope evidence and policy approval. Failure or missing evidence blocks the phase.

### Retry Strategy

Retry only after scope data is corrected.

### Chaining Opportunities

No offensive chain is created by this Skill.

### False Positive Controls

- Confirm exact host matching.
- Confirm protocol and port matching.

### Post-Execution Updates

Update offensive_state, cross_phase_memory, hypothesis_engine, attack_path_engine and phase_ledger with scope status.

#### Changelog

##### 1.0.0
- Initial version created for deterministic P01 governance.
