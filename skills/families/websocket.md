---
skill_id: skill.family.websocket
name: WebSocket — Auth Bypass / Injeção
version: 1.0.0
category: vulnerability_testing
family_id: websocket
phase_ids:
- P08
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
- websocket_probe
optional_tools:
- curl
fallback_tools:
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
- websocket
- ws://
- wss://
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica websocket (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

WebSocket — Auth Bypass / Injeção — Handshake WS sem validação de Origin / canal aceita mensagem não-autenticada.

Família canônica `websocket` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P16
- Fases relacionadas: P08, P16
- Gatilhos/aliases: websocket, ws://, wss://

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `websocket_probe`

# Execution Strategy

1. CSWSH: handshake sem checagem de Origin + cookie de sessão = hijack do canal
2. mensagens não autenticadas após handshake anônimo

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| websocket_probe | handshake + mensagem canário | stage 1 |

# Payload Candidates

- `{"type":"ping","canary":"<rand>"}`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: canário ecoado/processado pelo canal sem autenticação
- weak: handshake aceito sem processamento de mensagem

Política de evidência: websocket: handshake aceito sozinho = candidate

# Validation Logic

- **Sinal de confirmação**: Handshake WS sem validação de Origin / canal aceita mensagem não-autenticada.
- **Método seguro**: Abrir WS com Origin forjada e mensagem canário; checar aceitação — sem ação destrutiva.
- **Ferramentas de confirmação**: `websocket_probe`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.websocket": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "websocket"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
