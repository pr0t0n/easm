---
skill_id: skill.family.lfri
name: LFI/RFI — Inclusão de Arquivo
version: 1.0.0
category: vulnerability_testing
family_id: lfri
phase_ids:
- P04
- P12
- P15
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: high
noise_level: medium
requires_authorization: true
required_tools:
- nuclei-lfi
optional_tools:
- wapiti
- ffuf-files
fallback_tools:
- wapiti
- ffuf-files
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
- lfi
- rfi
- lfri
- local file inclusion
- remote file inclusion
- file inclusion
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica lfri (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

LFI/RFI — Inclusão de Arquivo — Conteúdo de arquivo local conhecido (ex.: /etc/passwd, win.ini) retornado na resposta.

Família canônica `lfri` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P15
- Fases relacionadas: P04, P12, P15
- Gatilhos/aliases: lfi, rfi, lfri, local file inclusion, remote file inclusion, file inclusion

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `nuclei-lfi`

# Execution Strategy

1. wrapper php://filter/convert.base64-encode para ler fonte PHP
2. log poisoning → LFI para RCE (cadeia; RCE exige autorização específica)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| nuclei-lfi | templates LFI | stage 1 |

# Payload Candidates

- `../../../../etc/passwd`
- `....//....//etc/passwd`
- `..%2f..%2fetc%2fpasswd`
- `/etc/passwd%00`

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: conteúdo de /etc/passwd ou win.ini na resposta (amostra redigida)
- weak: erro de arquivo não encontrado com path refletido

Política de evidência: lfri: path refletido sem conteúdo = candidate

# Validation Logic

- **Sinal de confirmação**: Conteúdo de arquivo local conhecido (ex.: /etc/passwd, win.ini) retornado na resposta.
- **Método seguro**: Ler arquivo de teste conhecido e inócuo — sem acessar chaves/segredos.
- **Ferramentas de confirmação**: `nuclei-lfi`, `wapiti`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.lfri": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "lfri"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
