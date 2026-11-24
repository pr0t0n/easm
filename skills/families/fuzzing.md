---
skill_id: skill.family.fuzzing
name: Fuzzing / Content & Parameter Discovery
version: 1.1.0
category: discovery
family_id: fuzzing
phase_ids:
- P04
- P14
- P15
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
- ffuf
optional_tools:
- feroxbuster
- dirsearch
- wfuzz
- arjun
- ffuf-params
- ffuf-post
fallback_tools:
- feroxbuster
- dirsearch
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
- fuzz
- fuzzing
- hidden parameter
- hidden file
- content discovery
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica fuzzing (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Fuzzing / Content & Parameter Discovery — Recurso oculto encontrado com resposta distinguível (status/tamanho) e confirmado por requisição direta.

Família canônica `fuzzing` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P04
- Fases relacionadas: P04, P14, P15, P16
- Gatilhos/aliases: fuzz, fuzzing, hidden parameter, hidden file, content discovery

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `ffuf`

# Execution Strategy

1. calibrar wordlist pelo fingerprint (P07) — lista genérica = ruído
2. detectar wildcard/soft-404 antes de reportar hits
3. POST fuzzing para rotas REST que não respondem a GET (dirsearch-api-post)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| ffuf | descoberta com filtros | stage 1 |
| httpx | confirmação do hit | stage 2 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: recurso confirmado por request direta com conteúdo distinguível
- weak: hit com mesmo tamanho do soft-404

Política de evidência: fuzzing: sem filtro de wildcard, todo hit é hypothesis

# Validation Logic

- **Sinal de confirmação**: Recurso oculto encontrado com resposta distinguível (status/tamanho) e confirmado por requisição direta.
- **Método seguro**: Wordlist calibrada ao stack; confirmar hit com request direta e filtro de falso-positivo (wildcard).
- **Ferramentas de confirmação**: `ffuf`, `feroxbuster`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# False Positive Control — WAF block page com HTTP 200

Caso real (2026-11-24, `rbac141.anac.gov.br/api/backup`): dirsearch reportou
**200**, mas quem respondeu foi o WAF (F5 BIG-IP ASM) com página de bloqueio:

```html
<html><head><title>Request Rejected</title></head><body>
The requested URL was rejected. Please consult with your administrator.
Your support ID is: 4342166951287588089
```

WAFs (F5/ASM, Incapsula, Cloudflare, Akamai, Barracuda, FortiWeb, ModSecurity)
frequentemente respondem 200/403 com página de bloqueio ESTÁTICA — o status
code sozinho NÃO prova que o path existe. Disciplina obrigatória:

1. **Nunca** promover endpoint/finding de content discovery (dirsearch,
   gobuster, feroxbuster, ffuf) só pelo status 200.
2. Revalidar o CORPO: assinatura de bloqueio de WAF (ver
   `waf_block_detector.WAF_BLOCK_SIGNATURES`) → endpoint marcado
   `waf_block_200`, finding vira `is_false_positive` + `refuted`.
3. **Baseline canário**: comparar o corpo do candidato com um path aleatório
   inexistente da mesma origem; similaridade ≥ 0.90 (após normalizar support
   IDs) → `soft_404_suspect`, confidence rebaixada.
4. Support IDs/incident IDs ROTACIONAM a cada request — normalizar antes de
   comparar, senão a mesma página parece diferente.
5. Endpoint marcado `waf_block_200` indica WAF presente e com regra para
   aquele path: registrar como sinal de fingerprint (alimenta P06/WAF
   detection), não como superfície atacável.

Executor: `waf_block_detector.revalidate_scan_content_discovery` (pós-P04/P05).

# Post-Execution Updates

```json
{
  "cross_phase_memory.fuzzing": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "fuzzing"
}
```

# Changelog

### 1.1.0
- Source: FP real reportado pelo usuário (2026-11-24) — dirsearch 200 que era página de bloqueio do WAF F5 (rbac141.anac.gov.br/api/backup)
- Change type: false_positive_control
- Added: seção "False Positive Control — WAF block page com HTTP 200" + executor waf_block_detector (revalidação pós-P04/P05 com assinatura de WAF e baseline canário)
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
