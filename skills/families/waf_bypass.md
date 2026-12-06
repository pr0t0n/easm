---
skill_id: skill.family.waf_bypass
name: WAF / Filtro — Bypass e Medição de Defesa
version: 1.0.0
category: vulnerability_testing
family_id: waf_bypass
phase_ids:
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
- waf-bypass-probe
optional_tools:
- wafw00f
- nuclei-headers
- variant-replay-probe
fallback_tools:
- variant-replay-probe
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
- waf
- waf bypass
- web application firewall
- mod_security
- cloudflare
- filter bypass
- defense evasion
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-12-04'
  change: Família criada no ciclo ARTEX probes (waf-bypass-probe + variant-replay-probe)
  requires_human_review: false
---
# Objective

WAF / Filtro — Bypass e Medição de Defesa: medir até onde vai o controle
(WAF/IPS/filtro de borda) e provar bypass reproduzível — variante de payload
ou truque de camada HTTP que passa com status normal onde o baseline foi
barrado (403/406/419/429/501).

Família canônica `waf_bypass` (registro: `backend/app/services/test_families.py`).

# When To Use

- Facts de controle observadas no scan: `[controle] waf`, `[controle] block_or_filter`
- Payload baseline barrado (403/406) em endpoint parametrizado
- Nuclei/sqlmap/dalfox bloqueados com assinatura de WAF no corpo

# Preconditions

- Endpoint com parâmetro injetável identificado (recon/harvest)
- Autorização de teste ativo conforme `safety_rules`
- waf-bypass-probe disponível no runner (profile `waf_bypass_probe`)

# Execution Strategy

1. Baseline: payload canário com marcador numérico no parâmetro — confirmar bloqueio (status ou assinatura de WAF no corpo)
2. Replay de variantes (payload_variants): encoding, case, comentários, whitespace, concatenação, quote
3. Truques de camada HTTP: X-Original-URL / X-Rewrite-URL, method override, path obfuscation
4. Medição: registrar QUANTAS e QUAIS técnicas passam — o mapa do controle é resultado mesmo sem bypass

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| waf-bypass-probe | detecção de bloqueio + replay de variantes/truques HTTP | stage 1 |
| variant-replay-probe | replay de variants por família medindo reflexão de marcador | stage 2 |
| wafw00f | fingerprint do produto de WAF | apoio |

# Expected Evidence

- strong: variante/truque passa com status normal (2xx) e marcador refletido onde o baseline foi barrado
- strong: request/response do baseline barrado + da variante que passou
- weak: delta de status sem reflexão de marcador

Política de evidência: waf_bypass: prova é o contraste baseline-barrado vs
variante-aceita; ausência de filtro = refuted (não há o que bypassar).

# Validation Logic

- **Sinal de confirmação**: técnica específica (encoding/case/header trick) atravessa o filtro comprovada pelo contraste com o baseline barrado.
- **Método seguro**: payloads canário inócuos (alert(numero)) — sem exploração real.
- **Ferramentas de confirmação**: `waf-bypass-probe`

Status: `validated` somente com bypass confirmado por parser
(`waf_bypass_json`); medição sem bypass = fact negativo observado (mapa do
controle), nunca silêncio.
