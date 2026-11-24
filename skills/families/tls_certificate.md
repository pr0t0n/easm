---
skill_id: skill.family.tls_certificate
name: SSL/TLS & Certificate
version: 1.0.0
category: vulnerability_testing
family_id: tls_certificate
phase_ids:
- P05
- P18
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- sslscan
optional_tools:
- testssl
- nmap-ssl-vuln
- httpx
fallback_tools:
- testssl
- nmap-ssl-vuln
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
- ssl
- tls
- certificate
- certificado
- cipher
- cipher suite
- expired certificate
- self signed
- certificate chain
- tlsv1.0
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica tls_certificate (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

SSL/TLS & Certificate — Handshake confirma protocolo/cipher fraco ou cert inválido/expirado.

Família canônica `tls_certificate` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: nenhum.

# When To Use

- Fase(s) primária(s): P05
- Fases relacionadas: P05, P18
- Gatilhos/aliases: ssl, tls, certificate, certificado, cipher, cipher suite, expired certificate, self signed

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `sslscan`

# Execution Strategy

1. verificar cadeia e SANs do certificado (vazamento de nomes internos)
2. protocolos legados (TLS1.0/1.1) e ciphers fracas confirmados por handshake

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| testssl | auditoria TLS completa | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: handshake com protocolo/cipher fraco ou cert expirado
- weak: cert auto-assinado em ambiente interno declarado

Política de evidência: tls: evidência é o handshake; não inferir por banner

# Validation Logic

- **Sinal de confirmação**: Handshake confirma protocolo/cipher fraco ou cert inválido/expirado.
- **Método seguro**: Handshake real confirma a fraqueza.
- **Ferramentas de confirmação**: `testssl`, `sslscan`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.tls_certificate": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "tls_certificate"
}
```

# Changelog

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z
