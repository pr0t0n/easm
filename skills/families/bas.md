---
skill_id: skill.family.bas
name: BAS — Simulação de Ataque (agente interno)
version: 1.1.0
category: bas
family_id: bas
phase_ids:
- P12
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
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
- skill.bas.service_targeting
aliases:
- bas
- breach and attack simulation
- internal agent
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica bas (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

BAS — Simulação de Ataque (agente interno) — Técnica simulada pelo agente interno com evidência coletada pelo relay.

Família canônica `bas` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.bas.service_targeting`.

# When To Use

- Fase(s) primária(s): —
- Fases relacionadas: P12
- Gatilhos/aliases: bas, breach and attack simulation, internal agent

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
- strong: telemetria do agente


Política de evidência: bas: só roda com agente enrollado

# Validation Logic

- **Sinal de confirmação**: Técnica simulada pelo agente interno com evidência coletada pelo relay.
- **Método seguro**: Execução controlada via bas-agent enrollado; escopo interno autorizado.
- **Ferramentas de confirmação**: `bas-agent`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.bas": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "bas"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado da skill legada (skill.bas.service_targeting) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.bas.service_targeting — BAS Service Targeting

> Fonte: `skills/bas/service_targeting.md` (superseded_by skill.family.bas)

### Objective

Route BAS techniques only to hosts whose observed service fingerprint supports that technique.

### Mandatory Rule

Run `Port & Service Scanning` before any service-specific BAS technique. The scan result is the routing source of truth for that execution. A technique must not run against every active host only because the schedule target is a CIDR.

### Capability Matrix

| Capability | Required Observation | BAS Techniques |
|---|---|---|
| `web` | TCP 80, 443, 8000, 8001, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 5601, 9000, or 9443 open | Web application scan, controlled exploit validation |
| `smb` | TCP 139 or 445 open | SMB enumeration, share discovery, safe credential checks, NTLM relay simulation |
| `dns` | TCP 53 open | DNS validation only |
| `kerberos` | TCP 88 or 464 open | Kerberoasting and Kerberos-specific identity validation |
| `ad_dc` | LDAP plus Kerberos observed, or Global Catalog TCP 3268/3269 observed | BloodHound collection, AD LDAP scouting, DC-specific validation |
| `vmware` | TCP 5480, 902, or 9443 open | vCenter/ESXi credential posture checks |

### Dispatch Contract

1. Expand CIDR targets into unit hosts for any technique with `required_ports` or `required_capabilities`.
2. Build host capabilities from the mandatory port scan result.
3. Dispatch only when the host satisfies every required capability and at least one required port.
4. Skip hosts with no completed fingerprint using `service_fingerprint_missing_per_port_scan`.
5. Skip hosts whose fingerprint lacks the capability using `capability_not_observed_per_port_scan`.
6. Preserve the skip reason in the BAS run output so the operator understands why a test did not execute.

### Examples

- BloodHound must run only on hosts classified as `ad_dc`, not on all active hosts.
- Web tests must run only on hosts with a web port.
- SMB tests must run only on hosts with SMB ports.
- DNS checks must run only on hosts where DNS was observed.
