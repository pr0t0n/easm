---
skill_id: skill.family.bola_bfla
name: BOLA / BFLA — Autorização de Objeto/Função (API)
version: 1.1.0
category: vulnerability_testing
family_id: bola_bfla
phase_ids:
- P13
- P16
- P19
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: medium
requires_authorization: true
required_tools:
- bola_probe
optional_tools:
- bl-test
- api-skill-top20
- curl
fallback_tools:
- bl-test
- api-skill-top20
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
- skill.vuln.bola_bfla
aliases:
- bola
- bfla
- broken object level
- broken function level
- object level authorization
- function level authorization
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica bola_bfla (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

BOLA / BFLA — Autorização de Objeto/Função (API) — Objeto/função de OUTRO usuário acessível com a sessão atual (200 com dado de terceiro).

Família canônica `bola_bfla` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.bola_bfla`.

# When To Use

- Fase(s) primária(s): P16
- Fases relacionadas: P13, P16, P19
- Gatilhos/aliases: bola, bfla, broken object level, broken function level, object level authorization, function level authorization

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `bola_probe`

# Execution Strategy

1. BOLA: trocar id de recurso na API com sessão válida de outro usuário
2. BFLA: chamar função admin (GET/POST /admin/*) com sessão de baixo privilégio
3. tenant isolation: trocar tenant_id/org_id header ou claim

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| bola_probe | diferencial cross-identity read-only | stage 1 |
| bl-test | matriz de autorização | stage 2 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: resposta diferencial entre identidades com dado do outro usuário
- weak: 401 vs 200 sem conteúdo de terceiro

Política de evidência: bola_bfla: exige duas identidades válidas; sem par = blocked_missing_second_identity

# Validation Logic

- **Sinal de confirmação**: Objeto/função de OUTRO usuário acessível com a sessão atual (200 com dado de terceiro).
- **Método seguro**: Autenticado: trocar ID/escopo e comparar acesso cruzado — somente leitura, sem alterar dado.
- **Ferramentas de confirmação**: `bola_probe`, `curl`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.bola_bfla": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "bola_bfla"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.bola_bfla) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.bola_bfla — BOLA / BFLA — Broken Object & Function Level Authorization (API)

> Fonte: `skills/vulnerability_testing/bola_bfla.md` (superseded_by skill.family.bola_bfla)

### Objective

Validate Broken Object Level Authorization and Broken Function Level Authorization in APIs using authenticated, non-destructive probes. The goal is to prove authorization failure with minimal request/response diffs, without modifying records or extracting sensitive data.

### Offensive Reasoning

BOLA and BFLA are attack-path amplifiers: a single weak object or function authorization boundary can expose cross-tenant data, privilege escalation, account takeover paths, or administrative actions. The tester must compare authorized baseline behavior against controlled object/function mutations and stop at proof of unauthorized access.

### Execution Strategy

#### When to Use
Quando há endpoints de API autenticados que recebem **identificadores de objeto**
(`/api/users/{id}`, `?account=123`) ou **funções privilegiadas** (`/api/admin/*`,
`role`-gated). É a vulnerabilidade nº1 do OWASP API Top 10 e só é testável
**com sessão** (escopo autenticado).

#### Prerequisites
- Sessão válida (auth_config do scan: bearer/cookie).
- Ao menos um endpoint com ID de objeto OU função restrita descoberto (crawl/fuzz).
- Idealmente DUAS identidades (usuário A e B) para provar acesso cruzado.

#### Workflow (raciocínio de pentester)
1. **BOLA (objeto):** autenticado como A, enumere SEUS objetos (`/api/orders/{id}`).
   Troque o `{id}` por um vizinho (id±1) ou pelo objeto de B.
   - 200 + dado de B = **BOLA confirmado**. 403/404 = ok.
2. **BFLA (função):** com a sessão de usuário comum, chame funções de admin
   (`POST /api/admin/users`, `DELETE /api/items/{id}`) — apenas leitura/HEAD ou
   método inócuo para provar acesso, **sem executar a ação destrutiva**.
   - 200/autorização indevida = **BFLA confirmado**.
3. **Escalada:** se BOLA/BFLA confirma, mapeie o alcance (quantos objetos/funções)
   — **sem extrair dados nem alterar registros**.

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| curl | Capture baseline and mutated request/response pairs | Always |
| bl-test | Backend business-logic and object-authorization probe | When P13 has API/function candidates |
| nuclei-idor | Template-based access-control checks | When endpoint shape matches templates |
| manual_http_probe | Safe fallback validation | When automation cannot prove authorization context |

### Expected Evidence

#### Verification (prova SEGURA)
- Comparar resposta **autenticada própria** vs **objeto/função alheia**: acesso
  cruzado com 200 e dado de terceiro = confirmado.
- **Nunca** modificar/apagar o objeto de terceiros nem extrair PII — só provar a
  leitura cruzada (diff de resposta). Respeita o guardrail.

#### Remediation
Autorização por objeto/função no servidor (ownership check), negação por padrão,
escopos de token, e testes de autorização no CI.

### Extension: Tenant-Header Probe on Collection/List Endpoints

The BOLA workflow above swaps an *object id* while keeping the caller's own
tenant/org context. There is a distinct sibling pattern on **list/collection**
endpoints (`GET /tickets`, `GET /orders`, `GET /audit-log`) that return a set
of records rather than one object by id: instead of swapping an id, vary the
**tenant-scoping input itself** — the header, query param, or claim the server
is supposed to use to filter the collection to the caller's own tenant — and
check whether the returned records actually change.

1. Call the collection endpoint as normal (with whatever tenant/org header the
   API expects, e.g. `X-Organization-Id`) and record which
   tenant/organization the returned records belong to.
2. Repeat the exact same call three ways: (a) with **no** tenant header at
   all, (b) with the caller's own, correct tenant id, (c) with an obviously
   wrong/forged tenant id (random UUID). Compare the tenant/org fields inside
   the returned records across all three.
3. If all three return the **same** records regardless of what was sent (or
   not sent), the endpoint never actually consults the header for
   authorization — it always resolves the same organization from something
   else (a stale server-side default, the first record group, etc.). This is
   the tell: a collection endpoint that is authenticated but not
   tenant-scoped at all, distinct from a per-object BOLA where at least the
   *object id* has to be guessed.
4. Confirm the returned org is not the caller's own org (cross-check against
   a known-good `/me`-style endpoint) — this is what turns "endpoint ignores
   the header" into a confirmed cross-tenant data leak rather than a
   harmless no-op parameter.

#### Extension Changelog

- 2026-08-05: Added the tenant-header collection-endpoint probe after a live
  re-validation where a support-ticket list endpoint returned a different
  organization's records regardless of the `X-Organization-Id` header sent
  (absent, correct, or forged) — a variant this skill's per-object BOLA
  workflow did not explicitly name.

#### Changelog

- 2026-07-03: Aligned frontmatter and sections with the offensive skill quality gate; added P13 coverage.
