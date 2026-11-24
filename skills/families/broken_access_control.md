---
skill_id: skill.family.broken_access_control
name: Broken Access Control
version: 1.1.0
category: vulnerability_testing
family_id: broken_access_control
phase_ids:
- P13
- P14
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
- bl-test
optional_tools:
- nuclei-idor
- ffuf
- curl
fallback_tools:
- nuclei-idor
- ffuf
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
- skill.vuln.rbac_role_self_escalation
aliases:
- broken access control
- bac
- missing authorization
- unauthenticated admin
- horizontal privesc
- vertical privesc
- privilege escalation
- improper access control
- unauthorized access
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica broken_access_control (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Broken Access Control — Endpoint privilegiado acessível sem autorização adequada (200 onde deveria 401/403).

Família canônica `broken_access_control` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.vuln.rbac_role_self_escalation`.

# When To Use

- Fase(s) primária(s): P19
- Fases relacionadas: P13, P14, P19
- Gatilhos/aliases: broken access control, bac, missing authorization, unauthenticated admin, horizontal privesc, vertical privesc, privilege escalation, improper access control

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `bl-test`

# Execution Strategy

1. forced browsing: endpoint admin direto sem sessão
2. verb tampering: GET bloqueado → tentar POST/PUT/PATCH na mesma rota
3. role self-escalation: campo role no próprio payload de update (com revert imediato quando autorizado)

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| bl-test | matriz de controle de acesso | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: conteúdo privilegiado retornado sem autorização
- weak: redirect para login interpretado como bypass

Política de evidência: acesso negado por redirect ≠ controle correto: exigir 401/403 real

# Validation Logic

- **Sinal de confirmação**: Endpoint privilegiado acessível sem autorização adequada (200 onde deveria 401/403).
- **Método seguro**: Acessar recurso restrito sem credencial válida — leitura apenas.
- **Ferramentas de confirmação**: `nuclei-idor`, `ffuf`, `curl`, `bl-test`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.broken_access_control": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "broken_access_control"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.vuln.rbac_role_self_escalation) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.vuln.rbac_role_self_escalation — RBAC Self-Escalation — Privilege Grant via Legitimate Role/Permission Assignment Endpoint

> Fonte: `skills/vulnerability_testing/rbac_role_self_escalation.md` (superseded_by skill.family.broken_access_control)

### Objective

Prove that a low-privileged, legitimately authenticated identity can escalate its
own effective privilege by calling a **normal, schema-valid** role/permission
assignment endpoint with an elevated (but real, enumerable) role or permission
identifier — without any malformed payload, injection, or object-ID swap. Confirm
escalation by exercising an action that was denied before the grant and allowed
after it, then stop.

### Offensive Reasoning

This is a distinct bug class from generic mass-assignment and from BOLA/IDOR,
and existing tooling for those does not cover it:

- **Mass-assignment probes** (`{"role":"admin"}` injected into an unrelated
  field) test whether the API accepts a field it shouldn't. This technique is
  different: the field is the *correct, intended* field of a *real* assignment
  endpoint (e.g. "grant role to org member"), and the payload is a *real,
  currently-existing* role/permission ID the API itself disclosed. Signature-
  or schema-based scanners see nothing wrong because the request is well-formed
  and the identifier is valid — the bug is purely in server-side authorization
  logic that fails to check whether the **caller** is allowed to grant that
  **specific** role/permission, only that the target role/permission exists.
- **BOLA/IDOR probes** swap an *object* identifier (another user's order,
  another org's record) while keeping the same privilege level. This technique
  swaps a *privilege* identifier while keeping the same object (self) — the
  attacker never touches another user's resource directly; they promote their
  own session, then use the elevated session for whatever BOLA/tenant-isolation
  bugs that new privilege level unlocks.
- The common real-world root cause: an org-scoped or resource-scoped mutation
  endpoint (`.../members/:userId/roles`, `.../permissions/users/:userId`)
  validates the submitted role/permission against a **global enum of all
  roles that exist in the system**, instead of an **allowlist of roles
  assignable at the caller's own scope**. A companion root cause is a
  role-enumeration endpoint that filters out the *most obviously dangerous*
  names (root, support, impersonate) but still discloses the id of a role that
  is dangerous in a less obvious way (an "admin" role that, elsewhere in the
  codebase, is placed on a permission-guard bypass list).
- Treat this as a two-stage chain: (1) enumerate roles/permissions, (2) self-
  grant one that is enumerable but not supposed to be caller-assignable. Do not
  stop at stage 1 just because names look filtered — the disclosed set can
  still contain an over-privileged entry under an innocuous name.

### Execution Strategy

#### When to Use
Any authenticated, multi-role or multi-tenant application exposing:
- a **discovery endpoint** that lists roles, permissions, scopes, or groups
  (`GET /roles`, `GET /permissions`, an OpenAPI/GraphQL introspection schema,
  or a JWT that itself carries a `roles`/`scope` claim naming other roles); and
- a **mutation endpoint** that assigns a role/permission to a user, member, or
  API key, scoped under an organization/project/tenant resource
  (`POST .../members/:userId/roles`, `.../permissions/users/:userId`,
  `PUT .../users/:userId/scopes`).

This applies whether the mutation endpoint requires an "admin of my own
org/project" permission or similarly scoped privilege — the point is that the
caller's privilege is *real but lower* than what they attempt to grant
themselves.

#### Prerequisites
- A valid authenticated session for a low-privileged identity that holds at
  least *some* member-management permission over its own scope (e.g.
  `manage_member` of one organization/project) — the technique specifically
  targets accounts that are not platform staff.
- The discovery endpoint's response (or an ingested OpenAPI/GraphQL spec via
  `api_spec_ingestion`) to obtain real, currently-valid role/permission
  identifiers — never guess an id; use one the API itself disclosed.
- Ideally a second identity in a different organization/tenant to test whether
  the escalated session also gains cross-tenant reach (chain into BOLA/tenant-
  isolation checks) — see `skill.vuln.bola_bfla` for that follow-on step.

#### Workflow (raciocínio de pentester)
1. **Enumerate:** call the discovery endpoint (or read the ingested spec) as
   the low-privileged identity. Record every role/permission id and name
   returned, even ones that look filtered/reduced compared to what you'd
   expect a platform to have. Flag any name suggesting elevated scope (admin,
   root, support, staff, platform, impersonate, superuser, owner) — including
   names that sound like they should be filtered but weren't.
2. **Baseline (denied):** as the low-privileged identity, attempt an action
   that should require the elevated role/permission (e.g. read another
   tenant's resource, hit a platform-wide endpoint) and confirm it is denied
   (401/403, or scoped/filtered response). Save this as the pre-escalation
   baseline.
3. **Self-grant:** call the legitimate assignment endpoint, targeting your own
   user id, with the elevated role/permission id from step 1. Use the exact
   schema the endpoint expects — no malformed fields, no injection. This is
   the crux: does the server re-validate that *you* (the caller) are entitled
   to hand out *this specific* role, or does it only check that the role
   exists and that you have *some* member-management permission?
4. **Re-authenticate:** refresh/reissue your session token so any role/claim
   changes take effect (many APIs bake roles into the JWT at issuance).
5. **Confirm (allowed):** repeat the exact request from step 2 with the
   refreshed session. A change from denied to allowed, using otherwise
   identical request/response shape, is proof of privilege escalation.
6. **Bound the blast radius, then stop:** identify what the new privilege
   level *would* reach (list other tenants/orgs/resources now visible) using
   read-only calls only. Do not modify or delete another tenant's data, and do
   not escalate further (e.g. do not chain into root/superuser once admin is
   confirmed) beyond what is needed to prove impact.
7. **Self-revert when possible:** if the same assignment endpoint supports
   revoking the role/permission, remove the self-granted privilege at the end
   of the engagement to leave the account in its original state.

### Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| curl | Capture enumeration, baseline, grant, and post-grant request/response pairs | Always |
| api_spec_ingestion | Parse an exposed OpenAPI/GraphQL spec into a structured endpoint inventory to find discovery + assignment endpoint pairs | When a spec is available |
| bola_probe | Follow-on cross-tenant probe once escalation is confirmed | When a second identity/tenant is available |
| manual_http_probe | Safe fallback when the assignment schema is non-obvious or nested | When automation cannot construct the exact grant payload |

### Expected Evidence

#### Verification (prova SEGURA)
- Role/permission enumeration response showing the elevated identifier that
  was later self-granted.
- Baseline response proving the action was denied **before** the grant.
- The grant request itself (schema-valid, targeting the caller's own user id).
- Post-grant response proving the **same** action is now allowed, ideally
  after re-authentication — this diff is the whole proof, not the grant call
  by itself (a 200 on the grant call alone does not prove the privilege was
  real; the after-state check does).

#### Remediation
- Validate submitted roles/permissions against an explicit allowlist of what
  is assignable **at the caller's own scope**, never against the full global
  enum of roles that exist in the system.
- Remove broadly-scoped roles (admin, support, qa, root-adjacent) from any
  permission-guard bypass list; every role should still pass function-level
  authorization checks.
- Do not disclose ids for roles/permissions the caller is not entitled to
  assign, even when the display name is filtered elsewhere.
- Add a regression test that asserts a caller cannot grant a role more
  privileged than their own to any user, including themselves.

### Extension: When the Captured Identity Lacks the Starting Privilege

Step 2 (baseline) can fail not because the vulnerability is absent, but
because the captured identity never had the privilege level this technique
assumes as its starting point (e.g. the discovery/mutation endpoints require
"admin of my own org", and the captured session is a plain member). This is a
**distinct, first-class outcome** — record it explicitly, do not report it as
either "escalation succeeded" or "escalation failed":

1. Call the discovery endpoint and the mutation endpoint's own auth check
   (see step 2 of the extension below) as the baseline. If both return 403
   with the same error shape (same `code`/`details[].field` value across
   multiple distinct endpoints in this permission family), that is a
   consistent signal the identity is below the required starting privilege,
   not a patched vulnerability.
2. Distinguish 403 error *shapes* when the API returns structured error
   bodies — a `details[].field: "permission"` rejection is a different check
   than `details[].field: "authorization"` (seen e.g. on a plain
   role/tenant-mismatch). Comparing the shape across endpoints tells you
   whether one specific permission is missing (consistent with "needs a
   named permission this role lacks") vs. a blanket role gate.
3. Report as: "technique not reachable with current identity — requires
   capturing a session for a [role X] account" — a legitimate, actionable
   finding for the operator (capture a second, more-privileged identity),
   not a dead end to silently drop.
4. Still test whatever *is* reachable at the current privilege level in the
   same permission family (e.g. a support/ticket-read endpoint gated only by
   a lower role) — do not let the blocked high-privilege path stop testing
   of adjacent, lower-privilege-gated endpoints in the same API surface.

### Extension: Auth-Order Probe on the Mutation Endpoint

Before concluding the mutation endpoint is safe just because the baseline
(step 2) was denied, probe the mutation endpoint itself directly, once, with
a syntactically valid but semantically bogus payload (e.g. a random UUID as
the role/permission id) targeting your own user id:
- If the response is the **same permission/authorization error** as the
  baseline, the authorization gate runs before payload/object validation —
  correct ordering, no bypass on this path.
- If instead you get a 400/404/422 **without** any permission/authorization
  error, the endpoint may be validating the payload before checking whether
  the caller may perform this mutation at all — worth a follow-up attempt
  with a *real* enumerable elevated id, since the authz gate may not be
  enforced on this code path at all.

### Extension: Impersonation / Assume-Identity Endpoints

Some platforms offer a separate "impersonate another user" endpoint
(`POST /users/impersonate`, `/assume-role`, `/switch-user`) as an alternate
privilege-escalation surface distinct from role assignment — support/admin
staff impersonate a customer for troubleshooting. Treat this as its own
sub-technique:

1. **Discover** the endpoint from an ingested OpenAPI/GraphQL spec (grep
   parsed operation ids/descriptions for `impersonat`, `assume`, `switch`,
   `sudo`, `act-as`) — do not guess the path.
2. **Read the request/response schema** from the same spec before calling —
   note any header the response instructs the client to echo back on
   subsequent requests (e.g. `X-Impersonate`); this is normal design, not a
   vulnerability by itself.
3. **Check for a public secret shortcut** before assuming the endpoint is
   only reachable by staff: fetch the frontend's public JS bundle(s) and
   `config.js`/runtime-config file, and search for the header name found in
   step 2 plus generic terms (`secret`, `default`, the header name itself).
   Also probe for an exposed `.env`/`.env.example` at both the API and
   frontend hosts as standard recon (expect an SPA catch-all to return
   `index.html` for unknown paths — that is not exposure; a `200` with an
   actual `KEY=value` body would be).
4. **Test the gate itself** as the low-privileged identity: call the
   endpoint with no impersonation header, an empty one, and a clearly
   non-token placeholder value, targeting a *different, same-org* user id
   pulled from other in-scope, already-authorized responses (e.g. a name/id
   seen in a support-ticket list this identity can legitimately read) —
   never a random/guessed id. Compare the three response shapes: a
   role/authorization-gate rejection that stays constant across all three is
   evidence the endpoint is properly gated regardless of header content; a
   response that shifts to a token/signature-validation error only when a
   non-empty header is sent indicates the header is parsed by a middleware
   stage that runs independently of the role check — worth flagging as a
   design note even if it does not by itself grant access.
5. If no public source discloses the secret (step 3 found nothing), a
   SMALL, code-defined dictionary check is authorized (platform operator
   decision, 2026-08-05→2026-08-13: narrowed from a blanket prohibition) —
   see `weak_secret_probe.py::probe_weak_secret`. It is bounded on every
   axis and must stay that way: a short, fixed list of framework/dev
   defaults plus a handful of hostname-derived guesses (never a large
   wordlist, never hand-tuned per target); the forged token only escalates a
   privilege-shaped claim (`roles`/`role`/`permissions`/`permission`)
   ALREADY present in the real header value observed on the wire, never a
   claim name invented for the occasion; and the forged header is only ever
   attached to a read-only GET ("whoami"-style) probe — this technique
   performs no mutation and has nothing to revert. If none of the small
   dictionary's candidates work, report the same "secret material not
   independently discoverable" conclusion as before — this does not become
   an unbounded brute force under a different name.

#### Changelog

- 2026-08-05: Added — closes a gap where role/permission self-escalation via a
  legitimate, schema-valid assignment endpoint was not covered by generic
  mass-assignment or BOLA/IDOR skills.
- 2026-08-13: Narrowed the impersonation-header "never guess the secret" rule
  to permit a small, code-defined dictionary check (see step 5) — explicit
  platform-operator decision, not a default the skill grants itself.
- 2026-08-05: Extended after a live, authorized re-validation against a real
  target where the captured identity turned out to be below the technique's
  assumed starting privilege — added the "insufficient starting privilege"
  first-class outcome, the auth-order probe on the mutation endpoint, and the
  impersonation/assume-identity sub-technique (including public secret/config
  recon as a bounded, non-guessing check).
