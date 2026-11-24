---
skill_id: skill.family.reporting
name: Qualidade de Evidência & Relatório
version: 1.1.0
category: reporting
family_id: reporting
phase_ids:
- P21
- P22
status: approved
supported_target_types:
- url
- subdomain
- domain
risk_level: medium
noise_level: low
requires_authorization: true
required_tools:
- evidence-adjudicator
optional_tools:
- report-snapshot-builder
fallback_tools:
- report-snapshot-builder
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
- skill.reporting.evidence_quality
- skill.technical_report
aliases:
- report
- evidence quality
- relatório
source_report_ids: []
changelog:
- version: 1.0.0
  date: '2026-11-24'
  change: Unificação na família canônica reporting (skill.family.*), derivada de test_families.py
  requires_human_review: false
---
# Objective

Qualidade de Evidência & Relatório — Todo finding adjudicado contra seu contrato de evidência; relatório reproduzível.

Família canônica `reporting` (registro: `backend/app/services/test_families.py`).
IDs legados que creditam esta família: `skill.reporting.evidence_quality`, `skill.technical_report`.

# When To Use

- Fase(s) primária(s): P21, P22
- Fases relacionadas: P21, P22
- Gatilhos/aliases: report, evidence quality, relatório

# Preconditions

- Superfície correspondente descoberta nas fases de recon (P01–P09)
- Autorização de teste ativo conforme `safety_rules`
- Ferramentas da família disponíveis no runner: `evidence-adjudicator`

# Execution Strategy

1. Executar as ferramentas da família contra a superfície descoberta e coletar evidência.

# Tool Mapping

| Tool | Purpose | When |
|------|---------|------|
| evidence-adjudicator | adjudicação por finding | stage 1 |

# Payload Candidates

- Ver técnicas manuais acima; probes ativos usam payloads do pack operacional.

# Expected Evidence

| Evidence Type | Description | Required |
|--------------|-------------|---------|
- strong: finding com evidence pack completo adjudicado
- weak: finding sem request/response

Política de evidência: reporting: sem evidência = não entra no relatório como confirmado

# Validation Logic

- **Sinal de confirmação**: Todo finding adjudicado contra seu contrato de evidência; relatório reproduzível.
- **Método seguro**: Adjudicação evidence-bound: confirmado só com prova independente.
- **Ferramentas de confirmação**: `evidence-adjudicator`

Status: `validated` somente com o sinal forte; evidência fraca = `candidate`;
ausência de superfície = `not_applicable` (nunca silêncio).

# Retry Strategy

- Tentativa 1: ferramenta primária da família
- Tentativa 2: fallback com encoding/payload alternativo (ver pack operacional)

# Post-Execution Updates

```json
{
  "cross_phase_memory.reporting": ["<achados da família>"],
  "phase_ledger.<fase>.status": "completed|partial|blocked",
  "family": "reporting"
}
```

# Changelog

### 1.1.0
- Consolidado o conteúdo detalhado das skills legadas (skill.reporting.evidence_quality, skill.technical_report) nesta família.

### 1.0.0
- Source: unificação de nomenclatura (skill.family.*) — registro canônico de famílias
- Approved by: platform
- Approved at: 2026-11-24T00:00:00Z

## Técnicas Detalhadas (Consolidado das Skills Legadas)

### skill.reporting.evidence_quality — Evidence Quality Assessment and Report Generation

> Fonte: `skills/reporting/evidence_quality.md` (superseded_by skill.family.reporting)

### Objective

#### Changelog

##### 1.0.0
- Initial version created for the offensive operator skill library.

Assess the quality of collected evidence across all executed phases (P01–P22) and generate the final offensive campaign narrative. The report covers: phases executed, skills used per phase, MCP tool executions, evidence strength per finding, hypotheses lifecycle, validated attack chains, and executive risk summary. This skill does NOT generate imaginary findings — it compiles and validates only what was observed.

### When To Use

Select this skill when:
- `pentest_phase_index` is at P22 (final reporting phase)
- All active phases have status `completed|partial|failed|skipped` in `phase_ledger`
- `vulnerabilidades_encontradas` has been populated by vulnerability phases
- Phase P22 is the current `current_pentest_phase_id`

### Preconditions

- `phase_ledger` contains records for all attempted phases
- `attack_paths` contains any confirmed attack chains
- `active_hypotheses` have been resolved (validated/discarded/inconclusive)
- Executive summary template available

### Offensive Reasoning

- O que essa descoberta pode permitir? It separates validated offensive progress from weak or inconclusive signals.
- Isso pode gerar pivo? It can identify which attack paths are sufficiently evidenced for authorized follow-up.
- Isso pode expor credenciais? No; it reviews evidence quality and redacts sensitive values when needed.
- Isso pode aumentar superficie? No; it reports coverage and gaps.
- Isso pode virar attack path? It can promote an evidenced chain candidate into the report, but does not execute it.

### Execution Strategy

1. Read every phase ledger entry and verify status, MCP execution IDs and evidence IDs.
2. Score evidence strength for each phase and finding.
3. Separate validated, inconclusive and blocked outcomes.
4. Produce coverage gaps and next authorized objectives.

### Tool Mapping

- manual_review: audit-only review of ledger, evidence and false-positive controls.

### Evidence Quality Model

Evidence strength levels used throughout the report:

| Level | Definition | Example |
|-------|-----------|---------|
| `conclusive` | Independently reproducible, multiple confirmations | SQLi with DB dump proof + screenshot |
| `strong` | Single reproduction with tool output artifact | XSS with alert() proof-of-concept URL |
| `medium` | Tool output without manual verification | Port scan result with banner |
| `weak` | Inference or circumstantial signal | Server header reveals version |
| `none` | Tool ran but no finding produced | Phase completed, 0 vulnerabilities |

Minimum evidence for reporting:
- Critical/High findings: `strong` or `conclusive`
- Medium findings: `medium` or above
- Low findings: `weak` or above
- Informational: any evidence type accepted

### Report Structure

The report generated by this skill follows this structure:

#### Section 1: Campaign Overview
- Target, authorization scope, scan mode
- Campaign stage reached
- Noise profile used
- Total phases executed vs. planned
- Execution timeline (start → end)

#### Section 2: Phase Execution Journal (P01–P22)
For each phase:
- Phase ID + name
- Status: completed/partial/failed/skipped
- Skills invoked
- Tools executed via MCP
- Evidence collected (count + strength)
- Time taken
- Exit criteria met/not met
- Skip reason (if skipped)

#### Section 3: Asset Inventory
- Subdomains discovered (P01)
- Live hosts and open ports (P02)
- HTTP/HTTPS endpoints (P02–P03)
- Technologies fingerprinted
- Admin panels found

#### Section 4: Vulnerability Findings
For each finding:
- Vulnerability class + CVE if applicable
- Severity (Critical/High/Medium/Low/Informational)
- Phase where found
- Skill that discovered it
- Tool used + MCP execution ID
- Evidence strength
- Affected endpoint
- Reproduction steps
- Recommended remediation

#### Section 5: Attack Chain Analysis
For each validated chain:
- Chain name + description
- Phases involved
- Confidence score
- CVSS estimate
- Step-by-step path
- Evidence IDs supporting each step
- Business impact

#### Section 6: Hypothesis Lifecycle
For each hypothesis:
- Hypothesis statement
- Created by (skill/signal)
- Test phases
- Final status: validated/discarded/inconclusive
- Evidence that resolved it

#### Section 7: Risk Rating
- Overall EASM risk score
- Distribution by severity
- Most critical asset
- Most critical attack path
- Comparison with industry baseline (if available)

#### Section 8: Recommendations
- Critical (fix immediately): list
- High (fix within 30 days): list
- Medium (fix within 90 days): list
- Structural recommendations (architecture/process)

### Evidence Validation Rules

Before including a finding in the report:

1. **Reproducibility check**: Was the finding confirmed by at least 1 tool execution? (evidence_strength ≥ weak)
2. **False positive control**: Was a negative control attempted? (e.g., different parameter, baseline request)
3. **Phase traceability**: Is there a `phase_ledger` entry with `evidence_ids` linking to this finding?
4. **Skill attribution**: Is there a `skill_id` associated with the finding?
5. **MCP traceability**: Is there an `mcp_request_id` for the tool execution that found it?

Findings that fail these checks are marked `unverified` and listed separately with a note.

### Evidence Strength Scoring

Calculate per-finding evidence strength:

```python
def score_evidence_strength(finding: dict) -> str:
    score = 0
    if finding.get("tool_output_artifact"):     score += 2
    if finding.get("oob_callback_confirmed"):   score += 3
    if finding.get("manual_verification"):      score += 2
    if finding.get("reproduction_count", 0) > 1: score += 1
    if finding.get("negative_control"):         score += 1
    
    if score >= 6: return "conclusive"
    if score >= 4: return "strong"
    if score >= 2: return "medium"
    if score >= 1: return "weak"
    return "none"
```

### MCP Execution Requirements

No MCP tool execution required for this skill — it operates on existing state data.

```json
{
  "mcp_request_id": null,
  "phase_id": "P22",
  "skill_id": "skill.reporting.evidence_quality",
  "tool_name": null,
  "note": "Report generation is a state aggregation operation — no Kali tool required"
}
```

### Expected Evidence (Input from Previous Phases)

| Evidence Type | Source Phase | Required |
|--------------|-------------|---------|
| `phase_ledger_complete` | All phases | Yes |
| `findings_validated` | P12-P21 | Yes |
| `attack_paths_documented` | P12-P21 | Yes |
| `hypotheses_resolved` | All phases | Recommended |
| `asset_inventory` | P01-P03 | Yes |
| `mcp_execution_log` | All phases | Recommended |

### Validation Logic

**SUCCESS**: Report generated with at least 1 finding documented, phase ledger covers all attempted phases

**PARTIAL**: Report generated but some phases have no evidence — documented as `skipped` with reason

**FAILURE**: phase_ledger is empty or corrupt, no findings exist after all phases

### Quality Gate Rules

The following findings are BLOCKED from appearing in the final report:

1. Findings with `evidence_strength: none` — cannot report unconfirmed findings
2. Findings without a `phase_id` — must be traceable to a phase
3. Findings without a `skill_id` — must be attributed to a skill
4. Findings generated by LLM inference alone (no tool execution) — must have tool artifact

### Post-Execution Updates

```json
{
  "executive_summary": "<LLM-generated narrative>",
  "agent_validation": {"evidence_quality_score": 0.0, "phases_with_evidence": 0, "total_phases": 22},
  "phase_ledger.P22.status": "completed",
  "phase_ledger.P22.evidence_ids": ["<report_artifact_id>"],
  "objective_met": true,
  "termination_reason": "phase_P22_reporting_complete",
  "pentest_phase_index": 22
}
```

### skill.technical_report — Technical Campaign Report

> Fonte: `skills/reporting/technical_report.md` (superseded_by skill.family.reporting)

### Objective

Build a campaign report from phase ledger, evidence, hypotheses, attack paths and operational failures.

### When To Use

Use at P22 after prior phases are completed, partial, blocked or explicitly skipped.

### Preconditions

- Phase ledger exists.
- Evidence index exists, even if empty phases are blocked.

### Offensive Reasoning

- O que essa descoberta pode permitir? It explains offensive coverage and limitations.
- Isso pode gerar pivo? It can identify next authorized steps.
- Isso pode expor credenciais? No.
- Isso pode aumentar superficie? No.
- Isso pode virar attack path? It reports attack paths, it does not create them.

### Execution Strategy

1. Read phase ledger.
2. Summarize MCP executions and evidence by phase.
3. Separate validated findings from inconclusive hypotheses.
4. Report blocked phases and coverage gaps.

### Tool Mapping

- report-builder: compile campaign narrative from structured state.

### Payload Candidates

No payloads are executed.

### MCP Execution Requirements

Create an MCP execution contract for `report-builder` to keep report generation auditable.

### Expected Evidence

- Phase ledger.
- Evidence index.
- MCP execution index.

### Validation Logic

Report is complete only if it includes phases, skills, MCP executions, evidence, hypotheses and attack paths.

### Retry Strategy

Refresh ledger and evidence inputs, then regenerate.

### Chaining Opportunities

Report next authorized attack path candidates.

### False Positive Controls

- Do not promote inconclusive hypotheses to validated findings.
- Preserve evidence strength labels.

### Post-Execution Updates

Persist report artifact, phase_ledger reference and campaign summary.

#### Changelog

##### 1.0.0
- Initial version created for campaign narrative reporting.
