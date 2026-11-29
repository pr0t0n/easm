"""evidence_gate.py — Two-stage finding validation + business impact scoring.

Implementa dois pontos do usuário em um único serviço:

PONTO #4 — Evidence gate (candidate → confirmed):
  Estágio 1 — Detection: qualquer ferramenta pode gerar finding
    → status: "candidate" (não entra no relatório final)
  Estágio 2 — Verification: reprodução independente obrigatória
    → Compara resposta baseline vs response exploited
    → Confirma que não é WAF block genérico
    → status: "confirmed" com evidence pair (request/response)
  Apenas "confirmed" conta para severidade e CVSS no relatório.

PONTO #5 — Business impact scoring (contexto de endpoint, não só CVSS):
  SQLi em /api/admin/users → crítico (acesso a todos os usuários)
  SQLi em /api/search/products → médio (read-only, dados públicos)
  XSS em /admin → médio (precisa acesso admin)
  XSS em /contact → alto (afeta qualquer visitante)
  Port 22 com senha padrão → crítico; com chave → info

Integrado em findings_extractor.py para marcar cada finding corretamente
antes de persisti-lo no banco.
"""

from __future__ import annotations

import re
from typing import Any

# ── Ferramentas que produzem findings diretamente confirmados ──────────────────
# Essas ferramentas têm baixíssima taxa de FP porque testam a condição
# de forma determinística (ex: SQLmap confirma injeção com payload real).
# Kept for API compatibility only. A tool name is never evidence by itself;
# confirmation is performed by the family-specific evidence contract.
CONFIRMED_TOOLS: set[str] = set()

# Ferramentas que produzem hipóteses (precisam de verificação)
HYPOTHESIS_TOOLS = {
    "nmap-vulscan",     # lookup de versão sem exploração real
    "tech_correlator",  # CVE por versão detectada — não testou de fato
    "shodan-cli",       # informação passiva
    "theHarvester",     # OSINT
    "h8mail",           # breach check
}

# ── Padrões de endpoint de alto impacto de negócio ────────────────────────────
# (path_pattern, multiplier, reason)
# multiplier > 1.0 → aumenta risk_score; < 1.0 → diminui
HIGH_IMPACT_PATHS: list[tuple[str, float, str]] = [
    # Admin / gestão
    (r"/admin",                     1.5, "painel administrativo exposto"),
    (r"/manager",                   1.4, "interface de gerenciamento"),
    (r"/api/admin",                 1.5, "API de administração"),
    (r"/dashboard",                 1.3, "dashboard de gestão"),

    # Dados de usuário / PII
    (r"/api/users?(/\d+)?",         1.5, "endpoint de dados de usuários"),
    (r"/api/accounts?",             1.5, "endpoint de contas"),
    (r"/api/customers?",            1.5, "dados de clientes"),
    (r"/api/profile",               1.3, "dados de perfil"),

    # Dados financeiros
    (r"/api/payment",               1.8, "processamento de pagamento"),
    (r"/api/invoice",               1.7, "faturas e cobrança"),
    (r"/api/billing",               1.7, "dados de cobrança"),
    (r"/api/orders?",               1.5, "pedidos e transações"),
    (r"/api/wallet",                1.8, "carteira digital"),
    (r"/pix",                       1.8, "transações Pix"),

    # Autenticação
    (r"/login",                     1.4, "endpoint de autenticação"),
    (r"/auth",                      1.4, "serviço de autenticação"),
    (r"/oauth",                     1.3, "fluxo OAuth"),
    (r"/api/token",                 1.4, "endpoint de token"),

    # Cloud / infraestrutura
    (r"\.env",                      1.6, "arquivo de variáveis de ambiente"),
    (r"\.git",                      1.5, "repositório git exposto"),
    (r"/actuator",                  1.5, "Spring Actuator exposto"),
    (r"/api/internal",              1.4, "API interna exposta"),
    (r"/internal",                  1.4, "recurso interno exposto"),

    # Endpoints de baixo impacto (reduz score)
    (r"/api/search",                0.7, "busca pública"),
    (r"/api/products?(/\d+)?",      0.7, "catálogo de produtos"),
    (r"/api/public",                0.6, "API pública"),
    (r"/static",                    0.5, "recurso estático"),
    (r"/assets?",                   0.5, "asset estático"),
    (r"/favicon",                   0.3, "favicon"),
    (r"/robots\.txt",               0.4, "robots.txt"),
    (r"/sitemap",                   0.4, "sitemap"),
]

# ── Regras de context-aware severity ─────────────────────────────────────────
# Alguns tipos de finding têm severidade que depende do contexto do endpoint.
# (vuln_type_keyword, high_impact_context, adjusted_severity)
CONTEXT_SEVERITY_RULES: list[tuple[str, str, str]] = [
    # XSS: em endpoint admin = médio (requer acesso prévio); em formulário público = alto
    ("xss",         r"/admin",              "medium"),
    ("xss",         r"/contact|/feedback|/search|/comment", "high"),

    # SQLi: em endpoint de busca pública → médio; em admin/users → crítico
    ("sql injection",  r"/admin|/users|/accounts", "critical"),
    ("sql injection",  r"/search|/products|/catalog",  "medium"),

    # SSRF: em endpoints internos → crítico; em serviços externos → alto
    ("ssrf",        r"/internal|/admin|/api/internal", "critical"),

    # Open redirect: impacto depende de ser endpoint de autenticação
    ("open redirect", r"/login|/auth|/oauth", "high"),
    ("open redirect", r"/search|/products",   "low"),
]


# ── P0: prova de impacto obrigatória ─────────────────────────────────────────
# Probes dedicados que EXECUTAM o exploit e só declaram "confirmed" com
# evidência objetiva. O gate honra o status declarado por eles — mas só se a
# evidência demonstrar IMPACTO (dado, token, identidade, estado, execução),
# nunca "status 200" isolado.
PROOF_PROBES = {
    "sqli_deep_probe",
    "jwt_depth_probe",
    "nosql_probe",
    "win_conditions_probe",
    "state_machine_probe",
    "attack_chain_synthesis",
    "bola_probe",
    "xss_verification_probe",
    "dom_xss_probe",
}

_IMPACT_PROOF_RE = re.compile(
    r"(?i)(emitiu token|token válido|autenticou como|role\s*[=:]\s*'?admin|isadmin|"
    r"linha da conta|foi lida|hash da senha|schema extraído|\d+ tabelas|registros|"
    r"leitura cruzada|objeto alheio|conteúdo distinto|"
    r"pedido fechado|orderconfirmation|total\s*=\s*-?\d|quantidade negativa|"
    r"disparou alert|execução comprovada|oob callback|"
    r"forjado aceito|replay aceito|transição impossível|race condition|"
    r"elo a elo|dados de admin|extração demonstrada|win condition)"
)


def has_impact_proof(finding: dict[str, Any]) -> bool:
    """A evidência demonstra IMPACTO objetivo (dado/token/identidade/estado/
    execução), ou só cita status/reflexão? High/critical sem impacto não sai
    de candidate."""
    details = dict(finding.get("details") or {})
    text = " ".join([
        str(details.get("evidence") or ""),
        str(finding.get("title") or ""),
    ])
    return bool(_IMPACT_PROOF_RE.search(text))


def get_verification_status(tool_name: str, finding: dict[str, Any]) -> str:
    """Determina status de verificação inicial de um finding.

    Returns:
        "confirmed"  — tool prova a condição diretamente
        "candidate"  — precisa de verificação secundária
        "hypothesis" — informação passiva / correlação de versão
    """
    tool = str(tool_name or "").strip().lower()
    title = str(finding.get("title") or "").lower()
    details = dict(finding.get("details") or {})

    # A dedicated validator may carry an explicit, mechanically checked
    # decision. Scanner/parser identity alone never confirms a finding.
    if details.get("validation_contract_satisfied") is True and details.get("false_positive_controls_passed") is True:
        return "confirmed"

    # Ferramentas de hipótese
    if tool in HYPOTHESIS_TOOLS:
        return "hypothesis"

    # Findings de CVE por versão (sem teste real) → hipótese
    step = str(details.get("step") or "")
    if step in ("tech_correlator", "cross_target_propagator"):
        return "hypothesis"

    # A 401/403 -> validation response transition proves that the request
    # reached a different layer, not that an unauthorized protected action
    # succeeded. Auth bypass therefore remains candidate until a dedicated
    # validator supplies a proof pack. SSRF is confirmed only by its OOB
    # callback result.
    if tool == "adaptive_probe":
        return str(details.get("verification_status") or "candidate")

    # app_pentest's own vuln checks (_check_sqli, _check_xss, ...) already do
    # real behavioral verification before calling something CONFIRMED -- e.g.
    # sql_injection is only CONFIRMED when a login-bypass payload actually
    # authenticated (auth["sqli_bypass"]) or an injected quote produced a SQL
    # error absent from the baseline response, never from a signature match.
    # Falling through to the generic "candidate" default here discarded that
    # verification and permanently capped every app_pentest finding at
    # "candidate" (then further downgraded to "inconclusive" downstream by
    # the grounding gate, since app_pentest never has a raw_stdout to ground
    # against) regardless of how solid its own evidence was. Confirmed live
    # on scan #41: a real SQLi admin-login bypass (proven by Juice Shop's own
    # score-board registering the "Login Admin" challenge as solved) was
    # persisted as "inconclusive", starving any downstream logic gated on
    # verification_status=="confirmed" of a proven, reusable exploit.
    if tool == "app_pentest":
        return str(details.get("verification_status") or "candidate")

    # Nuclei matchers are detections; family validators decide confirmation.
    if tool.startswith("nuclei"):
        return "candidate"

    # nmap-vulscan: lookup de versão → hipótese
    if "nmap-vulscan" in tool or "vulscan" in tool:
        return "hypothesis"

    # WAF detections: curl-headers, shcheck → candidate (pode ser false positive)
    if tool in ("curl-headers", "shcheck", "wafw00f"):
        return "candidate"

    # Probes dedicados de prova: honra o status declarado, mas high/critical
    # exige prova de IMPACTO na evidência — sem impacto, demote para candidate
    # (P0: prova de impacto obrigatória).
    if tool in PROOF_PROBES:
        claimed = str(details.get("verification_status") or "candidate")
        if claimed == "confirmed":
            severity = str(finding.get("severity") or "").lower()
            if severity in ("high", "critical") and not has_impact_proof(finding):
                return "candidate"
        return claimed

    # Default: candidate (precisa verificação)
    return "candidate"


def compute_business_impact_score(
    base_risk_score: float,
    finding: dict[str, Any],
    url: str | None = None,
) -> tuple[int, str]:
    """Ajusta risk_score com base no contexto de endpoint.

    Returns:
        (adjusted_score: int, impact_reason: str)

    O score base (1-10) é multiplicado por fatores de contexto derivados
    do path do endpoint, não apenas do CVSS do CVE.
    """
    title = str(finding.get("title") or "").lower()
    details = dict(finding.get("details") or {})

    # Resolve URL: do finding, do details, ou do parâmetro
    finding_url = str(
        url
        or finding.get("url")
        or details.get("url")
        or details.get("matched-at")
        or details.get("asset")
        or ""
    ).lower()

    multiplier = 1.0
    reasons: list[str] = []

    # Aplica regras de path
    for pattern, factor, reason in HIGH_IMPACT_PATHS:
        if re.search(pattern, finding_url, re.IGNORECASE):
            multiplier *= factor
            if factor > 1.0:
                reasons.append(f"+impacto ({reason})")
            else:
                reasons.append(f"-impacto ({reason})")

    # Aplica regras de context-aware severity
    # (não muda o score, mas sugere severity ajustada — chamador pode usar)
    for vuln_kw, path_pattern, _ in CONTEXT_SEVERITY_RULES:
        if vuln_kw in title and re.search(path_pattern, finding_url, re.IGNORECASE):
            # Apenas marca; o chamador pode usar _context_severity se quiser
            break

    # Cap: score entre 1 e 10
    adjusted = round(max(1.0, min(10.0, float(base_risk_score) * multiplier)))
    reason_str = "; ".join(reasons) if reasons else "padrão"

    return int(adjusted), reason_str


def get_context_severity(title: str, url: str | None) -> str | None:
    """Retorna severity ajustada por contexto, ou None se não há regra aplicável."""
    title_lower = title.lower()
    url_lower = (url or "").lower()

    for vuln_kw, path_pattern, adjusted_sev in CONTEXT_SEVERITY_RULES:
        if vuln_kw in title_lower and re.search(path_pattern, url_lower, re.IGNORECASE):
            return adjusted_sev

    return None


def enrich_finding_with_gate(
    finding: dict[str, Any],
    tool_name: str,
    url: str | None = None,
) -> dict[str, Any]:
    """Aplica evidence gate e business impact scoring a um finding dict.

    Chamado em findings_extractor.py antes de persistir o Finding no banco.
    Modifica o dict in-place e retorna-o.
    """
    # 1. Evidence gate: verification_status
    v_status = get_verification_status(tool_name, finding)
    details = dict(finding.get("details") or {})
    details["verification_status"] = v_status
    details["verified_by"] = tool_name

    # Para hypothesis/candidate: marca que precisa de verificação
    if v_status in ("hypothesis", "candidate"):
        details["needs_verification"] = True
        details["verification_note"] = (
            "Finding candidato — requer reprodução independente antes de confirmar. "
            "Pode ser falso positivo de WAF, rate-limit ou correlação de versão."
        )

    # 2. Business impact scoring: ajusta risk_score por contexto
    base_score = float(finding.get("risk_score") or 5.0)
    adjusted_score, impact_reason = compute_business_impact_score(base_score, finding, url=url)
    details["impact_reason"] = impact_reason
    details["base_risk_score"] = base_score
    details["adjusted_risk_score"] = adjusted_score

    # Só aplica o score ajustado se for diferente do base (não degrada confirmed tools)
    if v_status == "confirmed" and adjusted_score != int(base_score):
        finding["risk_score"] = adjusted_score
        details["score_adjustment"] = f"{base_score} → {adjusted_score} ({impact_reason})"

    # 3. Context severity override
    title = str(finding.get("title") or "")
    ctx_sev = get_context_severity(title, url or str(details.get("asset") or ""))
    if ctx_sev and v_status == "confirmed":
        original_sev = finding.get("severity")
        finding["severity"] = ctx_sev
        details["original_severity"] = original_sev
        details["severity_context_override"] = f"{original_sev} → {ctx_sev} (por contexto de endpoint)"

    # P3 (orquestrador, shadow): probabilidade de FP na criação — só registrada
    # (jev_decisions, stage=creation); quando calibrada, vira gate de hipótese.
    try:
        from app.services.decision_port import decide as _jev_decide
        _fp = _jev_decide(
            question_id="fp_likelihood",
            kind="score",
            question="Rate 1-10 how likely this finding is a false positive given title, tool, and evidence.",
            state={
                "title": title[:200],
                "tool": str(tool_name or ""),
                "severity": str(finding.get("severity") or ""),
                "evidence": str(details.get("evidence") or "")[:300],
            },
            scale_max=10,
            context={"stage": "creation", "tool": str(tool_name or "")},
        )
        details["fp_likelihood_shadow"] = {
            "value": _fp.get("value"),
            "probability": _fp.get("probability"),
            "source": _fp.get("source"),
        }
    except Exception:
        pass

    try:
        from app.services.finding_quality_gate import adjudicate_finding
        v_status, adjusted_sev, details = adjudicate_finding(
            title=str(finding.get("title") or ""),
            severity=str(finding.get("severity") or "info"),
            tool=tool_name,
            details=details,
            target=str(details.get("asset") or finding.get("target") or ""),
            url=url,
        )
        details["verification_status"] = v_status
        finding["verification_status"] = v_status
        finding["severity"] = adjusted_sev
    except Exception:
        pass

    finding["details"] = details
    return finding


# ── Grounding gate: "confirmed" must be traceable to real captured output ──────
# Ported from an audit of PentestGPT (github.com/GreyDGL/PentestGPT), whose
# Executor loop rejects any claimed result that isn't an exact substring of a
# real tool receipt. Our `details["evidence"]` is a synthesized description,
# not a verbatim quote (unlike PentestGPT's), so a literal substring match
# would false-positive on almost every finding. Instead this checks that at
# least one factual identity anchor of the finding (matched URL, CVE id) that
# the extractor claims actually appears somewhere in what the tool really
# printed — catching the case a parsing/correlation bug asserts a "confirmed"
# hit for a URL/CVE the tool never actually touched.
def _normalize_for_grounding(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\r\n", "\n")).strip().lower()


def validate_finding_grounding(
    anchors: list[str | None],
    raw_output: str | None,
) -> dict[str, Any]:
    """Check that at least one identity anchor is present in the tool's raw output.

    Missing raw output is never a successful grounding decision.
    """
    usable_anchors = [a for a in anchors if a and len(a) >= 4]
    if not usable_anchors:
        return {"checked": False, "grounded": False, "reason": "no_usable_anchor"}
    if not raw_output:
        return {"checked": True, "grounded": False, "reason": "raw_output_missing"}

    haystack = _normalize_for_grounding(raw_output)
    for anchor in usable_anchors:
        if _normalize_for_grounding(anchor) in haystack:
            return {"checked": True, "grounded": True, "reason": "anchor_matched"}

    return {
        "checked": True,
        "grounded": False,
        "reason": f"none_of_{len(usable_anchors)}_anchors_found_in_raw_output",
    }
