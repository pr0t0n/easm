"""goals.py — stack híbrida de goals do grafo de exploração.

Dois tipos, ambos auditáveis e com aceitação mecânica (nunca "o LLM acha"):

1. **Invariantes** (``source="invariant"``): verdades do scan inteiro, semeadas
   no início — ex.: ≥80% dos endpoints cobertos por intents; 100% dos findings
   confirmados com evidência em papel ``proof``.
2. **Família** (``source="family"``): materializados por regra mecânica a
   partir da superfície observada (endpoints/parâmetros). GET parametrizado e
   forms → sqli/xss; /api → bola_bfla/idor; endpoints de auth →
   auth_bypass/user_enum/jwt_oauth; XML → xxe; etc. Trazem ``win_conditions``
   do playbook do skill book — o que separa "probei" de "provei".

``evaluate_goal_acceptance`` é quantitativo: mede contra o grafo (intents,
facts, findings, evidência) e ``prove_goal`` só fecha o goal se a métrica
atingir o threshold — com ``evidence_ref`` apontando a prova.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from app.models.models import (
    EXPLORATION_GOAL_SOURCES,
    Finding,
    OffensiveEndpoint,
    OffensiveParameter,
    ScanFact,
    ScanGoal,
    ScanIntent,
    ScanJob,
)

logger = logging.getLogger(__name__)

INVARIANT_COVERAGE_THRESHOLD = 80
INVARIANT_EVIDENCE_THRESHOLD = 100

# Refutação de família exige profundidade (pentester de verdade não declara
# "não vulnerável" após 1 probe): ≥N mecanismos/ferramentas distintas
# executadas sem sinal, com ≥M facts observados. Fechar antes disso = raso.
FAMILY_REFUTE_MIN_MECHANISMS = 3
FAMILY_REFUTE_MIN_FACTS = 3

# Regra mecânica superfície → famílias (não é instrução de teste — só ligação).
_AUTH_HINTS = ("login", "signin", "sign-in", "auth", "session", "token", "oauth", "jwt", "password", "register", "signup")
_API_HINTS = ("/api", "/rest", "/graphql", "/v1/", "/v2/")
_XML_HINTS = ("xml", "soap", "upload")
_ADMIN_HINTS = ("admin", "dashboard", "manage", "internal")


def seed_invariant_goals(db, job) -> list[ScanGoal]:
    """Semeia os invariantes do scan (idempotente por texto+scope)."""
    existing = {
        (g.source, g.vuln_class, str((g.acceptance or {}).get("type")))
        for g in db.query(ScanGoal).filter(ScanGoal.scan_job_id == int(job.id)).all()
    }
    created: list[ScanGoal] = []
    seeds = [
        {
            "text": "Cobrir com intents ≥80% dos endpoints observados",
            "vuln_class": None,
            "acceptance": {"type": "coverage_pct", "threshold": INVARIANT_COVERAGE_THRESHOLD, "scope": "endpoints"},
        },
        {
            "text": "Todo finding confirmado com evidência em papel proof",
            "vuln_class": None,
            "acceptance": {"type": "evidence_binding_pct", "threshold": INVARIANT_EVIDENCE_THRESHOLD, "scope": "confirmed_findings"},
        },
    ]
    for seed in seeds:
        key = ("invariant", seed["vuln_class"], str(seed["acceptance"]["type"]))
        if key in existing:
            continue
        goal = ScanGoal(
            scan_job_id=int(job.id),
            text=seed["text"],
            vuln_class=seed["vuln_class"],
            acceptance=seed["acceptance"],
            status="open",
            source="invariant",
        )
        db.add(goal)
        db.flush()
        created.append(goal)
    return created


def seed_session_goal(db, job) -> list[ScanGoal]:
    """Goal de habilitação: estabelecer identidade descartável autenticada.

    Só nasce quando a superfície mostra registro/login (heurística mecânica) —
    alvo sem auth não ganha goal impossível. Fecha quando o material de
    sessão existe no state_data (aceitação mecânica, não declaração).
    """
    from app.services.exploration.session import registration_surface_exists

    existing = {
        str((g.acceptance or {}).get("type"))
        for g in db.query(ScanGoal).filter(ScanGoal.scan_job_id == int(job.id)).all()
    }
    if "session_established" in existing:
        return []
    if not registration_surface_exists(db, int(job.id)):
        return []
    goal = ScanGoal(
        scan_job_id=int(job.id),
        text="Estabelecer identidade descartável (self-register) e sessão autenticada — habilita IDOR/BOLA/privesc/business logic",
        vuln_class=None,
        acceptance={"type": "session_established"},
        status="open",
        source="invariant",
    )
    db.add(goal)
    db.flush()
    return [goal]


def _families_from_findings(findings: list[Finding]) -> dict[str, dict[str, Any]]:
    """Deriva famílias a partir dos findings já observados (o 'cheiro').

    Reusa ``classify_family`` — a mesma regra que classifica findings no resto
    do backend — para que um achado como "IIS 7.5 FastCGI RCE" vire um family
    goal de ``rce`` e dispare cobertura determinística, mesmo sem LLM forte.
    """
    from app.services.vuln_family import FAMILY_LABELS, classify_family

    matches: dict[str, dict[str, Any]] = {}
    for finding in findings:
        details = dict(finding.details or {})
        family = classify_family(
            title=str(finding.title or ""),
            tool=str(finding.tool or ""),
            owasp=str(details.get("owasp_category") or details.get("owasp") or ""),
            cve=str(details.get("cve_id") or details.get("cve") or ""),
            learning_family=str(details.get("vuln_family") or details.get("learning_family") or ""),
        )
        if not family or family == "outros" or family not in FAMILY_LABELS:
            continue
        url = str(details.get("url") or details.get("endpoint") or "")[:400]
        bucket = matches.setdefault(family, {"urls": [], "reasons": set()})
        if url and len(bucket["urls"]) < 10 and url not in bucket["urls"]:
            bucket["urls"].append(url)
        bucket["reasons"].add(f"finding observado: {str(finding.title or '')[:80]}")
    return matches


def _families_from_control_facts(db, scan_job_id: int) -> dict[str, dict[str, Any]]:
    """Facts de controle (``[controle] waf/block_or_filter``) materializam o
    goal de ``waf_bypass``: controle observado no fio é alvo legítimo de
    medição de defesa — a família mapeia até onde o filtro vai e prova bypass.
    """
    matches: dict[str, dict[str, Any]] = {}
    facts = (
        db.query(ScanFact)
        .filter(ScanFact.scan_job_id == int(scan_job_id))
        .all()
    )
    for fact in facts:
        summary = str(fact.summary or "")
        if not summary.startswith("[controle]"):
            continue
        control = summary.split(":", 1)[0].replace("[controle]", "").strip().lower()
        if control not in {"waf", "block_or_filter"}:
            continue
        bucket = matches.setdefault("waf_bypass", {"urls": [], "reasons": set()})
        bucket["reasons"].add(f"controle observado: {summary[:100]}")
        url = ""
        if getattr(fact, "intent_id", None):
            intent = db.query(ScanIntent).filter(ScanIntent.id == int(fact.intent_id)).first()
            if intent is not None:
                url = str(dict(intent.surface or {}).get("url") or "")[:400]
        if url and len(bucket["urls"]) < 10 and url not in bucket["urls"]:
            bucket["urls"].append(url)
    return matches


def _families_for_surface(endpoints: list[OffensiveEndpoint], params_by_endpoint: dict[int, list[OffensiveParameter]]) -> dict[str, dict[str, Any]]:
    """Regra mecânica superfície → famílias, com as evidências (urls) usadas."""
    matches: dict[str, dict[str, Any]] = {}

    def _add(family: str, url: str, why: str) -> None:
        bucket = matches.setdefault(family, {"urls": [], "reasons": set()})
        if len(bucket["urls"]) < 10 and url not in bucket["urls"]:
            bucket["urls"].append(url)
        bucket["reasons"].add(why)

    for ep in endpoints:
        url = str(ep.normalized_url or ep.url or "").lower()
        method = str(ep.method or "GET").upper()
        params = params_by_endpoint.get(int(ep.id), [])
        has_params = bool(params) or "?" in str(ep.url or "")
        if has_params:
            _add("sqli", url, "endpoint parametrizado")
            _add("xss", url, "endpoint parametrizado")
            _add("nosql_injection", url, "endpoint parametrizado")
        if any(hint in url for hint in _API_HINTS):
            _add("bola_bfla", url, "endpoint de API")
            _add("idor", url, "endpoint de API com possível referência a objeto")
        if any(hint in url for hint in _AUTH_HINTS):
            _add("auth_bypass", url, "endpoint de autenticação")
            _add("user_enum", url, "endpoint de autenticação/registro")
            _add("jwt_oauth", url, "endpoint de token/sessão")
        if any(hint in url for hint in _XML_HINTS) or "xml" in str(ep.content_type or "").lower():
            _add("xxe", url, "superfície XML/upload")
        if any(hint in url for hint in _ADMIN_HINTS):
            _add("broken_access_control", url, "superfície administrativa")
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            _add("csrf", url, "endpoint mutante")
        # Superfície pós-login (descoberta pelo recon autenticado): referências
        # a objetos do próprio usuário = território clássico de IDOR/BOLA.
        tags = {str(t).lower() for t in (getattr(ep, "tags", None) or [])}
        if "authenticated" in tags:
            _add("idor", url, "superfície autenticada (objetos do próprio usuário)")
            _add("bola_bfla", url, "superfície autenticada")
    return matches


def materialize_family_goals(db, job) -> list[ScanGoal]:
    """Materializa goals de família a partir da superfície e dos findings (idempotente)."""
    endpoints = (
        db.query(OffensiveEndpoint)
        .filter(OffensiveEndpoint.scan_job_id == int(job.id))
        .order_by(OffensiveEndpoint.id.asc())
        .limit(500)
        .all()
    )
    params_by_endpoint: dict[int, list[OffensiveParameter]] = {}
    if endpoints:
        params = (
            db.query(OffensiveParameter)
            .filter(OffensiveParameter.scan_job_id == int(job.id))
            .all()
        )
        for param in params:
            params_by_endpoint.setdefault(int(param.endpoint_id), []).append(param)

    matches = _families_for_surface(endpoints, params_by_endpoint) if endpoints else {}
    findings = (
        db.query(Finding)
        .filter(Finding.scan_job_id == int(job.id))
        .order_by(Finding.id.asc())
        .limit(500)
        .all()
    )
    for family_id, info in _families_from_findings(findings).items():
        bucket = matches.setdefault(family_id, {"urls": [], "reasons": set()})
        for url in info["urls"]:
            if len(bucket["urls"]) < 10 and url not in bucket["urls"]:
                bucket["urls"].append(url)
        bucket["reasons"].update(info["reasons"])
    for family_id, info in _families_from_control_facts(db, int(job.id)).items():
        bucket = matches.setdefault(family_id, {"urls": [], "reasons": set()})
        for url in info["urls"]:
            if len(bucket["urls"]) < 10 and url not in bucket["urls"]:
                bucket["urls"].append(url)
        bucket["reasons"].update(info["reasons"])
    existing = {
        str(g.vuln_class)
        for g in db.query(ScanGoal).filter(
            ScanGoal.scan_job_id == int(job.id), ScanGoal.source == "family"
        ).all()
    }
    created: list[ScanGoal] = []
    for family_id, info in sorted(matches.items()):
        if family_id in existing:
            continue
        win_conditions = _family_win_conditions_with_db(db, family_id)
        urls = info.get("urls") or []
        if urls:
            text = (
                f"Encontrar e provar {family_id} com evidência de exploração real "
                f"({len(urls)} alvos amostra); refutar só após ≥{FAMILY_REFUTE_MIN_MECHANISMS} "
                "mecanismos distintos sem sinal"
            )
        else:
            text = (
                f"Encontrar e provar {family_id} a partir dos findings observados; "
                f"refutar só após ≥{FAMILY_REFUTE_MIN_MECHANISMS} mecanismos distintos sem sinal"
            )
        goal = ScanGoal(
            scan_job_id=int(job.id),
            text=text,
            vuln_class=family_id,
            acceptance={
                "type": "family_depth",
                "scope": {"family": family_id},
                "min_mechanisms": FAMILY_REFUTE_MIN_MECHANISMS,
                "min_facts": FAMILY_REFUTE_MIN_FACTS,
            },
            status="open",
            source="family",
            win_conditions=win_conditions,
        )
        db.add(goal)
        db.flush()
        created.append(goal)
    return created


def _family_win_conditions_with_db(db, family_id: str) -> list[dict[str, Any]]:
    try:
        from app.services.skill_book_service import get_skill_book

        book = get_skill_book(db, family_id)
    except Exception:  # noqa: BLE001
        return []
    if not book:
        return []
    win = dict(book.get("playbook") or {}).get("win_conditions")
    return [dict(win)] if isinstance(win, dict) and win else []


def evaluate_goal_acceptance(db, goal: ScanGoal) -> tuple[float, bool]:
    """Avaliação quantitativa. Retorna (medida, atingiu_threshold)."""
    acceptance = dict(goal.acceptance or {})
    acc_type = str(acceptance.get("type") or "")
    threshold = float(acceptance.get("threshold") or acceptance.get("min_observed_facts") or 1)

    if acc_type == "session_established":
        # Habilitação autenticada: fecha quando o material de sessão existe
        # (self-register + login confirmados, token/cookie presente).
        from app.services.exploration.session import get_session

        job = db.query(ScanJob).filter(ScanJob.id == int(goal.scan_job_id)).first()
        established = bool(job is not None and get_session(job))
        return (100.0, True) if established else (0.0, False)

    if acc_type == "coverage_pct":
        total = db.query(OffensiveEndpoint).filter(OffensiveEndpoint.scan_job_id == int(goal.scan_job_id)).count()
        if total == 0:
            return 0.0, False
        covered = _covered_endpoint_urls(db, int(goal.scan_job_id))
        measured = round(100.0 * len(covered) / total, 2)
        return measured, measured >= threshold

    if acc_type == "evidence_binding_pct":
        confirmed = (
            db.query(Finding)
            .filter(Finding.scan_job_id == int(goal.scan_job_id), Finding.verification_status == "confirmed")
            .count()
        )
        if confirmed == 0:
            return 0.0, False
        from app.services.exploration.evidence_roles import scan_evidence_role_summary

        summary = scan_evidence_role_summary(db, int(goal.scan_job_id))
        with_proof = int(summary.get("with_proof") or 0)
        measured = round(100.0 * with_proof / max(int(summary.get("total_findings") or 1), 1), 2)
        return measured, measured >= threshold

    if acc_type == "family_depth":
        # Missão pentester: fecha com PROVA (finding confirmado da família) ou
        # refuta só com profundidade — ≥N mecanismos distintos executados sem
        # sinal. Uma probe única (mesmo negativa) NÃO fecha o goal.
        family = str((acceptance.get("scope") or {}).get("family") or goal.vuln_class or "")
        confirmed = 0
        for row in db.query(Finding).filter(
            Finding.scan_job_id == int(goal.scan_job_id),
            Finding.verification_status == "confirmed",
        ).all():
            if str(dict(row.details or {}).get("vuln_family") or "").lower() == family.lower():
                confirmed += 1
        if confirmed >= 1:
            return 100.0, True
        mechanisms = {
            str(row.mechanism_key)
            for row in db.query(ScanIntent).filter(
                ScanIntent.scan_job_id == int(goal.scan_job_id),
                ScanIntent.family_id == family,
                ScanIntent.state.in_(["done", "exhausted"]),
            ).all()
            if row.mechanism_key
        }
        facts = (
            db.query(ScanFact)
            .filter(
                ScanFact.scan_job_id == int(goal.scan_job_id),
                ScanFact.family_id == family,
                ScanFact.confidence == "observed",
            )
            .count()
        )
        min_mech = max(1, int(acceptance.get("min_mechanisms") or FAMILY_REFUTE_MIN_MECHANISMS))
        min_facts = max(1, int(acceptance.get("min_facts") or FAMILY_REFUTE_MIN_FACTS))
        measured = round(100.0 * min(len(mechanisms) / min_mech, facts / min_facts), 2)
        return measured, len(mechanisms) >= min_mech and facts >= min_facts

    if acc_type == "family_probe":
        family = str((acceptance.get("scope") or {}).get("family") or goal.vuln_class or "")
        observed = (
            db.query(ScanFact)
            .filter(
                ScanFact.scan_job_id == int(goal.scan_job_id),
                ScanFact.family_id == family,
                ScanFact.confidence == "observed",
            )
            .count()
        )
        return float(observed), observed >= int(threshold)

    if acc_type == "fact_count":
        scope_family = str((acceptance.get("scope") or {}).get("family") or "")
        q = db.query(ScanFact).filter(ScanFact.scan_job_id == int(goal.scan_job_id), ScanFact.confidence == "observed")
        if scope_family:
            q = q.filter(ScanFact.family_id == scope_family)
        measured = float(q.count())
        return measured, measured >= threshold

    if acc_type == "finding_confirmed":
        scope_family = str((acceptance.get("scope") or {}).get("family") or "")
        q = db.query(Finding).filter(Finding.scan_job_id == int(goal.scan_job_id), Finding.verification_status == "confirmed")
        measured = 0.0
        for row in q.all():
            if not scope_family:
                measured += 1
                continue
            details = dict(row.details or {})
            if str(details.get("vuln_family") or "").lower() == scope_family.lower():
                measured += 1
        return measured, measured >= threshold

    return 0.0, False


def _covered_endpoint_urls(db, scan_job_id: int) -> set[str]:
    """URLs de endpoints tocados por intents terminais (done/exhausted)."""
    covered: set[str] = set()
    rows = (
        db.query(ScanIntent)
        .filter(
            ScanIntent.scan_job_id == int(scan_job_id),
            ScanIntent.state.in_(["done", "exhausted", "running"]),
        )
        .all()
    )
    for row in rows:
        surface = dict(row.surface or {})
        url = str(surface.get("url") or "").strip().lower()
        if url:
            covered.add(url.split("?", 1)[0].rstrip("/"))
    return covered


def prove_goal(db, goal: ScanGoal, *, evidence_ref: str | None = None) -> bool:
    """Fecha o goal SOMENTE se a aceitação mecânica estiver atingida."""
    measured, met = evaluate_goal_acceptance(db, goal)
    if not met:
        goal.stale_rounds = int(goal.stale_rounds or 0) + 1
        db.flush()
        return False
    goal.status = "met"
    goal.evidence_ref = (evidence_ref or goal.evidence_ref or f"measured={measured}")[:4000]
    goal.met_at = datetime.now()
    goal.stale_rounds = 0
    db.flush()
    return True


def open_goals(db, scan_job_id: int) -> list[ScanGoal]:
    return (
        db.query(ScanGoal)
        .filter(ScanGoal.scan_job_id == int(scan_job_id), ScanGoal.status == "open")
        .order_by(ScanGoal.id.asc())
        .all()
    )


def goals_summary(db, scan_job_id: int) -> list[dict[str, Any]]:
    """Resumo para o situational do planner (com medida atual).

    Goals de família trazem ``tools_ja_usadas`` e contagem de intents — é o
    que deixa o planner VER quais famílias estão famintas (0 mecanismos)
    versus as que já foram cavadas, em vez de re-propor a mesma família em
    loop (observado ao vivo: LLM preso em auth_bypass com 6 goals abertos).
    """
    scan_id = int(scan_job_id)
    intents = db.query(ScanIntent).filter(ScanIntent.scan_job_id == scan_id).all()
    tools_by_family: dict[str, set[str]] = {}
    active_by_family: dict[str, int] = {}
    for row in intents:
        family = str(row.family_id or "")
        if not family:
            continue
        action = dict(row.intent_metadata or {}).get("action")
        tool = str(dict(action or {}).get("tool") or "").strip()
        if tool and row.state in {"done", "exhausted", "running"}:
            tools_by_family.setdefault(family, set()).add(tool)
        if row.state in {"open", "running"}:
            active_by_family[family] = active_by_family.get(family, 0) + 1
    out: list[dict[str, Any]] = []
    for goal in db.query(ScanGoal).filter(ScanGoal.scan_job_id == scan_id).order_by(ScanGoal.id.asc()).all():
        measured, met = evaluate_goal_acceptance(db, goal)
        item: dict[str, Any] = {
            "id": goal.id,
            "text": goal.text[:200],
            "vuln_class": goal.vuln_class,
            "source": goal.source if goal.source in EXPLORATION_GOAL_SOURCES else "invariant",
            "status": goal.status,
            "acceptance": dict(goal.acceptance or {}),
            "measured": measured,
            "met": met,
            "stale_rounds": int(goal.stale_rounds or 0),
        }
        family = str(goal.vuln_class or "")
        if family:
            item["tools_ja_usadas"] = sorted(tools_by_family.get(family) or set())
            item["intents_ativos"] = int(active_by_family.get(family) or 0)
        out.append(item)
    return out
