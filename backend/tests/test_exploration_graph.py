"""Testes da Exploration Layer (grafo de exploração estilo ARTEX).

Cobre os serviços mecânicos: facts, admission (dedup/regras de estado/loop),
goals (materialização + aceitação quantitativa), planner (parse tolerante +
rodada com LLM mockado), executor (CAS/classificação/zombie) e evidence_roles.
Sem DB real — um FakeDb mínimo emula as queries encadeadas do SQLAlchemy.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app.models.models import (
    EvidenceArtifact,
    Finding,
    ObservedRequest,
    ScanFact,
    ScanGoal,
    ScanIntent,
    ScanPlannerEvent,
    ScanPlannerTodo,
)
from app.services.exploration import admission, evidence_roles, executor, facts, goals, planner


# ── FakeDb mínimo ─────────────────────────────────────────────────────────────

class FakeQuery:
    def __init__(self, rows):
        self._rows = list(rows)
        self.updated = None

    def filter(self, *a, **k):
        return self

    def order_by(self, *a, **k):
        return self

    def limit(self, n):
        return self

    def offset(self, n):
        return self

    def all(self):
        return list(self._rows)

    def count(self):
        return len(self._rows)

    def first(self):
        return self._rows[0] if self._rows else None

    def update(self, values, synchronize_session=False):
        for row in self._rows:
            for key, value in values.items():
                setattr(row, key, value)
        self.updated = values
        return len(self._rows)


class FakeDb:
    def __init__(self, rows_by_model=None):
        self.rows_by_model = dict(rows_by_model or {})
        self.added = []
        self._next_id = 1000

    def query(self, *entities):
        key = entities[0]
        return FakeQuery(self.rows_by_model.get(key, []))

    def add(self, obj):
        self.added.append(obj)

    def flush(self):
        for obj in self.added:
            if getattr(obj, "id", None) is None:
                self._next_id += 1
                obj.id = self._next_id

    def refresh(self, obj):
        return None

    def commit(self):
        self.flush()

    def rollback(self):
        return None


def _goal(**kw):
    base = dict(
        id=1, scan_job_id=1, text="g", vuln_class="sqli", acceptance={},
        status="open", source="family", evidence_ref=None, win_conditions=[],
        stale_rounds=0, met_at=None,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _intent(**kw):
    base = dict(
        id=1, scan_job_id=1, goal_id=None, summary="i", family_id="sqli",
        surface={"url": "http://t/a?x=1", "method": "GET", "param": "x"},
        asset_ids=[], parent_ids=[], state="open", owner="planner",
        output_conclusion=None, blocked_reason=None,
        signature="sig", mechanism_key="mech", continue_count=0,
        retry_count=0, planner_round=1, fact_ids=[], intent_metadata={},
        created_at=datetime.now(), updated_at=datetime.now(),
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _fact(**kw):
    base = dict(
        id=1, scan_job_id=1, intent_id=None, finding_id=None, family_id="sqli",
        summary="f", detail=None, evidence=None, confidence="observed",
        negative=False, recheck_count=0, created_at=datetime.now(),
    )
    base.update(kw)
    return SimpleNamespace(**base)


# ── facts ─────────────────────────────────────────────────────────────────────

def test_record_fact_grava_fact_e_evento():
    db = FakeDb()
    fact = facts.record_fact(db, 1, summary="achou x", family_id="sqli")
    assert isinstance(fact, ScanFact)
    events = [o for o in db.added if isinstance(o, ScanPlannerEvent)]
    assert len(events) == 1
    assert events[0].kind == "fact"
    assert events[0].fact_ids == [fact.id]


def test_record_fact_confidence_invalida_degrada_para_observed():
    db = FakeDb()
    fact = facts.record_fact(db, 1, summary="x", confidence="guess", emit_event=False)
    assert fact.confidence == "observed"


def test_summarize_fact_trunca_summary():
    fact = _fact(summary="a" * 500)
    out = facts.summarize_fact(fact)
    assert len(out["summary"]) == 240
    assert out["confidence"] == "observed"


def test_recheckable_negative_facts_filtra_mock():
    row = _fact(negative=True, confidence="inferred", recheck_count=0)
    db = FakeDb({ScanFact: [row]})
    out = facts.recheckable_negative_facts(db, 1)
    assert out == [row]
    facts.mark_rechecked(db, row)
    assert row.recheck_count == 1


# ── admission ─────────────────────────────────────────────────────────────────

def test_signature_estavel_e_normalizada():
    s1 = admission.intent_signature("SQLI", {"url": "HTTP://T/A#frag", "method": "get", "param": "X"})
    s2 = admission.intent_signature("sqli", {"url": "http://t/a", "method": "GET", "param": "x"})
    assert s1 == s2
    mech = admission.mechanism_key("sqli", {"url": "http://t/a?x=1"}, "union")
    assert mech != admission.mechanism_key("sqli", {"url": "http://t/a?x=1"}, "boolean")


def _admit(db, proposals, **kw):
    admission._semantic_duplicate = lambda *a, **k: False  # sem embedding no teste
    return admission.admit_intents(db, 1, proposals, **kw)


def test_admission_rejeita_duplicado_aberto():
    sig = admission.intent_signature("sqli", {"url": "http://t/a", "method": "GET", "param": "x"})
    db = FakeDb({ScanIntent: [_intent(state="open", signature=sig)]})
    admitted, rejected = _admit(db, [{
        "summary": "testar sqli", "family_id": "sqli",
        "surface": {"url": "http://t/a", "method": "GET", "param": "x"},
    }])
    assert not admitted
    assert rejected[0]["reason"] == "duplicate_open"


def test_admission_done_so_com_delta_de_mecanismo():
    sig = admission.intent_signature("sqli", {"url": "http://t/a", "method": "GET", "param": "x"})
    mech = admission.mechanism_key("sqli", {"url": "http://t/a"}, "union")
    db = FakeDb({ScanIntent: [_intent(state="done", signature=sig, mechanism_key=mech)]})
    proposal = {"summary": "sqli", "family_id": "sqli", "surface": {"url": "http://t/a", "method": "GET", "param": "x"}}
    _, rejected = _admit(db, [{**proposal, "mechanism": "union"}])
    assert rejected[0]["reason"] == "duplicate_done_same_mechanism"
    admitted, _ = _admit(FakeDb({ScanIntent: [_intent(state="done", signature=sig, mechanism_key=mech)]}),
                         [{**proposal, "mechanism": "boolean"}])
    assert len(admitted) == 1


def test_admission_exhausted_permite_um_continue():
    sig = admission.intent_signature("sqli", {"url": "http://t/a"})
    old = _intent(state="exhausted", signature=sig, continue_count=0)
    db = FakeDb({ScanIntent: [old]})
    admitted, _ = _admit(db, [{"summary": "retry", "family_id": "sqli", "surface": {"url": "http://t/a"}}])
    assert admitted[0].continue_count == 1
    old2 = _intent(state="exhausted", signature=sig, continue_count=1)
    _, rejected = _admit(FakeDb({ScanIntent: [old2]}),
                         [{"summary": "retry2", "family_id": "sqli", "surface": {"url": "http://t/a"}}])
    assert rejected[0]["reason"] == "continue_quota_exhausted"


def test_admission_loop_detector_bloqueia_permanente():
    sig = admission.intent_signature("sqli", {"url": "http://t/a"})
    rows = [_intent(id=i, state="done", signature=sig, mechanism_key=f"m{i}") for i in range(3)]
    _, rejected = _admit(FakeDb({ScanIntent: rows}),
                         [{"summary": "x", "family_id": "sqli", "surface": {"url": "http://t/a"}, "mechanism": "novo"}])
    assert rejected[0]["reason"] == "loop_detected"


def test_admission_rejeita_familia_invalida():
    db = FakeDb()
    admitted, rejected = _admit(db, [
        {"summary": "eco de goal", "family_id": "1", "surface": {"url": "http://t/a"}},
        {"summary": "familia valida", "family_id": "sqli", "surface": {"url": "http://t/b"}},
    ])
    assert len(admitted) == 1
    assert rejected[0]["reason"] == "invalid_family"


def test_admission_quota_de_rodada():
    db = FakeDb()
    admitted, rejected = _admit(db, [
        {"summary": "a", "family_id": "sqli", "surface": {"url": "http://t/1"}},
        {"summary": "b", "family_id": "xss", "surface": {"url": "http://t/2"}},
    ], max_admit=1)
    assert len(admitted) == 1
    assert rejected[0]["reason"] == "round_quota"


def test_admission_quota_uma_familia_por_rodada():
    db = FakeDb()
    admitted, rejected = _admit(db, [
        {"summary": "sqli 1", "family_id": "sqli", "surface": {"url": "http://t/1"}},
        {"summary": "sqli 2", "family_id": "sqli", "surface": {"url": "http://t/2"}},
    ])
    assert len(admitted) == 1
    assert rejected[0]["reason"] == "family_quota_round"


def test_admission_cadeia_serial_fura_quota_de_familia():
    db = FakeDb()
    admitted, rejected = _admit(db, [
        {"summary": "sqli 1", "family_id": "sqli", "surface": {"url": "http://t/1"}},
        {"summary": "sqli 2", "family_id": "sqli", "surface": {"url": "http://t/2"}, "depends_on_fact_ids": [7]},
    ])
    assert len(admitted) == 2
    assert rejected == []


def test_admission_acao_rejeita_tool_desconhecida():
    db = FakeDb()
    admitted, rejected = _admit(db, [{
        "summary": "cavar sqli",
        "family_id": "sqli",
        "surface": {"url": "http://t/a?x=1"},
        "action": {"tool": "ferramenta-que-nao-existe", "target": "http://t/a?x=1", "args": []},
    }])
    assert admitted == []
    assert rejected[0]["reason"] == "unknown_tool"


def test_admission_acao_rejeita_alvo_fora_de_escopo():
    from app.models.models import ScanJob

    job = SimpleNamespace(id=1, target_query="http://t")
    db = FakeDb({ScanJob: [job]})
    admitted, rejected = _admit(db, [{
        "summary": "atacar terceiro",
        "family_id": "sqli",
        "surface": {"url": "http://evil.example/x"},
        "action": {"tool": "dalfox", "target": "http://evil.example/x", "args": []},
    }])
    assert admitted == []
    assert rejected[0]["reason"] == "target_out_of_scope"


def test_admission_acao_valida_grava_action_e_tool_na_assinatura():
    from app.models.models import ScanJob

    job = SimpleNamespace(id=1, target_query="http://t")
    db = FakeDb({ScanJob: [job]})
    base = {"summary": "xss na busca", "family_id": "xss", "surface": {"url": "http://t/a?x=1"}}
    admitted1, rejected1 = _admit(db, [
        {**base, "action": {"tool": "dalfox", "target": "http://t/a?x=1", "args": ["-b", "payload1"]}},
    ])
    assert not rejected1 and len(admitted1) == 1
    meta = dict(admitted1[0].intent_metadata or {})
    assert meta["type"] == "kali_action"
    assert meta["action"]["tool"] == "dalfox"
    # flags alucinadas pelo LLM são removidas (o perfil codifica a invocação);
    # valores posicionais passam
    assert meta["action"]["args"] == ["payload1"]
    # mesma superfície com OUTRA tool gera assinatura DIFERENTE (depth-first
    # por mecanismo — o FakeDb ignora filtros, então a prova é na assinatura)
    sig_nuclei = admission.intent_signature("xss", base["surface"], tool="nuclei-xss")
    assert admitted1[0].signature != sig_nuclei


# ── goals ─────────────────────────────────────────────────────────────────────

def test_families_for_surface_regra_mecanica():
    ep_login = SimpleNamespace(id=1, normalized_url="http://t/login", url="http://t/login", method="POST", content_type="text/html")
    ep_api = SimpleNamespace(id=2, normalized_url="http://t/api/users", url="http://t/api/users?id=1", method="GET", content_type="application/json")
    params = {2: [SimpleNamespace(endpoint_id=2, name="id", location="query")]}
    matches = goals._families_for_surface([ep_login, ep_api], params)
    assert "auth_bypass" in matches and "user_enum" in matches and "jwt_oauth" in matches
    assert "bola_bfla" in matches and "idor" in matches
    assert "sqli" in matches and "xss" in matches
    assert "csrf" in matches  # POST mutante


def test_families_from_findings_deriva_cheiro():
    finding_rce = SimpleNamespace(
        id=1, title="IIS 7.5 FastCGI RCE (CVE-2010-3972)", tool="nuclei",
        details={"cve_id": "CVE-2010-3972", "url": "http://t/"},
    )
    finding_dep = SimpleNamespace(
        id=2, title="Apache outdated", tool="nuclei",
        details={"cve_id": "CVE-2009-0224"},
    )
    finding_generico = SimpleNamespace(id=3, title="Info gathering note", tool="httpx", details={})
    matches = goals._families_from_findings([finding_rce, finding_dep, finding_generico])
    assert "rce" in matches
    assert any("IIS 7.5" in reason for reason in matches["rce"]["reasons"])
    assert matches["rce"]["urls"] == ["http://t/"]
    # CVE sem palavra-chave de família → vulnerable_dependency
    assert "vulnerable_dependency" in matches
    # Finding sem sinal classificável não materializa família
    assert len(matches) == 2


def test_families_suggested_by_facts_deriva_familia():
    from app.services.exploration import planner

    facts = [
        {"family_id": "rce", "summary": "template IIS FastCGI matched"},
        {"family_id": "", "summary": "reflected XSS marker in response body"},
        {"family_id": "", "summary": "generic observation"},
    ]
    suggested = planner._families_suggested_by_facts(facts)
    assert suggested[0] == "rce"
    assert "xss" in suggested


def test_classify_family_retorna_id_canonico():
    from app.services.test_families import CANONICAL_FAMILY_IDS, canonical_family_id
    from app.services.vuln_family import FAMILY_LABELS, classify_family

    # id legado → canônico (tls_ssl → tls_certificate)
    assert classify_family(tool="testssl") == "tls_certificate"
    assert classify_family(title="SSLv3 weak cipher detected") == "tls_certificate"
    # famílias recém-canonizadas
    assert classify_family(title="Server-Side Template Injection") == "ssti"
    assert classify_family(title="exposed dashboard default config") == "misconfiguration"
    # unificação: toda família que classify pode devolver resolve para canônica
    for family in set(FAMILY_LABELS) - {"outros"}:
        assert canonical_family_id(family) in CANONICAL_FAMILY_IDS, family
    for family in ("ssti", "misconfiguration", "dos", "tls_certificate"):
        assert family in CANONICAL_FAMILY_IDS


def test_evaluate_family_probe_quantitativo():
    goal = _goal(acceptance={"type": "family_probe", "scope": {"family": "sqli"}, "min_observed_facts": 1})
    db = FakeDb({ScanFact: [_fact(family_id="sqli", confidence="observed")]})
    measured, met = goals.evaluate_goal_acceptance(db, goal)
    assert met and measured >= 1


def test_goals_summary_expoe_tools_ja_usadas_e_intents_ativos():
    goal = _goal(vuln_class="sqli")
    done = _intent(
        id=2, state="done", family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "sqlmap", "target": "http://t/a", "args": []}},
    )
    running = _intent(
        id=3, state="running", family_id="sqli",
        intent_metadata={"action": {"tool": "nuclei-sqli", "target": "http://t/a", "args": []}},
    )
    db = FakeDb({ScanGoal: [goal], ScanIntent: [done, running]})
    out = goals.goals_summary(db, 1)
    assert out[0]["tools_ja_usadas"] == ["nuclei-sqli", "sqlmap"]
    assert out[0]["intents_ativos"] == 1


def test_prove_goal_so_fecha_com_metrica_atingida(monkeypatch):
    goal = _goal(acceptance={"type": "family_probe", "scope": {"family": "sqli"}, "min_observed_facts": 1})
    db = FakeDb({ScanFact: [_fact(family_id="sqli")]})
    assert goals.prove_goal(db, goal) is True
    assert goal.status == "met"
    assert goal.met_at is not None

    goal2 = _goal(acceptance={"type": "family_probe", "scope": {"family": "xss"}, "min_observed_facts": 2})
    db2 = FakeDb({ScanFact: []})
    assert goals.prove_goal(db2, goal2) is False
    assert goal2.status == "open"
    assert goal2.stale_rounds == 1


def test_win_conditions_no_playbook_schema_v2():
    from app.services.skill_book_service import _build_family_playbook, _new_book_data

    playbook = _build_family_playbook("sqli", _new_book_data("sqli"))
    assert playbook["schema_version"] == 2
    win = playbook["win_conditions"]
    assert win["signal"]
    assert win["promote_when"]
    assert win["proof_role_required"] is True
    assert win["min_observed_facts"] == 1


# ── planner ───────────────────────────────────────────────────────────────────

def test_parse_planner_output_tolerante():
    assert planner.parse_planner_output('{"intents": [{"summary": "a"}]}') == [{"summary": "a"}]
    assert planner.parse_planner_output('texto {"intents": [{"summary": "b"}]} fim') == [{"summary": "b"}]
    assert planner.parse_planner_output("lixo total") == []
    assert planner.parse_planner_output("") == []


def test_run_planner_round_com_llm_mock(monkeypatch):
    monkeypatch.setattr(planner.settings, "exploration_planner_enabled", True)
    monkeypatch.setattr(planner, "_call_planner_llm", lambda situational: [{
        "summary": "cavar sqli no login",
        "family_id": "sqli",
        "surface": {"url": "http://t/login", "method": "POST", "param": "email"},
        "depends_on_fact_ids": [],
        "todos": ["confirmar booleano", "mapear tabelas"],
    }])
    monkeypatch.setattr(goals, "_family_win_conditions_with_db", lambda db, fam: [])

    job = SimpleNamespace(id=1, state_data={}, target_query="http://t", status="running", current_step="P10")
    db = FakeDb()
    out = planner.run_planner_round(db, job)
    assert out["llm_used"] is True
    assert out["intents_admitted"] == 1
    intents = [o for o in db.added if isinstance(o, ScanIntent)]
    todos = [o for o in db.added if isinstance(o, ScanPlannerTodo)]
    assert intents and todos
    # cadeia serial: primeiro todo in_progress, demais pending
    assert todos[0].status == "in_progress"
    assert todos[1].status == "pending"
    events = [o for o in db.added if isinstance(o, ScanPlannerEvent)]
    assert any(e.kind == "planner_round" for e in events)


def test_run_planner_round_sem_llm_roda_partes_mecanicas(monkeypatch):
    monkeypatch.setattr(planner.settings, "exploration_planner_enabled", False)
    monkeypatch.setattr(goals, "_family_win_conditions_with_db", lambda db, fam: [])
    job = SimpleNamespace(id=1, state_data={}, target_query="http://t", status="running", current_step="P04")
    db = FakeDb()
    out = planner.run_planner_round(db, job)
    assert out["llm_used"] is False
    assert out["intents_admitted"] == 0
    # invariantes semeados mesmo sem LLM
    goals_created = [o for o in db.added if isinstance(o, ScanGoal)]
    assert any(g.source == "invariant" for g in goals_created)


# ── executor ──────────────────────────────────────────────────────────────────

def test_classify_result_mapeia_estados_ricos():
    assert executor.classify_result({"status": "executed"}) == ("done", "executed")
    state, _ = executor.classify_result({"exhausted": True, "reason": "timeout"})
    assert state == "exhausted"
    state, reason = executor.classify_result({"error": "dispatch_failed"})
    assert state == "blocked" and "dispatch" in reason
    state, reason = executor.classify_result({"skipped": True, "reason": "no_skill_book"})
    assert state == "blocked" and reason == "no_skill_book"


def test_claim_next_intent_cas():
    candidate = _intent(state="open")
    db = FakeDb({ScanIntent: [candidate]})
    claimed = executor.claim_next_intent(db, 1)
    assert claimed is candidate
    assert candidate.state == "running"  # update do CAS aplicado
    db.rows_by_model[ScanIntent] = []  # fronteira esvaziada após o claim
    assert executor.claim_next_intent(db, 1) is None


def test_execute_intent_grava_terminal_facts_e_evento(monkeypatch):
    import app.services.findings_extractor as fx
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": f"{tool} {target}",
            "stdout": f"[POC][G][GET] {target}<svg/onload=alert(1)>",
            "duration_seconds": 3.2,
        },
    )
    monkeypatch.setattr(fx, "persist_finding_dicts", lambda db, job, raw, **kwargs: len(raw))
    intent = _intent(
        state="running",
        family_id="xss",
        intent_metadata={"type": "kali_action", "action": {"tool": "dalfox", "target": "http://t/a?x=1", "args": []}},
    )
    db = FakeDb()
    job = SimpleNamespace(id=1)
    out = executor.execute_intent(db, job, intent)
    assert out["terminal"] == "done"
    assert intent.state == "done"
    facts_created = [o for o in db.added if isinstance(o, ScanFact)]
    assert facts_created and facts_created[0].negative is False
    events = [o for o in db.added if isinstance(o, ScanPlannerEvent)]
    assert any(e.kind == "intent_done" for e in events)
    assert intent.fact_ids


def test_execute_intent_kali_timeout_vira_exhausted(monkeypatch):
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {"status": "error", "dispatch_error": "client_timeout after 240s"},
    )
    intent = _intent(
        state="running",
        intent_metadata={"type": "kali_action", "action": {"tool": "dalfox", "target": "http://t/a?x=1", "args": []}},
    )
    db = FakeDb()
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "exhausted"
    assert intent.state == "exhausted"


def test_execute_intent_sem_acao_fecha_como_skipped():
    # Fluxo antigo (validators de livro) não existe mais: intent de família sem
    # ação concreta não executa nada e fecha limpo, sem travar o grafo.
    intent = _intent(state="running", family_id="user_enum")
    db = FakeDb()
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "done"
    assert "no_action" in (intent.output_conclusion or "")


# ── signals (cheiro + controles) ─────────────────────────────────────────────

def test_signals_extrai_erro_sql_e_sugere_familia():
    from app.services.exploration import signals

    out = signals.extract_signals("You have an error in your SQL syntax near ''", family_id="xss")
    assert out
    assert out[0]["signal"] == "sql_error"
    assert out[0]["suggested_family"] == "sqli"  # sinal pode ser de OUTRA família que a do intent


def test_signals_detecta_controles_de_seguranca():
    from app.services.exploration import signals

    controls = signals.detect_security_controls("Request blocked by Cloudflare — Web Application Firewall")
    assert controls and controls[0]["control"] == "waf"
    assert signals.detect_security_controls("200 OK all good") == []


def test_execute_intent_sem_prova_grava_fact_de_sinal(monkeypatch):
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": "x",
            "stdout": "Warning: mysql_fetch_array() expects parameter 1 to be resource",
            "duration_seconds": 1.0,
        },
    )
    intent = _intent(
        state="running", family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/a?id=1", "args": []}},
    )
    db = FakeDb()
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "done"
    facts_created = [o for o in db.added if isinstance(o, ScanFact)]
    assert any("sinal sql_error" in str(f.summary or "") for f in facts_created)
    assert any(f.family_id == "sqli" and not f.negative for f in facts_created)


def test_execute_intent_prova_confirmada_emite_cadeia_de_profundidade(monkeypatch):
    import app.services.findings_extractor as fx
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": "dalfox",
            "stdout": f"[POC][G][GET] {target}<svg/onload=alert(1)>",
            "duration_seconds": 2.0,
        },
    )
    monkeypatch.setattr(fx, "persist_finding_dicts", lambda db, job, raw, **kwargs: len(raw))
    intent = _intent(
        state="running", family_id="xss",
        intent_metadata={"type": "kali_action", "action": {"tool": "dalfox", "target": "http://t/a?x=1", "args": []}},
    )
    db = FakeDb()
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "done"
    chained = [o for o in db.added if isinstance(o, ScanIntent)]
    assert len(chained) == 1
    assert chained[0].intent_metadata["action"]["tool"] == "browser-xss"
    assert chained[0].family_id == "xss"
    assert chained[0].owner == "exploration-depth"


# ── session (identidade descartável + recon autenticado) ─────────────────────

def test_parse_self_register_output_extrai_sessao():
    from app.services.exploration import session as sess

    stdout = 'ruído da tool\n{\n  "registered": true,\n  "email": "pentest.x@scriptkiddo.test",\n  "password": "P123!9",\n  "logged_in": true,\n  "login_endpoint": "http://t/rest/user/login",\n  "auth_token": "eyJabc",\n  "set_cookie": "token=eyJabc; Path=/"\n}'
    parsed = sess.parse_self_register_output(stdout)
    assert parsed and parsed["logged_in"] is True
    assert parsed["auth_token"] == "eyJabc"
    assert sess.parse_self_register_output('{"registered": false}') is None
    assert sess.parse_self_register_output("sem json") is None


def test_auth_context_from_session_formato_kali_executor():
    from app.services.exploration import session as sess

    ctx = sess.auth_context_from_session({
        "logged_in": True, "auth_token": "tok123", "set_cookie": "session=abc; Path=/",
    })
    assert ctx["headers"]["Authorization"] == "Bearer tok123"
    assert ctx["cookies"] == {"session": "abc"}
    assert sess.auth_context_from_session(None) == {}
    assert sess.auth_context_from_session({"logged_in": False}) == {}


def test_get_session_exige_login_e_material():
    from app.services.exploration import session as sess

    job = SimpleNamespace(state_data={"exploration": {"session": {
        "logged_in": True, "auth_token": "tok",
    }}})
    assert sess.get_session(job)["auth_token"] == "tok"
    job_sem_login = SimpleNamespace(state_data={"exploration": {"session": {"logged_in": False}}})
    assert sess.get_session(job_sem_login) is None
    assert sess.get_session(SimpleNamespace(state_data={})) is None


def test_registration_surface_exists_heuristica():
    from app.models.models import OffensiveEndpoint
    from app.services.exploration import session as sess

    db = FakeDb({OffensiveEndpoint: [SimpleNamespace(url="http://t/login.aspx")]})
    assert sess.registration_surface_exists(db, 1) is True
    db_vazio = FakeDb({OffensiveEndpoint: [SimpleNamespace(url="http://t/about")]})
    assert sess.registration_surface_exists(db_vazio, 1) is False


def test_goal_session_established_aceitacao_mecanica():
    from app.models.models import ScanJob

    goal = _goal(acceptance={"type": "session_established"}, vuln_class=None)
    job = SimpleNamespace(id=1, state_data={"exploration": {"session": {
        "logged_in": True, "auth_token": "tok",
    }}})
    db = FakeDb({ScanJob: [job]})
    measured, met = goals.evaluate_goal_acceptance(db, goal)
    assert met and measured == 100.0
    db_sem = FakeDb({ScanJob: [SimpleNamespace(id=1, state_data={})]})
    assert goals.evaluate_goal_acceptance(db_sem, goal) == (0.0, False)


def test_run_kali_action_injeta_auth_context_quando_sessao(monkeypatch):
    import app.services.kali_executor as kx

    captured: dict = {}
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: captured.update(kwargs) or {
            "status": "executed", "command": "x", "stdout": "ok", "duration_seconds": 1.0,
        },
    )
    job = SimpleNamespace(id=1, state_data={"exploration": {"session": {
        "logged_in": True, "auth_token": "tok123", "set_cookie": "session=abc; Path=/",
    }}})
    intent = _intent(
        state="running", family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/a?id=1", "args": []}},
    )
    executor.run_kali_action(FakeDb(), job, intent, intent.intent_metadata["action"])
    ctx = captured["skill_context"]["auth_context"]
    assert ctx["headers"]["Authorization"] == "Bearer tok123"
    assert ctx["cookies"] == {"session": "abc"}


def test_run_kali_action_sem_sessao_roda_anonimo(monkeypatch):
    import app.services.kali_executor as kx

    captured: dict = {}
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: captured.update(kwargs) or {
            "status": "executed", "command": "x", "stdout": "ok", "duration_seconds": 1.0,
        },
    )
    job = SimpleNamespace(id=1, state_data={})
    intent = _intent(
        state="running", family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/a?id=1", "args": []}},
    )
    executor.run_kali_action(FakeDb(), job, intent, intent.intent_metadata["action"])
    assert "auth_context" not in captured["skill_context"]


def test_self_register_probe_estabelece_sessao_e_emite_recon_auth(monkeypatch):
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": "probe",
            "stdout": '{"registered": true, "email": "p@scriptkiddo.test", "password": "x", '
                      '"logged_in": true, "login_endpoint": "http://t/login", "auth_token": "tok"}',
            "duration_seconds": 2.0,
        },
    )
    job = SimpleNamespace(id=1, state_data={"scan_engine": "exploration"}, target_query="http://t")
    intent = _intent(
        state="running", family_id="auth_bypass", surface={"url": "http://t"},
        intent_metadata={"type": "kali_action", "action": {"tool": "self-register-probe", "target": "http://t", "args": []}},
    )
    db = FakeDb()
    out = executor.execute_intent(db, job, intent)
    assert out["terminal"] == "done"
    session = job.state_data["exploration"]["session"]
    assert session["logged_in"] is True and session["auth_token"] == "tok"
    chained = [o for o in db.added if isinstance(o, ScanIntent)]
    assert len(chained) == 1
    assert chained[0].intent_metadata["type"] == "recon_auth"
    facts_created = [o for o in db.added if isinstance(o, ScanFact)]
    assert any("sessão autenticada estabelecida" in str(f.summary or "") for f in facts_created)
    assert all(not f.negative for f in facts_created)


def test_merge_discovered_urls_filtra_host_e_estaticos():
    links: dict = {}
    added = executor._merge_discovered_urls(
        "http://t/a?id=1\nhttp://t/app.js\nhttps://evil.test/x\nhttp://t/b\nnão-url",
        "t",
        links,
    )
    assert added == 2
    assert "http://t/a?id=1" in links and "http://t/b" in links


# ── condução do planner (ARTEX: piso duro medido, lead diferenciado, todos) ──

def _todo(**kw):
    base = dict(
        id=1, scan_job_id=1, ordem=0, content="passo", status="pending",
        depends_on_fact_ids=[], emitted_intent_id=5, planner_round=1,
        created_at=datetime.now(), updated_at=datetime.now(),
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_instrucao_rodada_piso_duro_medido_em_codigo():
    # Fronteira vazia (sem intents open/running) + goal aberto ⇒ PISO DURO,
    # detectado por estado, não por tom de prompt (ARTEX: HasActiveIntent).
    db = FakeDb({ScanGoal: [_goal(status="open")], ScanIntent: []})
    out = planner._round_instruction(db, SimpleNamespace(id=1), None)
    assert out.startswith("PISO DURO")

    # Com intent ativo a fronteira não está vazia — heartbeat normal.
    db2 = FakeDb({ScanGoal: [_goal(status="open")], ScanIntent: [_intent(state="running")]})
    out2 = planner._round_instruction(db2, SimpleNamespace(id=1), None)
    assert out2.startswith("HEARTBEAT")

    # Com gatilho, a rodada reage ao que mudou.
    trigger = SimpleNamespace(kind="intent_done")
    out3 = planner._round_instruction(db2, SimpleNamespace(id=1), [trigger])
    assert out3.startswith("GATILHO")


def test_situational_inclui_instrucao_e_todos_vivos():
    db = FakeDb({
        ScanGoal: [_goal(status="open")],
        ScanIntent: [],
        ScanPlannerTodo: [_todo(id=1, status="in_progress", content="cavar o fio do login")],
    })
    job = SimpleNamespace(id=1, target_query="http://t", status="running", state_data={})
    situational = planner.build_situational(db, job)
    assert situational["instrucao_rodada"].startswith("PISO DURO")
    todos = situational["planejamento_todos"]
    assert len(todos) == 1
    assert todos[0]["passo"] == "cavar o fio do login"
    assert todos[0]["status"] == "in_progress"


def test_advance_todos_so_avanca_com_done():
    t1 = _todo(id=1, ordem=0, status="in_progress")
    t2 = _todo(id=2, ordem=1, status="pending")
    db = FakeDb({ScanPlannerTodo: [t1, t2]})
    planner.advance_todos(db, _intent(id=5, state="done"))
    assert t1.status == "completed"
    assert t2.status == "in_progress"

    # blocked não entregou o passo — a cadeia não anda
    t3 = _todo(id=3, ordem=0, status="in_progress")
    t4 = _todo(id=4, ordem=1, status="pending")
    db2 = FakeDb({ScanPlannerTodo: [t3, t4]})
    planner.advance_todos(db2, _intent(id=5, state="blocked"))
    assert t3.status == "in_progress"
    assert t4.status == "pending"


def test_zombie_sweep_marca_exhausted():
    old = datetime.now() - timedelta(minutes=45)
    zombie = _intent(id=7, state="running", updated_at=old, created_at=old)
    db = FakeDb({ScanIntent: [zombie]})
    swept = executor.sweep_zombie_intents(db, 1, max_age_minutes=30)
    assert swept == [7]
    assert zombie.state == "exhausted"


# ── evidence_roles ────────────────────────────────────────────────────────────

def _artifact(**kw):
    base = dict(
        id=1, scan_job_id=1, finding_id=10, artifact_type="tool_output",
        tool_name="sqlmap", validation_status="candidate", payload=None,
        exploit_request={}, exploit_response_ref=None,
        baseline_request={}, baseline_response_ref=None,
        diff_summary=None, artifact_role="supporting", role_note=None, role_order=0,
        created_at=datetime.now(),
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_classify_artifact_roles():
    proof = _artifact(payload="' AND 1=1-- -", exploit_request={"url": "http://t"}, exploit_response_ref="tbl: users")
    role, order, _ = evidence_roles.classify_artifact_role(proof)
    assert (role, order) == ("proof", 1)
    baseline = _artifact(baseline_request={"url": "http://t"})
    role, _, _ = evidence_roles.classify_artifact_role(baseline)
    assert role == "baseline"
    verification = _artifact(artifact_type="retest", validation_status="confirmed")
    role, _, _ = evidence_roles.classify_artifact_role(verification)
    assert role == "verification"
    supporting = _artifact()
    role, _, _ = evidence_roles.classify_artifact_role(supporting)
    assert role == "supporting"


def test_bind_evidence_atribui_papeis_e_marca_gap():
    finding = SimpleNamespace(id=10, scan_job_id=1, url="http://t/a", details={})
    proof = _artifact(payload="x", exploit_request={"url": "u"})
    db = FakeDb({EvidenceArtifact: [proof], ObservedRequest: []})
    summary = evidence_roles.bind_evidence_to_finding(db, finding)
    assert summary["has_proof"] is True
    assert proof.artifact_role == "proof"
    assert proof.role_note

    db2 = FakeDb({EvidenceArtifact: [], ObservedRequest: []})
    summary2 = evidence_roles.bind_evidence_to_finding(db2, finding)
    assert summary2.get("gap")


def test_verify_finding_evidence_mecanico():
    finding = SimpleNamespace(id=10, scan_job_id=1)
    proof = _artifact(payload="abc123", exploit_response_ref="...abc123...")
    db = FakeDb({EvidenceArtifact: [proof]})
    out = evidence_roles.verify_finding_evidence(db, finding)
    assert out["verified"] is True

    db2 = FakeDb({EvidenceArtifact: []})
    out2 = evidence_roles.verify_finding_evidence(db2, finding)
    assert out2["verified"] is False
    assert out2["reason"] == "no_proof_role_artifact"
    assert out2["evidence_limited"] is True



# ── fluxo attacker (exploration-driven) ──────────────────────────────────────

def _exploration_job(**kw):
    base = dict(
        id=1, status="running", state_data={"scan_engine": "exploration"},
        target_query="http://example.test", current_step="",
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_recon_bootstrap_persiste_superficie_e_fact(monkeypatch):
    from app.models.models import OffensiveEndpoint, OffensiveParameter

    body = '<html><a href="/login.aspx">L</a><a href="/search?q=1">S</a>' \
           '<form action="/post" method="POST"></form><a href="https://other.test/x">ext</a></html>'
    fake_response = SimpleNamespace(
        status_code=200,
        headers={"server": "Microsoft-IIS/8.5", "content-type": "text/html", "x-powered-by": "ASP.NET"},
        text=body,
    )
    monkeypatch.setattr("requests.get", lambda *a, **k: fake_response)
    # Deep discovery (katana/gau) não pode tocar o runner real no teste
    monkeypatch.setattr(executor, "_deep_discovery_via_kali", lambda *a, **k: {"katana_urls": 0, "gau_urls": 0})

    intent = _intent(intent_metadata={"type": "recon_bootstrap"}, surface={"url": "http://example.test"})
    job = _exploration_job()
    db = FakeDb({OffensiveEndpoint: []})
    result = executor.run_recon_bootstrap(db, job, intent)

    assert result["status"] == "ok"
    assert result["endpoints_discovered"] == 4  # raiz + login + search + form (externo filtrado)
    endpoints = [o for o in db.added if isinstance(o, OffensiveEndpoint)]
    urls = {e.url for e in endpoints}
    assert "http://example.test/login.aspx" in urls
    assert "http://example.test/search?q=1" in urls
    assert not any("other.test" in url for url in urls)  # fora do host autorizado
    assert any(e.method == "POST" for e in endpoints)  # form capturou o method real
    params = [o for o in db.added if isinstance(o, OffensiveParameter)]
    assert any(p.name == "q" and p.location == "query" for p in params)
    facts_gravados = [o for o in db.added if isinstance(o, ScanFact)]
    assert len(facts_gravados) == 1
    assert facts_gravados[0].negative is False
    assert "Microsoft-IIS" in (facts_gravados[0].evidence or "")


def test_recon_bootstrap_alvo_inalcancavel_vira_blocked(monkeypatch):
    def _fail(*a, **k):
        raise ConnectionError("refused")

    monkeypatch.setattr("requests.get", _fail)
    intent = _intent(intent_metadata={"type": "recon_bootstrap"}, surface={"url": "http://example.test"})
    result = executor.run_recon_bootstrap(FakeDb(), _exploration_job(), intent)
    assert "error" in result


def test_execute_intent_recon_nao_marca_fact_negativo(monkeypatch):
    monkeypatch.setattr(
        executor, "run_recon_bootstrap",
        lambda db, job, intent: {"status": "ok", "conclusion": "raiz 200; endpoints=3"},
    )
    job = _exploration_job()
    db = FakeDb()
    intent = _intent(state="running", intent_metadata={"type": "recon_bootstrap"})
    outcome = executor.execute_intent(db, job, intent)
    assert outcome["terminal"] == "done"
    facts_gravados = [o for o in db.added if isinstance(o, ScanFact)]
    assert facts_gravados and facts_gravados[0].negative is False


def test_emit_recon_bootstrap_idempotente():
    from app.models.models import OffensiveEndpoint, ScanIntent
    from app.services.exploration import loop

    job = _exploration_job()
    db = FakeDb({OffensiveEndpoint: [], ScanIntent: []})
    emitted = loop._emit_recon_bootstrap(db, job, planner_round=0)
    assert len(emitted) == 1
    metadata = dict(emitted[0].intent_metadata or {})
    assert metadata.get("type") == "recon_bootstrap"
    # Segunda chamada: o intent recon já existe → não reemite.
    db.rows_by_model[ScanIntent] = [emitted[0]]
    assert loop._emit_recon_bootstrap(db, job, planner_round=0) == []
    # Com superfície já persistida → não emite mesmo sem intent recon.
    db2 = FakeDb({
        OffensiveEndpoint: [SimpleNamespace(id=1, scan_job_id=1)],
        ScanIntent: [],
    })
    assert loop._emit_recon_bootstrap(db2, job, planner_round=0) == []


def test_finalize_completed_quando_todos_goals_met():
    from app.models.models import ScanIntent
    from app.services.exploration import loop

    job = _exploration_job()
    db = FakeDb({ScanIntent: [], ScanGoal: []})
    result = loop._finalize_if_settled(db, job, stall_rounds=0)
    assert result == {"settled": True, "outcome": "completed"}
    assert job.status == "completed"
    assert job.state_data["exploration"]["settled_reason"] == "all_goals_met"


def test_finalize_completed_with_gaps_em_stall_persistente():
    from app.models.models import ScanIntent
    from app.services.exploration import loop

    job = _exploration_job()
    db = FakeDb({
        ScanIntent: [],
        ScanGoal: [_goal(status="open", vuln_class="sqli")],
    })
    result = loop._finalize_if_settled(db, job, stall_rounds=6)
    assert result["settled"] is True and result["outcome"] == "completed_with_gaps"
    assert job.status == "completed_with_gaps"
    assert job.state_data["exploration"]["open_goals"]


def test_finalize_nao_settle_com_fronteira_ativa():
    from app.models.models import ScanIntent
    from app.services.exploration import loop

    job = _exploration_job()
    db = FakeDb({
        ScanIntent: [_intent(state="open")],
        ScanGoal: [_goal(status="open")],
    })
    result = loop._finalize_if_settled(db, job, stall_rounds=6)
    assert result == {"settled": False}
    assert job.status == "running"


def test_is_exploration_mode_flag():
    from app.services.exploration import loop

    assert loop.is_exploration_mode(_exploration_job()) is True
    assert loop.is_exploration_mode(_exploration_job(state_data={})) is False
    assert loop.is_exploration_mode(_exploration_job(state_data={"scan_engine": "langgraph"})) is False


def test_family_depth_fecha_com_prova_confirmada():
    goal = _goal(acceptance={"type": "family_depth", "scope": {"family": "sqli"}, "min_mechanisms": 3, "min_facts": 3})
    finding = SimpleNamespace(verification_status="confirmed", details={"vuln_family": "sqli"})
    db = FakeDb({Finding: [finding]})
    measured, met = goals.evaluate_goal_acceptance(db, goal)
    assert met and measured == 100.0


def test_family_depth_refuta_so_com_mecanismos_distintos():
    goal = _goal(acceptance={"type": "family_depth", "scope": {"family": "sqli"}, "min_mechanisms": 3, "min_facts": 3})
    intents = [
        _intent(state="done", family_id="sqli", mechanism_key=f"m{i}") for i in range(3)
    ]
    facts3 = [_fact(family_id="sqli", confidence="observed") for _ in range(3)]
    db = FakeDb({ScanIntent: intents, ScanFact: facts3, Finding: []})
    measured, met = goals.evaluate_goal_acceptance(db, goal)
    assert met and measured == 100.0

    # raso: 1 mecanismo / 1 fact NÃO fecha (fim do "provar ou refutar" com 1 probe)
    db_shallow = FakeDb({ScanIntent: intents[:1], ScanFact: facts3[:1], Finding: []})
    measured, met = goals.evaluate_goal_acceptance(db_shallow, goal)
    assert not met and measured < 100.0


# ── tool_intel (toolset com visão de RAG) ─────────────────────────────────────

from app.core.config import settings as executor_settings  # noqa: E402


def test_enriched_tool_catalog_mescla_rag_stats_e_cadeia(monkeypatch):
    from app.services.exploration import tool_intel

    monkeypatch.setattr(tool_intel, "_books_for_open_families", lambda db, sid: {
        "sqli": {
            "tools": ["sqlmap", "nuclei-sqli"],
            "techniques": [{"name": "error-based"}, {"name": "boolean-blind"}],
            "proof": {"signal": "tabelas enumeradas provam exfiltração"},
        },
    })
    monkeypatch.setattr(tool_intel, "_tool_stats_platform", lambda db: {"sqlmap": 7})
    monkeypatch.setattr(tool_intel, "_depth_chain", lambda: {"sqlmap": "sqlmap-schema-enum"})

    catalog = tool_intel.enriched_tool_catalog(FakeDb(), 1)

    sqlmap = catalog["sqlmap"]
    assert sqlmap["familias_que_serve"] == ["sqli"]
    assert sqlmap["rank_h1"] == 1
    assert "error-based" in sqlmap["tecnicas_h1"]
    assert sqlmap["sinal_de_prova"] == "tabelas enumeradas provam exfiltração"
    assert sqlmap["proximo_elo"] == "sqlmap-schema-enum"
    assert sqlmap["provas_plataforma"] == 7

    # rank 2 para a segunda tool do livro; sem stats nem cadeia os campos somem
    nuclei = catalog["nuclei-sqli"]
    assert nuclei["rank_h1"] == 2
    assert "provas_plataforma" not in nuclei
    assert "proximo_elo" not in nuclei

    # ferramenta fora de qualquer livro: só a descrição estática
    assert set(catalog["nikto"].keys()) == {"descricao"}


def test_tool_catalog_situational_fallback_estatico_quando_rag_falha(monkeypatch):
    from app.services.exploration import tool_intel

    monkeypatch.setattr(planner.settings, "exploration_tool_rag_enabled", True)

    def _boom(db, sid):
        raise RuntimeError("rag fora do ar")

    monkeypatch.setattr(tool_intel, "enriched_tool_catalog", _boom)
    assert planner._tool_catalog_for_situational(FakeDb(), 1) == planner.PLANNER_TOOL_CATALOG

    monkeypatch.setattr(planner.settings, "exploration_tool_rag_enabled", False)
    assert planner._tool_catalog_for_situational(FakeDb(), 1) == planner.PLANNER_TOOL_CATALOG


def test_prompt_mission_total_sem_hitl_e_sem_autocensura():
    prompt = planner.SYSTEM_PROMPT
    assert "NAO HA HUMANO NO LOOP" in prompt
    assert "SEM AUTOCENSURA" in prompt
    assert "TODAS as vulnerabilidades" in prompt
    assert "guardrail" in prompt


# ── loop throughput: dreno paralelo ───────────────────────────────────────────

def test_run_open_intents_serial_quando_workers_1(monkeypatch):
    intents = [_intent(id=i, state="open") for i in (1, 2, 3)]
    queue = list(intents)
    monkeypatch.setattr(
        executor, "claim_next_intent",
        lambda db, sid, owner="exploration-executor": queue.pop(0) if queue else None,
    )
    executed: list[int] = []
    monkeypatch.setattr(
        executor, "execute_intent",
        lambda db, job, intent, execution_context="external": (
            executed.append(intent.id) or {"intent_id": intent.id, "terminal": "done"}
        ),
    )
    monkeypatch.setattr(executor_settings, "exploration_parallel_executions", 1)
    monkeypatch.setattr(executor_settings, "exploration_drain_limit", 6)

    outcomes = executor.run_open_intents(FakeDb(), SimpleNamespace(id=1))
    assert executed == [1, 2, 3]
    assert [o["terminal"] for o in outcomes] == ["done", "done", "done"]


def test_run_open_intents_fronteira_vazia(monkeypatch):
    monkeypatch.setattr(executor, "claim_next_intent", lambda db, sid, owner="x": None)
    assert executor.run_open_intents(FakeDb(), SimpleNamespace(id=1)) == []


def test_run_open_intents_paralelo_commita_claims_e_roda_threads(monkeypatch):
    from app.db import session as session_mod
    from app.models.models import ScanJob

    intents = [_intent(id=i, state="open") for i in (1, 2, 3, 4)]
    queue = list(intents)
    monkeypatch.setattr(
        executor, "claim_next_intent",
        lambda db, sid, owner="exploration-executor": queue.pop(0) if queue else None,
    )
    monkeypatch.setattr(executor_settings, "exploration_parallel_executions", 3)
    monkeypatch.setattr(executor_settings, "exploration_drain_limit", 6)

    executed: list[int] = []

    def _fake_execute(db, job, intent, execution_context="external"):
        executed.append(intent.id)
        return {"intent_id": intent.id, "terminal": "done"}

    monkeypatch.setattr(executor, "execute_intent", _fake_execute)

    class ThreadDb(FakeDb):
        def get(self, model, pk):
            return next((r for r in self.rows_by_model.get(model, []) if getattr(r, "id", None) == pk), None)

        def close(self):
            return None

    thread_db = ThreadDb({ScanIntent: intents, ScanJob: [SimpleNamespace(id=1)]})
    monkeypatch.setattr(session_mod, "SessionLocal", lambda: thread_db)

    commits: list[bool] = []

    class MainDb(FakeDb):
        def commit(self):
            commits.append(True)
            super().commit()

    outcomes = executor.run_open_intents(MainDb(), SimpleNamespace(id=1))

    # os 4 intents foram drenados (1 commit dos claims antes das threads)
    assert sorted(executed) == [1, 2, 3, 4]
    assert len(outcomes) == 4
    assert commits, "claims precisam ser commitados antes do despacho paralelo"


# ── probes estilo ARTEX (catálogo, mapping, parsers, goals, executor) ─────────

def test_planner_catalog_tem_novos_probes():
    for tool in (
        "js-harvest-probe", "runtime-harvest-probe", "param-infer-probe",
        "waf-bypass-probe", "variant-replay-probe",
    ):
        assert tool in planner.PLANNER_TOOL_CATALOG


def test_kali_profile_mapping_novos_probes():
    import app.services.kali_executor as kx

    esperado = {
        "js-harvest-probe": "js_harvest_probe",
        "runtime-harvest-probe": "runtime_harvest_probe",
        "param-infer-probe": "param_infer_probe",
        "waf-bypass-probe": "waf_bypass_probe",
        "variant-replay-probe": "variant_replay_probe",
    }
    for tool, profile in esperado.items():
        assert kx.profile_for_tool(tool) == profile


def test_parser_waf_bypass_json():
    from app.services.family_test_runner import PARSERS, parser_name_for_tool

    parser = PARSERS[parser_name_for_tool("waf-bypass-probe")]
    stdout = '{"blocked": true, "bypassed": true, "bypasses": [{"technique": "url_encode", "status": 200}]}'
    proofs = parser(stdout)
    assert len(proofs) == 1
    assert proofs[0]["severity"] == "high"
    assert proofs[0]["template"] == "waf-bypass:url_encode"
    assert parser('{"blocked": true, "bypassed": false, "bypasses": []}') == []


def test_parser_variant_replay_json():
    from app.services.family_test_runner import PARSERS, parser_name_for_tool

    parser = PARSERS[parser_name_for_tool("variant-replay-probe")]
    stdout = '{"results": [{"technique": "case", "status": 200, "reflected": true}]}'
    proofs = parser(stdout)
    assert len(proofs) == 1
    assert proofs[0]["severity"] == "medium"
    assert parser('{"results": [{"technique": "case", "status": 403, "reflected": true}]}') == []


def test_parser_name_for_tool_mapeia_novos():
    from app.services.family_test_runner import parser_name_for_tool

    assert parser_name_for_tool("waf-bypass-probe") == "waf_bypass_json"
    assert parser_name_for_tool("variant-replay-probe") == "variant_replay_json"


def test_goals_materializa_waf_bypass_de_control_facts(monkeypatch):
    monkeypatch.setattr(goals, "_family_win_conditions_with_db", lambda db, fam: [])
    fact = _fact(summary="[controle] waf: cloudflare", intent_id=None)
    db = FakeDb({ScanFact: [fact]})
    created = goals.materialize_family_goals(db, SimpleNamespace(id=1))
    assert any(g.vuln_class == "waf_bypass" for g in created)
    goals_criados = [o for o in db.added if isinstance(o, ScanGoal)]
    assert any(g.vuln_class == "waf_bypass" and g.source == "family" for g in goals_criados)


def test_execute_intent_discovery_probe_nao_marca_negativo(monkeypatch):
    import app.services.kali_executor as kx
    from app.models.models import OffensiveEndpoint, OffensiveParameter

    stdout = (
        '{"type":"endpoint","method":"GET","path":"/api/users"}\n'
        '{"type":"param","path":"/api/users","fields":["id","name"]}\n'
        '{"type":"summary","endpoints":1}'
    )
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": f"{tool} {target}",
            "stdout": stdout, "duration_seconds": 1.0,
        },
    )
    intent = _intent(
        state="running", family_id="recon",
        intent_metadata={"type": "kali_action", "action": {"tool": "js-harvest-probe", "target": "http://t", "args": []}},
    )
    db = FakeDb()
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "done"
    facts_created = [o for o in db.added if isinstance(o, ScanFact)]
    assert facts_created and all(f.negative is False for f in facts_created)
    endpoints = [o for o in db.added if isinstance(o, OffensiveEndpoint)]
    assert endpoints and "/api/users" in endpoints[0].url
    params = [o for o in db.added if isinstance(o, OffensiveParameter)]
    assert {p.name for p in params} == {"id", "name"}


def test_waf_bypass_familia_canonica():
    from app.services.test_families import CANONICAL_FAMILY_IDS
    from app.services.vuln_family import classify_family

    assert "waf_bypass" in CANONICAL_FAMILY_IDS
    assert classify_family(title="WAF bypass confirmado no endpoint") == "waf_bypass"


# ── assets externos declarados pela aplicação (fluxo ARTEX cloud-asset) ──────

def test_execute_intent_js_harvest_registra_asset_externo_e_expande_escopo(monkeypatch):
    import app.services.kali_executor as kx
    from app.models.models import OffensiveAsset, ScanJob
    from app.services.exploration import admission

    stdout = (
        '{"type":"endpoint","method":"GET","path":"/api/users"}\n'
        '{"type":"external_ref","host":"svc-externo.examplecloud.io",'
        '"url":"https://svc-externo.examplecloud.io/api/v1","context":"fetch(baseUrl)"}\n'
        '{"type":"summary","endpoints":1,"external_refs":1}'
    )
    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": f"{tool} {target}",
            "stdout": stdout, "duration_seconds": 1.0,
        },
    )
    intent = _intent(
        state="running", family_id="recon",
        intent_metadata={"type": "kali_action", "action": {"tool": "js-harvest-probe", "target": "http://t", "args": []}},
    )
    db = FakeDb({ScanJob: [SimpleNamespace(id=1, target_query="http://t")]})
    out = executor.execute_intent(db, SimpleNamespace(id=1), intent)
    assert out["terminal"] == "done"
    assets = [o for o in db.added if isinstance(o, OffensiveAsset)]
    assert len(assets) == 1
    assert assets[0].host == "svc-externo.examplecloud.io"
    assert assets[0].asset_type == "related_external"
    assert assets[0].in_scope is True
    facts_created = [o for o in db.added if isinstance(o, ScanFact)]
    assert any("[asset_externo]" in str(f.summary or "") for f in facts_created)
    # admission passa a aceitar intents contra o host externo declarado
    db.rows_by_model[OffensiveAsset] = assets
    assert admission._target_in_scope(db, 1, "https://svc-externo.examplecloud.io/api/v1") is True
    assert admission._target_in_scope(db, 1, "https://nao-declarado.example.io/") is False


def test_scan_scope_inclui_assets_externos_declarados():
    from app.models.models import OffensiveAsset, ScanJob
    from app.services.scan_scope import authorized_scope_for_scan

    externo = OffensiveAsset(
        scan_job_id=1, asset_type="related_external",
        host="svc-externo.examplecloud.io",
        url="https://svc-externo.examplecloud.io/api", in_scope=True,
    )
    web = OffensiveAsset(scan_job_id=1, asset_type="web", host="outro-host.io", in_scope=True)
    db = FakeDb({
        ScanJob: [SimpleNamespace(id=1, target_query="http://alvo.com")],
        OffensiveAsset: [externo, web],
    })
    scope = authorized_scope_for_scan(db, 1)
    assert "alvo.com" in scope
    assert "svc-externo.examplecloud.io" in scope
    assert "outro-host.io" not in scope  # só related_external expande o escopo


def test_situational_expoe_assets_externos_para_llm():
    from app.models.models import OffensiveAsset

    asset = OffensiveAsset(
        scan_job_id=1, asset_type="related_external",
        host="svc-externo.examplecloud.io",
        url="https://svc-externo.examplecloud.io/api", in_scope=True,
        source_tool="js-harvest-probe",
        asset_metadata={"context": "fetch(baseUrl)"},
    )
    db = FakeDb({OffensiveAsset: [asset]})
    job = SimpleNamespace(id=1, target_query="http://t", status="running", state_data={})
    situational = planner.build_situational(db, job)
    hosts = [a["host"] for a in situational["assets_externos"]]
    assert hosts == ["svc-externo.examplecloud.io"]


def test_situational_expoe_taxonomia_das_familias_com_goal_aberto():
    db = FakeDb({ScanGoal: [_goal(status="open", vuln_class="xss")], ScanIntent: []})
    job = SimpleNamespace(id=1, target_query="http://t", status="running", state_data={})
    situational = planner.build_situational(db, job)
    taxonomia = situational["taxonomia"]
    assert len(taxonomia) == 1
    assert taxonomia[0]["family"] == "xss"
    assert any(t.startswith("WSTG-INJT-01") for t in taxonomia[0]["wstg_tests"])
    assert any(c.startswith("CWE-79") for c in taxonomia[0]["cwe"])


# ── harvest bootstrap (loop) ────────────────────────────────────────────────

def _endpoint(**kw):
    base = dict(
        id=1, scan_job_id=1, url="http://t/", normalized_url="http://t/",
        method="GET", status_code=200, content_type="text/html",
        source_tool="exploration-recon", discovered_from="http://t/",
        confidence=70, tags=[], created_at=datetime.now(), updated_at=datetime.now(),
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_harvest_bootstrap_sem_superficie_nao_emite():
    from app.models.models import OffensiveEndpoint
    from app.services.exploration import loop as expl_loop

    db = FakeDb({OffensiveEndpoint: [], ScanIntent: []})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    assert expl_loop._emit_harvest_bootstrap(db, job, planner_round=0) == []


def test_harvest_bootstrap_emite_probes_apos_recon():
    from app.models.models import OffensiveEndpoint
    from app.services.exploration import loop as expl_loop

    db = FakeDb({OffensiveEndpoint: [_endpoint()], ScanIntent: []})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    admitted = expl_loop._emit_harvest_bootstrap(db, job, planner_round=0)
    tools = sorted(
        str(dict(i.intent_metadata or {}).get("action", {}).get("tool"))
        for i in admitted
    )
    assert tools == ["js-harvest-probe", "runtime-harvest-probe"]
    assert all(i.state == "open" for i in admitted)


def test_harvest_bootstrap_idempotente_com_intent_existente():
    from app.models.models import OffensiveEndpoint
    from app.services.exploration import loop as expl_loop

    existing = _intent(
        intent_metadata={"type": "kali_action", "action": {"tool": "js-harvest-probe", "target": "http://t", "args": []}},
    )
    db = FakeDb({OffensiveEndpoint: [_endpoint()], ScanIntent: [existing]})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    assert expl_loop._emit_harvest_bootstrap(db, job, planner_round=0) == []


def test_escalada_pos_negativo_nuclei_sqli_vai_para_sqlmap(monkeypatch):
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": f"{tool} {target}",
            "stdout": "no issues found", "duration_seconds": 5.0,
        },
    )
    intent = _intent(
        state="running",
        family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/rest/products/search?q=x", "args": []}},
    )
    db = FakeDb()
    job = SimpleNamespace(id=1)
    out = executor.execute_intent(db, job, intent)
    assert out["terminal"] == "done"
    escalated = [
        o for o in db.added
        if isinstance(o, ScanIntent)
        and str(dict(o.intent_metadata or {}).get("action", {}).get("tool")) == "sqlmap"
    ]
    assert escalated, "negativo parametrizado deveria emitir escalada sqlmap"
    assert escalated[0].state == "open"


def test_escalada_pos_negativo_nao_dispara_sem_parametro(monkeypatch):
    import app.services.kali_executor as kx

    monkeypatch.setattr(
        kx, "execute_via_kali",
        lambda tool, target, **kwargs: {
            "status": "executed", "command": f"{tool} {target}",
            "stdout": "no issues found", "duration_seconds": 5.0,
        },
    )
    intent = _intent(
        state="running",
        family_id="sqli",
        surface={"url": "http://t/pagina", "method": "GET"},
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/pagina", "args": []}},
    )
    db = FakeDb()
    job = SimpleNamespace(id=1)
    out = executor.execute_intent(db, job, intent)
    assert out["terminal"] == "done"
    escalated = [
        o for o in db.added
        if isinstance(o, ScanIntent)
        and str(dict(o.intent_metadata or {}).get("action", {}).get("tool")) == "sqlmap"
    ]
    assert escalated == []


def test_pivot_mecanico_cobre_superficie_parametrizada_nao_testada():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep_redirect = _endpoint(id=1, url="http://t/redirect?to=x", normalized_url="http://t/redirect")
    ep_search = _endpoint(id=2, url="http://t/rest/products/search", normalized_url="http://t/rest/products/search")
    param = SimpleNamespace(id=1, scan_job_id=1, endpoint_id=2, name="q", location="query", sample_value="", source_tool="js-harvest-probe")
    covered = _intent(
        state="done",
        family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/redirect?to=x", "args": []}},
    )
    goal = _goal(id=7, status="open", vuln_class="sqli")
    db = FakeDb({
        OffensiveEndpoint: [ep_redirect, ep_search],
        OffensiveParameter: [param],
        ScanIntent: [covered],
        ScanGoal: [goal],
    })
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    admitted = expl_loop._emit_pivot_intents(db, job, planner_round=10)
    assert len(admitted) == 1
    action = dict(admitted[0].intent_metadata or {}).get("action", {})
    assert action.get("tool") == "nuclei-sqli"
    assert action.get("target") == "http://t/rest/products/search?q=1"
    assert admitted[0].goal_id == 7


def test_pivot_mecanico_sem_superficie_livre_retorna_vazio():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep = _endpoint(id=1, url="http://t/redirect?to=x", normalized_url="http://t/redirect")
    covered = _intent(
        family_id="sqli",
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/redirect?to=x", "args": []}},
    )
    goal = _goal(id=7, status="open", vuln_class="sqli")
    db = FakeDb({OffensiveEndpoint: [ep], OffensiveParameter: [], ScanIntent: [covered], ScanGoal: [goal]})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    assert expl_loop._emit_pivot_intents(db, job, planner_round=3) == []


def test_pivot_mecanico_ignora_goal_sem_tool_mapeada():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep = _endpoint(id=1, url="http://t/rest/products/search", normalized_url="http://t/rest/products/search")
    param = SimpleNamespace(id=1, scan_job_id=1, endpoint_id=1, name="q", location="query", sample_value="", source_tool="x")
    goal = _goal(id=7, status="open", vuln_class="business_logic")
    db = FakeDb({OffensiveEndpoint: [ep], OffensiveParameter: [param], ScanIntent: [], ScanGoal: [goal]})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    assert expl_loop._emit_pivot_intents(db, job, planner_round=3) == []


def test_parse_sqlmap_vulnerable_extrai_injection_points():
    from app.services.family_test_runner import PARSERS, parser_name_for_tool

    stdout = """
[21:50:30] [INFO] testing connection to the target URL
GET parameter 'q' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 160 HTTP(s) requests:
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=') AND 2381=2381 AND ('buKq' LIKE 'buKq

    Type: error-based
    Title: SQLite >= 3.9 AND error-based
    Payload: q=') AND 2666=JSON_EXTRACT('x') AND ('xCiD' LIKE 'xCiD
---
back-end DBMS: SQLite
"""
    assert parser_name_for_tool("sqlmap") == "sqlmap_vulnerable"
    assert parser_name_for_tool("sqlmap-schema-enum") == "sqlmap_tables"
    proofs = PARSERS["sqlmap_vulnerable"](stdout)
    assert len(proofs) == 2
    assert proofs[0]["template"] == "sqlmap-injection:boolean-based blind"
    assert "2381=2381" in proofs[0]["matched_at"]


def test_parse_sqlmap_vulnerable_sem_prova_retorna_vazio():
    from app.services.family_test_runner import PARSERS

    assert PARSERS["sqlmap_vulnerable"]("[INFO] testing connection to the target URL\n[*] ending") == []


def test_pivot_familia_faminta_dispara_sem_stall():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep = _endpoint(id=2, url="http://t/rest/products/search", normalized_url="http://t/rest/products/search")
    param = SimpleNamespace(id=1, scan_job_id=1, endpoint_id=2, name="q", location="query", sample_value="", source_tool="x")
    # família sqli trabalhada na rodada 10 (recente); idor nunca trabalhada
    sqli_recent = _intent(
        id=5, state="done", family_id="sqli", planner_round=10,
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/rest/products/search?q=1", "args": []}},
    )
    goals = [_goal(id=7, status="open", vuln_class="sqli"), _goal(id=8, status="open", vuln_class="idor")]
    db = FakeDb({
        OffensiveEndpoint: [ep], OffensiveParameter: [param],
        ScanIntent: [sqli_recent], ScanGoal: goals,
    })
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    admitted = expl_loop._emit_pivot_intents(db, job, planner_round=11)
    # sqli trabalhada na rodada 10 (janela 3) => sem pivot; idor faminta => pivot
    assert len(admitted) == 1
    assert admitted[0].family_id == "idor"
    assert dict(admitted[0].intent_metadata or {}).get("action", {}).get("tool") == "nuclei-idor"


def test_pivot_familia_com_intent_antigo_volta_a_ficar_faminta():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep = _endpoint(id=2, url="http://t/rest/products/search", normalized_url="http://t/rest/products/search")
    param = SimpleNamespace(id=1, scan_job_id=1, endpoint_id=2, name="q", location="query", sample_value="", source_tool="x")
    old = _intent(
        id=5, state="done", family_id="sqli", planner_round=2,
        intent_metadata={"type": "kali_action", "action": {"tool": "nuclei-sqli", "target": "http://t/redirect?to=x", "args": []}},
    )
    goal = _goal(id=7, status="open", vuln_class="sqli")
    db = FakeDb({OffensiveEndpoint: [ep], OffensiveParameter: [param], ScanIntent: [old], ScanGoal: [goal]})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    admitted = expl_loop._emit_pivot_intents(db, job, planner_round=10)
    assert len(admitted) == 1
    assert dict(admitted[0].intent_metadata or {}).get("action", {}).get("target") == "http://t/rest/products/search?q=1"


def test_pivot_prioriza_rota_de_api_sobre_redirect():
    from app.models.models import OffensiveEndpoint, OffensiveParameter
    from app.services.exploration import loop as expl_loop

    ep_redirect = _endpoint(id=1, url="http://t/redirect?to=x", normalized_url="http://t/redirect")
    ep_search = _endpoint(id=2, url="http://t/rest/products/search", normalized_url="http://t/rest/products/search")
    params = [
        SimpleNamespace(id=1, scan_job_id=1, endpoint_id=1, name="to", location="query", sample_value="", source_tool="x"),
        SimpleNamespace(id=2, scan_job_id=1, endpoint_id=2, name="q", location="query", sample_value="", source_tool="x"),
    ]
    goal = _goal(id=7, status="open", vuln_class="sqli")
    db = FakeDb({OffensiveEndpoint: [ep_redirect, ep_search], OffensiveParameter: params, ScanIntent: [], ScanGoal: [goal]})
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    admitted = expl_loop._emit_pivot_intents(db, job, planner_round=5)
    assert len(admitted) == 1
    target = dict(admitted[0].intent_metadata or {}).get("action", {})
    assert str(target.get("target") or "").startswith("http://t/rest/products/search?")
    assert "q=1" in str(target.get("target") or "")


# ── visão ARTEX: knowledge lookup, técnica WSTG e skill index ─────────────────

def test_parse_planner_response_knowledge_queries():
    resp = planner.parse_planner_response(
        '{"knowledge_queries": [{"source": "wstg", "query": "WSTG-INJT-05"}, '
        '{"source": "cwe", "query": "89"}, {"source": "attack", "query": "T1190"}, '
        '{"source": "wstg", "query": "extra"}]}'
    )
    assert resp["intents"] == []
    assert len(resp["knowledge_queries"]) == 3  # MAX_KNOWLEDGE_QUERIES
    assert resp["knowledge_queries"][0]["source"] == "wstg"
    both = planner.parse_planner_response('{"intents": [{"summary": "a"}], "knowledge_queries": []}')
    assert both["intents"] == [{"summary": "a"}]
    assert planner.parse_planner_output('{"intents": [{"summary": "a"}]}') == [{"summary": "a"}]
    assert planner.parse_planner_response("lixo") == {"intents": [], "knowledge_queries": []}


def test_answer_knowledge_queries_resolve_pack_embutido():
    answers = planner._answer_knowledge_queries([
        {"source": "wstg", "query": "WSTG-INJT-05"},
        {"source": "cwe", "query": "sql injection"},
        {"source": "bogus", "query": "x"},
    ])
    assert answers[0]["matches"][0]["id"] == "WSTG-INJT-05"
    assert any(m["id"] == "CWE-89" for m in answers[1]["matches"])
    assert answers[2]["erro"] == "fonte_invalida"


def test_system_prompt_traz_skill_index_e_regras_artex():
    assert "sqli: SQL Injection (SQLi)" in planner.SYSTEM_PROMPT
    assert "a skill vence" in planner.SYSTEM_PROMPT
    assert "knowledge_queries" in planner.SYSTEM_PROMPT
    assert "action.technique" in planner.SYSTEM_PROMPT


def test_admission_registra_technique_conhecida_e_descarta_alucinada():
    db = FakeDb()
    admitted, _ = _admit(db, [{
        "summary": "sqli metodologico", "family_id": "sqli",
        "surface": {"url": "http://t/a?x=1", "method": "GET", "param": "x"},
        "action": {"tool": "nuclei-sqli", "target": "http://t/a?x=1", "args": [], "technique": "wstg-injt-04"},
    }])
    assert len(admitted) == 1
    action = dict(admitted[0].intent_metadata or {}).get("action", {})
    assert action.get("technique") == "WSTG-INJT-04"  # normalizado p/ upper

    admitted2, _ = _admit(FakeDb(), [{
        "summary": "tecnica alucinada", "family_id": "sqli",
        "surface": {"url": "http://t/b?x=1", "method": "GET", "param": "x"},
        "action": {"tool": "nuclei-sqli", "target": "http://t/b?x=1", "args": [], "technique": "WSTG-XXXX-99"},
    }])
    assert len(admitted2) == 1  # tecnica desconhecida nao mata o intent
    action2 = dict(admitted2[0].intent_metadata or {}).get("action", {})
    assert "technique" not in action2


def test_technique_coverage_marca_pendentes_e_exercitadas():
    used = _intent(
        state="done", family_id="sqli",
        intent_metadata={"action": {"tool": "sqlmap", "target": "http://t/a?x=1", "technique": "WSTG-INJT-04"}},
    )
    goal = _goal(id=3, status="open", vuln_class="sqli")
    db = FakeDb({ScanIntent: [used], ScanGoal: [goal]})
    out = planner._technique_coverage_for_goals(db, 1)
    assert out == [{"family": "sqli", "exercitadas": ["WSTG-INJT-04"], "pendentes": []}]

    db2 = FakeDb({ScanIntent: [], ScanGoal: [goal]})
    out2 = planner._technique_coverage_for_goals(db2, 1)
    assert out2[0]["exercitadas"] == []
    assert out2[0]["pendentes"] == ["WSTG-INJT-04"]


def test_situational_inclui_tecnicas_pendentes():
    goal = _goal(id=4, status="open", vuln_class="sqli")
    job = SimpleNamespace(id=1, target_query="http://t", state_data={}, status="running")
    db = FakeDb({ScanGoal: [goal], ScanIntent: []})
    situational = planner.build_situational(db, job)
    assert "tecnicas_pendentes" in situational
    fams = {item["family"] for item in situational["tecnicas_pendentes"]}
    assert "sqli" in fams


# ── agentic-probe: worker multi-turn (profundidade ARTEX) ─────────────────────

def test_agentic_http_bloqueia_fora_de_escopo_e_payload_destrutivo():
    from app.models.models import ScanJob
    from app.services.exploration import agentic_probe

    job_row = SimpleNamespace(id=1, target_query="http://t")
    db = FakeDb({ScanJob: [job_row]})
    out = agentic_probe._execute_http_request(db, 1, {"method": "GET", "url": "http://evil.example/"}, {})
    assert out["error"] == "target_out_of_scope"
    out = agentic_probe._execute_http_request(db, 1, {"method": "GET", "url": "http://t/a?x=1;id"}, {})
    assert out["error"] == "guardrail:shell_metachar_na_url"
    out = agentic_probe._execute_http_request(db, 1, {"method": "POST", "url": "http://t/a", "body": "x=1; DROP TABLE users"}, {})
    assert out["error"] == "guardrail:payload_destrutivo"
    out = agentic_probe._execute_http_request(db, 1, {"method": "TRACE", "url": "http://t/a"}, {})
    assert out["error"] == "metodo_nao_permitido:TRACE"


def test_agentic_probe_report_finding_ancorado(monkeypatch):
    from app.services.exploration import agentic_probe
    from app.services import findings_extractor

    class _Resp:
        status_code = 500
        content = b"SQLite error: near"
        text = "SQLite error: near \"'\": syntax error"
        headers = {"Content-Type": "text/html"}

    monkeypatch.setattr(agentic_probe.requests, "request", lambda *a, **k: _Resp())
    captured = {}

    def _fake_persist(db, job, raw, **kw):
        captured["raw"] = raw
        return 1

    monkeypatch.setattr(findings_extractor, "persist_finding_dicts", _fake_persist)
    steps = iter([
        {"action": "http_request", "method": "GET", "url": "http://t/rest/search?q='", "expect": "erro SQL"},
        {"action": "report_finding", "title": "SQLi em q", "severity": "critical", "cwe": "CWE-89", "turn": 1, "why": "erro SQLite com quote"},
        {"action": "conclude", "summary": "SQLi provada por erro"},
    ])
    monkeypatch.setattr(agentic_probe, "_call_worker_llm", lambda situational: next(steps))

    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    intent = _intent(intent_metadata={"action": {"tool": "agentic-probe", "target": "http://t/rest/search?q=test"}})
    db = FakeDb()
    result = agentic_probe.run_agentic_probe(db, job, intent)
    assert result["status"] == "executed"
    assert result["findings_persisted"] == 1
    assert result["turns"] == 3
    evidence = captured["raw"][0]["details"]["evidence"]
    assert "status=500" in evidence and "GET" in evidence


def test_agentic_probe_finding_sem_ancora_e_descartado(monkeypatch):
    from app.services.exploration import agentic_probe
    from app.services import findings_extractor

    calls = []
    monkeypatch.setattr(
        findings_extractor, "persist_finding_dicts",
        lambda *a, **k: calls.append(1) or 1,
    )
    steps = iter([
        {"action": "report_finding", "title": "alucinado", "severity": "high", "turn": 9, "why": "sem request"},
        {"action": "conclude", "summary": "nada provado"},
    ])
    monkeypatch.setattr(agentic_probe, "_call_worker_llm", lambda situational: next(steps))
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    intent = _intent(intent_metadata={"action": {"tool": "agentic-probe", "target": "http://t/a"}})
    result = agentic_probe.run_agentic_probe(FakeDb(), job, intent)
    assert result["findings_persisted"] == 0
    assert not calls  # finding sem request real nunca chega ao pipeline


def test_agentic_probe_knowledge_lookup_no_loop(monkeypatch):
    from app.services.exploration import agentic_probe

    steps = iter([
        {"action": "knowledge_lookup", "source": "wstg", "query": "WSTG-INJT-04"},
        {"action": "conclude", "summary": "metodologia consultada"},
    ])
    monkeypatch.setattr(agentic_probe, "_call_worker_llm", lambda situational: next(steps))
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    intent = _intent(intent_metadata={"action": {"tool": "agentic-probe", "target": "http://t/a"}})
    result = agentic_probe.run_agentic_probe(FakeDb(), job, intent)
    assert "metodologia consultada" in result["conclusion"]


def test_admission_aceita_agentic_probe_sem_profile_kali():
    admitted, rejected = _admit(FakeDb(), [{
        "summary": "probing manual", "family_id": "sqli",
        "surface": {"url": "http://t/a?x=1", "method": "GET", "param": "x"},
        "action": {"tool": "agentic-probe", "target": "http://t/a?x=1", "args": [], "technique": "WSTG-INJT-04"},
    }])
    assert not rejected
    action = dict(admitted[0].intent_metadata or {}).get("action", {})
    assert action.get("tool") == "agentic-probe"
    assert action.get("technique") == "WSTG-INJT-04"


def test_executor_escalada_negativo_sqlmap_para_agentic():
    from app.services.exploration import executor as ex

    assert ex.ESCALATE_ON_NEGATIVE["sqlmap"] == "agentic-probe"
    assert ex.ESCALATE_ON_NEGATIVE["dalfox"] == "agentic-probe"


def test_recon_bootstrap_retenta_quando_todos_blocked():
    from app.services.exploration import loop as expl_loop

    blocked = _intent(
        state="blocked", family_id=None,
        surface={"url": "http://t", "method": "GET"},
        intent_metadata={"type": "recon_bootstrap"},
    )
    job = SimpleNamespace(id=1, target_query="http://t", state_data={})
    db = FakeDb({ScanIntent: [blocked]})
    admitted = expl_loop._emit_recon_bootstrap(db, job, planner_round=2)
    assert len(admitted) == 1  # retry emitido (a admissão impõe o teto)

    running = _intent(
        state="running", family_id=None,
        surface={"url": "http://t", "method": "GET"},
        intent_metadata={"type": "recon_bootstrap"},
    )
    db2 = FakeDb({ScanIntent: [running]})
    assert expl_loop._emit_recon_bootstrap(db2, job, planner_round=2) == []
