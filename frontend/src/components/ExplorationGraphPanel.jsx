import { useCallback, useEffect, useMemo, useState } from "react";
import client from "../api/client";

// Painel do grafo de exploração (Exploration Layer): goals com medida
// quantitativa, intents por estado rico, facts observed/inferred e eventos
// que acordaram o planner. Usado no mapa de endpoints e na aba de findings.

const INTENT_STATE = {
  open:      { color: "var(--sev-info-solid)",      label: "Aberto" },
  running:   { color: "var(--sev-high-solid)",      label: "Executando" },
  done:      { color: "var(--sev-low-solid)",       label: "Concluído" },
  exhausted: { color: "var(--sev-medium-solid)",    label: "Exaurido (parcial)" },
  blocked:   { color: "var(--ink-muted)",           label: "Bloqueado" },
  stopped:   { color: "var(--ink-muted)",           label: "Parado" },
  paused:    { color: "var(--ink-muted)",           label: "Pausado" },
};

const FACT_CONFIDENCE = {
  observed: { label: "observado", color: "var(--sev-low-solid)" },
  inferred: { label: "inferido", color: "var(--sev-medium-solid)" },
};

function Badge({ color, children }) {
  return (
    <span
      className="sk-mono"
      style={{
        fontSize: 8.5, fontWeight: 700, color,
        border: `1px solid ${color}`, borderRadius: 4, padding: "0 5px",
        whiteSpace: "nowrap",
      }}
    >
      {children}
    </span>
  );
}

function GoalRow({ goal }) {
  const met = goal.status === "met";
  const acc = goal.acceptance || {};
  return (
    <div
      style={{
        border: `1px solid ${met ? "var(--sev-low-border)" : "var(--line)"}`,
        background: met ? "var(--sev-low-bg)" : "var(--surface-soft)",
        borderRadius: 8, padding: "6px 10px", marginBottom: 6,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <Badge color={met ? "var(--sev-low-solid)" : "var(--sev-high-solid)"}>
          {met ? "PROVADO" : "ABERTO"}
        </Badge>
        <Badge color="var(--ink-muted)">{goal.source}</Badge>
        {goal.vuln_class && <Badge color="var(--brand-500)">{goal.vuln_class}</Badge>}
        <span style={{ fontSize: 10.5, color: "var(--ink)", fontWeight: 600 }}>{goal.text}</span>
      </div>
      <div className="sk-mono" style={{ fontSize: 9, color: "var(--ink-muted)", marginTop: 3 }}>
        aceitação: {acc.type || "—"}
        {acc.threshold != null ? ` · alvo ${acc.threshold}` : ""}
        {acc.min_observed_facts != null ? ` · min ${acc.min_observed_facts} facts observados` : ""}
        {acc.min_mechanisms != null ? ` · prova confirmada OU ≥${acc.min_mechanisms} mecanismos + ≥${acc.min_facts} facts para refutar` : ""}
        {" · medido: "}{goal.measured}
        {goal.evidence_ref ? ` · prova: ${goal.evidence_ref}` : ""}
      </div>
    </div>
  );
}

function IntentRow({ intent }) {
  const cfg = INTENT_STATE[intent.state] || INTENT_STATE.open;
  return (
    <div style={{ borderBottom: "1px solid var(--line-soft)", padding: "5px 0" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <Badge color={cfg.color}>{cfg.label}</Badge>
        {intent.family_id && <Badge color="var(--brand-500)">{intent.family_id}</Badge>}
        {intent.action?.tool && <Badge color="var(--sev-medium-solid)">⚒ {intent.action.tool}</Badge>}
        <span style={{ fontSize: 10, color: "var(--ink)" }}>{intent.summary}</span>
      </div>
      <div className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)", marginTop: 2 }}>
        {intent.action?.target
          ? `alvo: ${intent.action.target}${intent.action.args?.length ? ` ${intent.action.args.join(" ")}` : ""}`
          : `${intent.surface?.method || "GET"} ${intent.surface?.url || "—"}${intent.surface?.param ? ` · param=${intent.surface.param}` : ""}`}
        {` · owner=${intent.owner} · round=${intent.planner_round}`}
        {intent.continue_count ? ` · continue=${intent.continue_count}` : ""}
        {intent.retry_count ? ` · retry=${intent.retry_count}` : ""}
      </div>
      {intent.output_conclusion && (
        <div style={{ fontSize: 9, color: "var(--ink-muted)", marginTop: 2, fontStyle: "italic" }}>
          conclusão: {intent.output_conclusion}
        </div>
      )}
      {intent.blocked_reason && (
        <div style={{ fontSize: 9, color: "var(--sev-critical-solid)", marginTop: 2 }}>
          bloqueado: {intent.blocked_reason}
        </div>
      )}
    </div>
  );
}

function FactRow({ fact }) {
  const cfg = FACT_CONFIDENCE[fact.confidence] || FACT_CONFIDENCE.observed;
  return (
    <div style={{ borderBottom: "1px solid var(--line-soft)", padding: "4px 0" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <Badge color={cfg.color}>{cfg.label}</Badge>
        {fact.negative && <Badge color="var(--sev-medium-solid)">negativo</Badge>}
        {fact.family_id && <Badge color="var(--brand-500)">{fact.family_id}</Badge>}
        <span style={{ fontSize: 10, color: "var(--ink)" }}>{fact.summary}</span>
      </div>
      {fact.detail && (
        <div className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)", marginTop: 2 }}>
          {fact.detail}
        </div>
      )}
      {fact.evidence && (
        <div className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)", marginTop: 2, opacity: 0.85 }}>
          evidência: {fact.evidence}
        </div>
      )}
    </div>
  );
}

// Linha de ataque: a narrativa cronológica do fluxo attacker — cada decisão do
// planner, cada intent concluído e cada fact na ordem em que aconteceram.
const ATTACK_LINE_STYLE = {
  planner_round: { color: "var(--brand-500)", label: "planner" },
  intent_done: { color: "var(--sev-low-solid)", label: "intent concluído" },
  intent_exhausted: { color: "var(--sev-medium-solid)", label: "intent exaurido" },
  fact: { color: "var(--sev-info-solid)", label: "fact" },
  goal_proven: { color: "var(--sev-low-solid)", label: "goal provado" },
  recon: { color: "var(--sev-info-solid)", label: "recon" },
};

function AttackLineRow({ event }) {
  const cfg = ATTACK_LINE_STYLE[event.kind] || { color: "var(--ink-muted)", label: event.kind };
  let detail = event.detail || "";
  if (event.kind === "planner_round") {
    try {
      const parsed = JSON.parse(detail);
      detail = `rodada ${parsed.round}: ${parsed.llm_used ? "LLM" : "determinístico"} · ` +
        `${parsed.admitted} admitidos · ${parsed.rejected} rejeitados` +
        (parsed.goals_proven?.length ? ` · goals provados: ${parsed.goals_proven.join(", ")}` : "");
    } catch { /* detail não-JSON: mostra como veio */ }
  }
  return (
    <div style={{ display: "flex", gap: 8, borderBottom: "1px solid var(--line-soft)", padding: "4px 0" }}>
      <span className="sk-mono" style={{ fontSize: 8, color: "var(--ink-muted)", minWidth: 120 }}>
        {event.created_at}
      </span>
      <Badge color={cfg.color}>{cfg.label}</Badge>
      <span style={{ fontSize: 9.5, color: "var(--ink)" }}>{detail}</span>
    </div>
  );
}

export default function ExplorationGraphPanel({ scanId, scanStatus }) {
  const [data, setData] = useState(null);
  const [section, setSection] = useState("attack");

  const load = useCallback(async () => {
    if (!scanId) return;
    try {
      const { data: d } = await client.get(`/api/exploration/scans/${scanId}/graph`, { _skipToast: true });
      setData(d);
    } catch { /* painel complementar — scan pode não ter grafo ainda */ }
  }, [scanId]);

  useEffect(() => { setData(null); load(); }, [load]);

  useEffect(() => {
    if (!scanId) return undefined;
    if (!["queued", "running", "retrying"].includes(String(scanStatus || "").toLowerCase())) return undefined;
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [scanId, scanStatus, load]);

  const goals = useMemo(() => (Array.isArray(data?.goals) ? data.goals : []), [data]);
  const intents = useMemo(() => (Array.isArray(data?.intents) ? data.intents : []), [data]);
  const facts = useMemo(() => (Array.isArray(data?.facts) ? data.facts : []), [data]);
  const events = useMemo(() => (Array.isArray(data?.events) ? data.events : []), [data]);
  const todos = useMemo(() => (Array.isArray(data?.todos) ? data.todos : []), [data]);
  // Events vêm do mais novo para o mais antigo — a linha de ataque é cronológica.
  const attackLine = useMemo(() => [...events].reverse(), [events]);
  const byState = data?.intents_by_state || {};
  const evidence = data?.evidence || {};
  const explorationState = data?.exploration_state || {};
  const session = explorationState.session || null;
  const signalCount = facts.filter((f) => String(f.summary || "").toLowerCase().startsWith("sinal ")).length;
  const controlCount = facts.filter((f) => String(f.summary || "").startsWith("[controle]")).length;
  const attackerMode = String(data?.scan_engine || "") === "exploration";

  if (!scanId) return null;
  if (!data) {
    return (
      <section className="panel p-6" style={{ marginBottom: 10 }}>
        <div className="sk-eyebrow" style={{ marginBottom: 6 }}>Grafo de exploração</div>
        <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Carregando grafo…</div>
      </section>
    );
  }

  const tabButton = (id, label, count) => (
    <button
      key={id}
      type="button"
      onClick={() => setSection(id)}
      style={{
        fontSize: 9.5, fontWeight: section === id ? 700 : 400, cursor: "pointer",
        color: section === id ? "#fff" : "var(--ink-muted)",
        background: section === id ? "var(--brand-500)" : "transparent",
        border: "1px solid var(--line)", borderRadius: 6, padding: "2px 8px",
      }}
    >
      {label}{count != null ? ` (${count})` : ""}
    </button>
  );

  return (
    <section className="panel p-6" style={{ marginBottom: 10 }}>
      <div className="sk-eyebrow" style={{ marginBottom: 6 }}>
        Grafo de exploração — goals → intents → facts
      </div>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 8 }}>
        <span className="sk-mono" style={{ fontSize: 9, color: "var(--ink-muted)" }}>
          {attackerMode ? "fluxo attacker — o grafo dirige o scan" : "pipeline faseado + grafo observador"}
          {" · "}planner {data.planner_enabled ? "LLM ativo" : "modo determinístico"}
          {" · "}rodada {(data.exploration_state || {}).planner_round || 0}
          {(data.exploration_state || {}).stall_rounds ? ` · stall=${data.exploration_state.stall_rounds}` : ""}
        </span>
        {Object.entries(INTENT_STATE).filter(([k]) => byState[k]).map(([k, cfg]) => (
          <span key={k} style={{ display: "flex", alignItems: "center", gap: 4 }}>
            <span style={{ width: 7, height: 7, borderRadius: 2, background: cfg.color }} />
            <span className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)" }}>
              {cfg.label} {byState[k]}
            </span>
          </span>
        ))}
        {evidence.total_findings > 0 && (
          <span className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)" }}>
            evidência: {evidence.with_proof}/{evidence.total_findings} com proof · {evidence.evidence_limited} limitada
          </span>
        )}
        {(signalCount > 0 || controlCount > 0) && (
          <span className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)" }}>
            sinais: {signalCount} · controles observados: {controlCount}
          </span>
        )}
      </div>
      {session && (
        <div style={{
          fontSize: 10, marginBottom: 8, borderRadius: 6, padding: "5px 8px",
          color: "var(--sev-low-solid)", border: "1px solid var(--sev-low-border)", background: "var(--sev-low-bg)",
        }}>
          Sessão autenticada ativa{session.email ? `: ${session.email}` : ""}
          {session.login_endpoint ? ` · login via ${session.login_endpoint}` : ""}
          {session.established_at ? ` · desde ${String(session.established_at).slice(0, 16).replace("T", " ")}` : ""}
          {" — intents posteriores rodam com esse contexto (IDOR/BOLA/privesc)."}
        </div>
      )}
      {(data.exploration_state || {}).gap_report && (
        <div style={{
          fontSize: 10, color: "var(--sev-medium-solid)", marginBottom: 8,
          border: "1px solid var(--sev-medium-border)", background: "var(--sev-medium-bg)",
          borderRadius: 6, padding: "5px 8px",
        }}>
          Gap report: {data.exploration_state.gap_report.message}
        </div>
      )}
      {explorationState.settled_at && (
        <div style={{
          fontSize: 10, marginBottom: 8, borderRadius: 6, padding: "5px 8px",
          color: explorationState.settled_reason === "all_goals_met" ? "var(--sev-low-solid)" : "var(--sev-medium-solid)",
          border: `1px solid ${explorationState.settled_reason === "all_goals_met" ? "var(--sev-low-border)" : "var(--sev-medium-border)"}`,
          background: explorationState.settled_reason === "all_goals_met" ? "var(--sev-low-bg)" : "var(--sev-medium-bg)",
        }}>
          {explorationState.settled_reason === "all_goals_met"
            ? "Exploração assentada: todos os goals foram provados ou refutados — o grafo encerrou o scan."
            : "Exploração assentada com gaps: a superfície esgotou sem prova adicional."}
          {Array.isArray(explorationState.open_goals) && explorationState.open_goals.length > 0 && (
            <span> Goals sem prova: {explorationState.open_goals.join(" · ")}</span>
          )}
          <span className="sk-mono" style={{ fontSize: 8.5 }}> ({explorationState.settled_at})</span>
        </div>
      )}
      <div style={{ display: "flex", gap: 4, marginBottom: 8, flexWrap: "wrap" }}>
        {tabButton("attack", "Linha de ataque", attackLine.length)}
        {tabButton("goals", "Goals", goals.length)}
        {tabButton("intents", "Intents", intents.length)}
        {tabButton("facts", "Facts", facts.length)}
        {tabButton("todos", "Cadeia serial", todos.length)}
        {tabButton("events", "Eventos", events.length)}
      </div>

      {section === "attack" && (
        <div style={{ maxHeight: 340, overflowY: "auto" }}>
          {attackLine.length ? attackLine.map((e) => <AttackLineRow key={e.id} event={e} />) : (
            <Empty text="A linha de ataque nasce com o primeiro evento do grafo (recon bootstrap / rodada do planner)." />
          )}
        </div>
      )}

      {section === "goals" && (
        <div>{goals.length ? goals.map((g) => <GoalRow key={g.id} goal={g} />) : <Empty text="Sem goals ainda — o tick do planner semeia os invariantes no próximo minuto." />}</div>
      )}
      {section === "intents" && (
        <div style={{ maxHeight: 320, overflowY: "auto" }}>
          {intents.length ? intents.map((i) => <IntentRow key={i.id} intent={i} />) : <Empty text="Sem intents na fronteira." />}
        </div>
      )}
      {section === "facts" && (
        <div style={{ maxHeight: 320, overflowY: "auto" }}>
          {facts.length ? facts.map((f) => <FactRow key={f.id} fact={f} />) : <Empty text="Sem facts registrados ainda." />}
        </div>
      )}
      {section === "todos" && (
        <div style={{ maxHeight: 320, overflowY: "auto" }}>
          {todos.length ? todos.map((t) => (
            <div key={t.id} style={{ borderBottom: "1px solid var(--line-soft)", padding: "4px 0" }}>
              <Badge color={t.status === "completed" ? "var(--sev-low-solid)" : t.status === "in_progress" ? "var(--sev-high-solid)" : "var(--ink-muted)"}>
                {t.status}
              </Badge>{" "}
              <span style={{ fontSize: 10, color: "var(--ink)" }}>{t.ordem + 1}. {t.content}</span>
              {t.depends_on_fact_ids?.length > 0 && (
                <span className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)" }}>
                  {" "}· depende de facts [{t.depends_on_fact_ids.join(", ")}]
                </span>
              )}
            </div>
          )) : <Empty text="Sem cadeia serial registrada." />}
        </div>
      )}
      {section === "events" && (
        <div style={{ maxHeight: 320, overflowY: "auto" }}>
          {events.length ? events.map((e) => (
            <div key={e.id} style={{ borderBottom: "1px solid var(--line-soft)", padding: "4px 0" }}>
              <Badge color={e.processed_at ? "var(--sev-low-solid)" : "var(--sev-high-solid)"}>
                {e.kind}
              </Badge>{" "}
              <span style={{ fontSize: 9.5, color: "var(--ink)" }}>{e.detail}</span>
              <span className="sk-mono" style={{ fontSize: 8, color: "var(--ink-muted)" }}>
                {" "}{e.created_at}
              </span>
            </div>
          )) : <Empty text="Sem eventos registrados." />}
        </div>
      )}
    </section>
  );
}

function Empty({ text }) {
  return <div style={{ fontSize: 10, color: "var(--ink-muted)", padding: "6px 0" }}>{text}</div>;
}
