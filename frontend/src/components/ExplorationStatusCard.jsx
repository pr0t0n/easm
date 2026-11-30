import { useCallback, useEffect, useMemo, useState } from "react";
import client from "../api/client";

// Card compacto do fluxo attacker (Exploration Layer): resume o grafo de um
// scan — modo (attacker × pipeline), rodada do planner, sessão autenticada,
// goals provados/abertos, intents por estado, evidência com proof e
// sinais/controles observados. Usado no detalhe do scan, relatório,
// attack graph, SOC (dark) e cockpit.

const STATE_COLOR = {
  open: "var(--sev-info-solid)",
  running: "var(--sev-high-solid)",
  done: "var(--sev-low-solid)",
  exhausted: "var(--sev-medium-solid)",
  blocked: "var(--ink-muted)",
  stopped: "var(--ink-muted)",
  paused: "var(--ink-muted)",
};

const DARK = {
  text: "#e8eaed",
  muted: "#8a93a3",
  border: "#2f3743",
  surface: "#262c36",
  good: "#7fe0b0",
  warn: "#ffe08a",
  bad: "#ff8a8a",
  brand: "#9db4ff",
};

function isSignalFact(fact) {
  return String(fact?.summary || "").toLowerCase().startsWith("sinal ");
}

function isControlFact(fact) {
  return String(fact?.summary || "").startsWith("[controle]");
}

export default function ExplorationStatusCard({ scanId, scanStatus, dark = false, framed = true, onEngine }) {
  const [data, setData] = useState(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    try {
      const { data: d } = await client.get(`/api/exploration/scans/${scanId}/graph`, { _skipToast: true });
      setData(d);
    } catch {
      setData(null);
    }
  }, [scanId]);

  useEffect(() => { setData(null); load(); }, [load]);

  useEffect(() => {
    if (!scanId) return undefined;
    if (!["queued", "running", "retrying"].includes(String(scanStatus || "").toLowerCase())) return undefined;
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [scanId, scanStatus, load]);

  const engine = data?.scan_engine || null;

  useEffect(() => {
    onEngine?.(engine);
  }, [engine, onEngine]);

  const goals = useMemo(() => (Array.isArray(data?.goals) ? data.goals : []), [data]);
  const facts = useMemo(() => (Array.isArray(data?.facts) ? data.facts : []), [data]);
  const goalsMet = goals.filter((g) => g.status === "met").length;
  const signals = facts.filter(isSignalFact).length;
  const controls = facts.filter(isControlFact).length;
  const byState = data?.intents_by_state || {};
  const evidence = data?.evidence || {};
  const exploration = data?.exploration_state || {};
  const session = exploration.session || null;
  const settled = Boolean(exploration.settled_at);
  const allMet = exploration.settled_reason === "all_goals_met";

  if (!scanId) return null;
  if (!data) return null; // scan sem grafo (ou ainda não carregado) — card some sem ruído

  const c = dark
    ? { text: DARK.text, muted: DARK.muted, border: DARK.border, surface: DARK.surface,
        good: DARK.good, warn: DARK.warn, bad: DARK.bad, brand: DARK.brand }
    : { text: "var(--ink)", muted: "var(--ink-muted)", border: "var(--line)", surface: "var(--surface-soft)",
        good: "var(--sev-low-solid)", warn: "var(--sev-medium-solid)", bad: "var(--sev-critical-solid)", brand: "var(--brand-500)" };

  const frame = framed
    ? { border: `1px solid ${c.border}`, background: dark ? c.surface : "var(--surface)", borderRadius: 10, padding: "10px 14px" }
    : {};

  return (
    <div style={{ ...frame, minWidth: 0 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span className="sk-mono" style={{ fontSize: 9, fontWeight: 800, letterSpacing: "0.08em", color: c.brand, textTransform: "uppercase" }}>
          Fluxo attacker
        </span>
        <span className="sk-mono" style={{ fontSize: 9.5, color: c.muted }}>
          {engine === "exploration" ? "grafo dirige o scan" : "pipeline faseado + grafo observador"}
          {" · "}planner {data.planner_enabled ? "LLM" : "determinístico"}
          {" · "}rodada {exploration.planner_round || 0}
          {exploration.stall_rounds ? ` · stall=${exploration.stall_rounds}` : ""}
        </span>
        {settled && (
          <span className="sk-mono" style={{ fontSize: 9, fontWeight: 700, color: allMet ? c.good : c.warn }}>
            {allMet ? "assentado · goals provados" : "assentado com gaps"}
          </span>
        )}
      </div>

      {session && (
        <div className="sk-mono" style={{
          fontSize: 9.5, color: c.good, marginTop: 6, padding: "3px 8px",
          border: `1px solid ${c.good}`, borderRadius: 6, display: "inline-block",
        }}>
          sessão autenticada{session.email ? `: ${session.email}` : ""}
          {session.login_endpoint ? ` · via ${session.login_endpoint}` : ""}
          {session.established_at ? ` · desde ${String(session.established_at).slice(0, 16).replace("T", " ")}` : ""}
        </div>
      )}

      <div style={{ display: "flex", gap: 14, flexWrap: "wrap", marginTop: 8 }}>
        <span className="sk-mono" style={{ fontSize: 9.5, color: c.muted }}>
          goals <b style={{ color: goalsMet === goals.length && goals.length ? c.good : c.text }}>{goalsMet}/{goals.length}</b> provados
        </span>
        {Object.entries(STATE_COLOR).filter(([k]) => byState[k]).map(([k, color]) => (
          <span key={k} className="sk-mono" style={{ fontSize: 9.5, color: c.muted }}>
            <span style={{ display: "inline-block", width: 7, height: 7, borderRadius: 2, background: dark ? (k === "done" ? DARK.good : k === "running" ? DARK.warn : k === "exhausted" ? DARK.warn : DARK.muted) : color, marginRight: 4 }} />
            {k} {byState[k]}
          </span>
        ))}
        {evidence.total_findings > 0 && (
          <span className="sk-mono" style={{ fontSize: 9.5, color: c.muted }}>
            evidência <b style={{ color: evidence.with_proof ? c.good : c.muted }}>{evidence.with_proof}/{evidence.total_findings}</b> com proof
          </span>
        )}
        {(signals > 0 || controls > 0) && (
          <span className="sk-mono" style={{ fontSize: 9.5, color: c.muted }}>
            sinais <b style={{ color: c.text }}>{signals}</b> · controles <b style={{ color: c.text }}>{controls}</b>
          </span>
        )}
      </div>

      {exploration.gap_report?.message && (
        <div className="sk-mono" style={{ fontSize: 9.5, color: c.warn, marginTop: 6 }}>
          gap report: {exploration.gap_report.message}
        </div>
      )}
    </div>
  );
}
