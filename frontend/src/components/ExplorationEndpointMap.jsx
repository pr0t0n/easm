import { useCallback, useEffect, useMemo, useState } from "react";
import client from "../api/client";

// Mapa de endpoints com overlay do grafo de exploração: cada nó responde o
// que já foi testado (intents), o que foi descoberto (facts), o que foi
// provado (findings com papel proof) e o que está pendente. Clique no nó
// abre a informação coletada naquele endpoint.

const COVERAGE = {
  proven:    { color: "var(--sev-critical-solid)", bg: "var(--sev-critical-bg)", border: "var(--sev-critical-border)", label: "Provado" },
  tested:    { color: "var(--sev-low-solid)",      bg: "var(--sev-low-bg)",      border: "var(--sev-low-border)",      label: "Testado" },
  in_flight: { color: "var(--sev-high-solid)",     bg: "var(--sev-high-bg)",     border: "var(--sev-high-border)",     label: "Em andamento" },
  untested:  { color: "var(--ink-muted)",          bg: "var(--surface-soft)",    border: "var(--line)",                label: "Não testado" },
};

function coverageOf(node) {
  if (node.coverage?.proven) return "proven";
  if (node.coverage?.in_flight) return "in_flight";
  if (node.coverage?.tested) return "tested";
  return "untested";
}

const SEV_COLOR = {
  critical: "var(--sev-critical-solid)",
  high: "var(--sev-high-solid)",
  medium: "var(--sev-medium-solid)",
  low: "var(--sev-low-solid)",
  info: "var(--ink-muted)",
};

const INTENT_STATE_COLOR = {
  open: "var(--sev-info-solid)",
  running: "var(--sev-high-solid)",
  done: "var(--sev-low-solid)",
  exhausted: "var(--sev-medium-solid)",
  blocked: "var(--ink-muted)",
  stopped: "var(--ink-muted)",
  paused: "var(--ink-muted)",
};

function NodeCard({ node, expanded, onToggle }) {
  const key = coverageOf(node);
  const cfg = COVERAGE[key];
  return (
    <div
      onClick={onToggle}
      style={{
        border: `1.5px solid ${cfg.border}`,
        background: cfg.bg,
        borderRadius: 8,
        padding: "6px 10px",
        marginBottom: 6,
        cursor: "pointer",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <span
          className="sk-mono"
          style={{
            fontSize: 8.5, fontWeight: 800, color: "var(--brand-500)",
            border: "1px solid var(--brand-500)", borderRadius: 4, padding: "0 4px",
          }}
        >
          {node.method}
        </span>
        <span style={{ fontSize: 10.5, color: "var(--ink)", fontWeight: 600, wordBreak: "break-all" }}>
          {node.url}
        </span>
        <span className="sk-mono" style={{ fontSize: 8.5, fontWeight: 700, color: cfg.color, marginLeft: "auto" }}>
          {cfg.label}
        </span>
      </div>
      <div className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)", marginTop: 2 }}>
        {node.status_code ? `HTTP ${node.status_code} · ` : ""}
        {node.auth_context ? `${node.auth_context} · ` : ""}
        {node.intents.length} intent(s) · {node.facts.length} fact(s) · {node.findings.length} finding(s)
        {node.tags?.length ? ` · ${node.tags.join(", ")}` : ""}
      </div>

      {expanded && (
        <div style={{ marginTop: 6, borderTop: "1px solid var(--line-soft)", paddingTop: 6 }}>
          {node.intents.length > 0 && (
            <div style={{ marginBottom: 6 }}>
              <div className="sk-eyebrow" style={{ marginBottom: 3 }}>Intents (o que o planner decidiu testar aqui)</div>
              {node.intents.map((i) => (
                <div key={i.id} style={{ fontSize: 9.5, color: "var(--ink)", marginBottom: 2 }}>
                  <span
                    className="sk-mono"
                    style={{
                      fontSize: 8, fontWeight: 700,
                      color: INTENT_STATE_COLOR[i.state] || "var(--ink-muted)",
                    }}
                  >
                    [{i.state}]{" "}
                  </span>
                  {i.family_id ? `${i.family_id} — ` : ""}{i.summary}
                </div>
              ))}
            </div>
          )}
          {node.facts.length > 0 && (
            <div style={{ marginBottom: 6 }}>
              <div className="sk-eyebrow" style={{ marginBottom: 3 }}>Facts (o que foi coletado)</div>
              {node.facts.map((f) => (
                <div key={f.id} style={{ fontSize: 9.5, color: "var(--ink)", marginBottom: 2 }}>
                  <span
                    className="sk-mono"
                    style={{
                      fontSize: 8, fontWeight: 700,
                      color: f.confidence === "observed" ? "var(--sev-low-solid)" : "var(--sev-medium-solid)",
                    }}
                  >
                    [{f.confidence}{f.negative ? "/negativo" : ""}]{" "}
                  </span>
                  {f.summary}
                </div>
              ))}
            </div>
          )}
          {node.findings.length > 0 && (
            <div>
              <div className="sk-eyebrow" style={{ marginBottom: 3 }}>Findings</div>
              {node.findings.map((f) => (
                <div key={f.id} style={{ fontSize: 9.5, color: "var(--ink)", marginBottom: 2 }}>
                  <span
                    className="sk-mono"
                    style={{ fontSize: 8, fontWeight: 700, color: SEV_COLOR[f.severity] || "var(--ink-muted)" }}
                  >
                    [{f.severity}{f.has_proof ? " · proof" : " · evidência limitada"}]{" "}
                  </span>
                  {f.title}
                  {f.verification_status ? ` (${f.verification_status})` : ""}
                </div>
              ))}
            </div>
          )}
          {node.intents.length === 0 && node.facts.length === 0 && node.findings.length === 0 && (
            <div style={{ fontSize: 9.5, color: "var(--ink-muted)" }}>
              Nada coletado ainda — aguardando intent do planner/materializador de cobertura.
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function ExplorationEndpointMap({ scanId, scanStatus }) {
  const [data, setData] = useState(null);
  const [filter, setFilter] = useState("all");
  const [expandedId, setExpandedId] = useState(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    try {
      const { data: d } = await client.get(`/api/exploration/scans/${scanId}/endpoint-map`, { _skipToast: true });
      setData(d);
    } catch { /* painel complementar */ }
  }, [scanId]);

  useEffect(() => { setData(null); load(); }, [load]);

  useEffect(() => {
    if (!scanId) return undefined;
    if (!["queued", "running", "retrying"].includes(String(scanStatus || "").toLowerCase())) return undefined;
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [scanId, scanStatus, load]);

  const nodes = useMemo(() => {
    const all = Array.isArray(data?.nodes) ? data.nodes : [];
    if (filter === "all") return all;
    return all.filter((n) => coverageOf(n) === filter);
  }, [data, filter]);

  if (!scanId) return null;
  if (!data) {
    return (
      <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Carregando overlay do grafo…</div>
    );
  }

  const counts = { all: (data.nodes || []).length };
  (data.nodes || []).forEach((n) => {
    const k = coverageOf(n);
    counts[k] = (counts[k] || 0) + 1;
  });

  const filterButton = (id, label) => (
    <button
      key={id}
      type="button"
      onClick={() => setFilter(id)}
      style={{
        fontSize: 9.5, fontWeight: filter === id ? 700 : 400, cursor: "pointer",
        color: filter === id ? "#fff" : "var(--ink-muted)",
        background: filter === id ? "var(--brand-500)" : "transparent",
        border: "1px solid var(--line)", borderRadius: 6, padding: "2px 8px",
      }}
    >
      {label} ({counts[id] || 0})
    </button>
  );

  return (
    <div>
      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
        <span className="sk-mono" style={{ fontSize: 9, color: "var(--ink-muted)" }}>
          cobertura do grafo: {data.covered_endpoints}/{data.total_endpoints} endpoints ({data.coverage_pct}%)
        </span>
        {filterButton("all", "Todos")}
        {filterButton("proven", "Provados")}
        {filterButton("tested", "Testados")}
        {filterButton("in_flight", "Em andamento")}
        {filterButton("untested", "Não testados")}
      </div>
      <div style={{ maxHeight: 480, overflowY: "auto" }}>
        {nodes.length ? (
          nodes.map((node) => (
            <NodeCard
              key={node.endpoint_id}
              node={node}
              expanded={expandedId === node.endpoint_id}
              onToggle={() => setExpandedId((cur) => (cur === node.endpoint_id ? null : node.endpoint_id))}
            />
          ))
        ) : (
          <div style={{ fontSize: 10, color: "var(--ink-muted)" }}>Nenhum endpoint neste filtro.</div>
        )}
      </div>
    </div>
  );
}
