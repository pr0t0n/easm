import { useEffect, useMemo, useState } from "react";
import client from "../api/client";

// ─── Mapa de endpoints: inventário + análise + descobertas + decisões ────────
// Lista cada endpoint com status de análise (headers, execução, decisões por
// fase/ferramenta), o que foi encontrado nele (parâmetros/variáveis,
// credenciais/segredos, findings) e o grafo de relações JS→endpoint→
// credencial→finding. Usado no detalhe do scan, no detalhe do finding
// (focusFindingId) e como fonte da visão do relatório.

const TYPE_META = {
  js: { label: "JS", color: "#8b5cf6" },
  endpoint: { label: "Endpoint", color: "#2563eb" },
  parameter: { label: "Variável", color: "#0d9488" },
  credential: { label: "Credencial", color: "#dc2626" },
  finding: { label: "Finding", color: "#d97706" },
};

const EDGE_KIND_LABEL = {
  discovered_from: "descoberto em",
  declared_in: "declarado em",
  has_parameter: "expõe variável",
  exposes_secret: "expõe segredo",
  finding_on: "gerou finding",
};

const COLUMN_ORDER = ["js", "endpoint", "parameter", "credential", "finding"];
const MAX_PER_COLUMN = 30;

function truncate(text, max = 46) {
  const value = String(text || "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

function layoutGraph(graph) {
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];
  const columns = new Map(COLUMN_ORDER.map((type, index) => [type, index]));
  const byColumn = new Map();
  const hidden = { count: 0 };
  for (const node of nodes) {
    const col = columns.get(node.type) ?? 1;
    const list = byColumn.get(col) || [];
    if (list.length >= MAX_PER_COLUMN) {
      hidden.count += 1;
      continue;
    }
    list.push(node);
    byColumn.set(col, list);
  }
  const positions = new Map();
  const colWidth = 240;
  const rowHeight = 46;
  let maxRows = 1;
  for (const [col, list] of byColumn) {
    maxRows = Math.max(maxRows, list.length);
    list.forEach((node, rowIndex) => {
      positions.set(node.id, { x: 24 + col * colWidth, y: 24 + rowIndex * rowHeight, node });
    });
  }
  const renderedEdges = [];
  for (const edge of edges) {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) continue;
    renderedEdges.push({ ...edge, from, to });
  }
  return {
    positions,
    edges: renderedEdges,
    hidden,
    width: 24 + COLUMN_ORDER.length * colWidth,
    height: 24 + maxRows * rowHeight + 20,
  };
}

function EndpointGraph({ graph }) {
  const laid = useMemo(() => layoutGraph(graph), [graph]);
  if (!laid.positions.size) {
    return <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Sem relações mapeadas ainda — o grafo cresce conforme o JS é analisado e os endpoints são descobertos.</div>;
  }
  return (
    <div>
      <div style={{
        overflow: "auto", maxHeight: 420,
        border: "1px solid var(--line)", borderRadius: 8, background: "var(--surface-soft)",
      }}>
        <svg width={laid.width} height={laid.height} style={{ display: "block", minWidth: "100%" }} role="img" aria-label="Mapa de relações entre JS, endpoints, credenciais e findings">
        <defs>
          <marker id="epmap-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--ink-soft)" />
          </marker>
        </defs>
        {COLUMN_ORDER.map((type, index) => (
          <text key={type} x={24 + index * 240} y={14} fontSize={10} fill="var(--ink-soft)" fontWeight={700}>
            {TYPE_META[type].label.toUpperCase()}
          </text>
        ))}
        {laid.edges.map((edge, index) => {
          const midX = (edge.from.x + edge.to.x) / 2;
          return (
            <g key={index}>
              <path
                d={`M ${edge.from.x + 190} ${edge.from.y + 16} C ${midX} ${edge.from.y + 16}, ${midX} ${edge.to.y + 16}, ${edge.to.x} ${edge.to.y + 16}`}
                fill="none"
                stroke="var(--ink-soft)"
                strokeOpacity={0.45}
                strokeWidth={1.2}
                markerEnd="url(#epmap-arrow)"
              />
              <text x={midX} y={(edge.from.y + edge.to.y) / 2 + 12} fontSize={8.5} fill="var(--ink-muted)" textAnchor="middle">
                {EDGE_KIND_LABEL[edge.kind] || edge.kind}
              </text>
            </g>
          );
        })}
        {[...laid.positions.values()].map(({ x, y, node }) => {
          const meta = TYPE_META[node.type] || TYPE_META.endpoint;
          return (
            <g key={node.id}>
              <rect x={x} y={y} width={190} height={32} rx={6} fill="var(--canvas)" stroke={meta.color} strokeWidth={1.4} />
              <rect x={x} y={y} width={5} height={32} rx={2} fill={meta.color} />
              <text x={x + 11} y={y + 14} fontSize={9.5} fill="var(--ink)" fontWeight={600}>
                {truncate(node.label, 30)}
              </text>
              <text x={x + 11} y={y + 26} fontSize={8.5} fill="var(--ink-muted)">
                {node.type === "endpoint" ? `${node.method || "GET"}${node.tested ? " · testado" : " · sem execução"}` : ""}
                {node.type === "js" ? `${node.analysis_status || "?"} · ${node.secrets_count || 0} segredo(s)` : ""}
                {node.type === "parameter" ? `${node.location || ""}${node.risk_hint ? ` · ${node.risk_hint}` : ""}` : ""}
                {node.type === "credential" ? `${node.severity || ""}` : ""}
                {node.type === "finding" ? `${node.severity || ""} · ${node.verification_status || ""}` : ""}
              </text>
              <title>{node.label}</title>
            </g>
          );
        })}
      </svg>
      </div>
      {laid.hidden.count > 0 && (
        <div style={{ fontSize: 10, color: "var(--ink-muted)", marginTop: 4 }}>
          +{laid.hidden.count} nós omitidos do desenho (limite de {MAX_PER_COLUMN} por coluna) — a lista abaixo tem todos.
        </div>
      )}
    </div>
  );
}

export function DecisionBadge({ decision }) {
  const ok = ["completed", "done"].includes(decision.status);
  const color = ok ? "var(--sev-low-solid)" : decision.status === "skipped" ? "var(--canvas-muted)" : "var(--sev-medium-solid)";
  return (
    <span
      className="sk-mono"
      title={decision.reason || decision.status}
      style={{ fontSize: 9.5, border: `1px solid ${color}`, color, borderRadius: 4, padding: "1px 5px", whiteSpace: "nowrap" }}
    >
      {decision.phase_id}/{decision.tool}:{decision.status}
    </span>
  );
}

// Chip de consumo do finding: prova de que o achado alimentou fases
// posteriores (verifies_finding_id / input_bindings) — "validated" quando um
// fio concluiu, "wired" quando há fio pendente, "unconsumed" quando o achado
// nunca foi usado por nenhum work item.
export function ValidationChip({ finding }) {
  const wires = Array.isArray(finding.validated_by) ? finding.validated_by : [];
  const base = { fontSize: 9, borderRadius: 4, padding: "0 5px", whiteSpace: "nowrap", border: "1px solid" };
  if (finding.validation_state === "validated" && wires.length) {
    const ok = wires.find((w) => ["completed", "done"].includes(w.status)) || wires[0];
    return (
      <span className="sk-mono" title={`validado por ${ok.phase_id}/${ok.tool}`} style={{ ...base, color: "var(--sev-low-solid)", borderColor: "var(--sev-low-border)", background: "var(--sev-low-bg)" }}>
        ✓ validado · {ok.phase_id}/{ok.tool}
      </span>
    );
  }
  if (finding.validation_state === "wired" && wires.length) {
    const w = wires[0];
    return (
      <span className="sk-mono" title={`fio de validação pendente: ${w.phase_id}/${w.tool}:${w.status}`} style={{ ...base, color: "var(--sev-info-solid)", borderColor: "var(--sev-info-border)", background: "var(--sev-info-bg)" }}>
        ⏳ {w.phase_id}/{w.tool}:{w.status}
      </span>
    );
  }
  return (
    <span className="sk-mono" title="nenhum work item consumiu este achado" style={{ ...base, color: "var(--ink-muted)", borderColor: "var(--line)", background: "var(--surface-soft)" }}>
      não consumido
    </span>
  );
}

export default function EndpointMap({ scanId, focusFindingId = null, data: providedData = null }) {
  const [fetched, setFetched] = useState(null);
  const [csvLoading, setCsvLoading] = useState(false);
  const data = providedData || fetched;

  const downloadSubdomainsCsv = async () => {
    if (csvLoading) return;
    setCsvLoading(true);
    try {
      const res = await client.get(`/api/scans/${scanId}/subdomains.csv`, { responseType: "blob", _skipToast: true });
      const url = URL.createObjectURL(new Blob([res.data], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `scan-${scanId}-subdomains.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch { /* silencioso */ } finally {
      setCsvLoading(false);
    }
  };

  useEffect(() => {
    if (!scanId || providedData) return undefined;
    let cancelled = false;
    const load = async () => {
      try {
        const { data: payload } = await client.get(`/api/scans/${scanId}/endpoint-map`, { _skipToast: true });
        if (!cancelled) setFetched(payload || null);
      } catch { /* silencioso — painel complementar */ }
    };
    load();
    const t = setInterval(load, 12000);
    return () => { cancelled = true; clearInterval(t); };
  }, [scanId, providedData]);

  const endpoints = useMemo(() => {
    const rows = Array.isArray(data?.endpoints) ? data.endpoints : [];
    if (!focusFindingId) return rows;
    return rows.filter((row) => (row.findings || []).some((finding) => Number(finding.id) === Number(focusFindingId)));
  }, [data, focusFindingId]);

  const graph = useMemo(() => {
    if (!focusFindingId) return data?.graph;
    const nodes = Array.isArray(data?.graph?.nodes) ? data.graph.nodes : [];
    const edges = Array.isArray(data?.graph?.edges) ? data.graph.edges : [];
    const findingNode = `finding:${focusFindingId}`;
    // vizinhança do finding: BFS nas duas direções (endpoint do finding,
    // parâmetros/credenciais/JS ligados a esse endpoint)
    const keep = new Set([findingNode]);
    const queue = [findingNode];
    while (queue.length) {
      const current = queue.pop();
      for (const edge of edges) {
        if (edge.from === current && !keep.has(edge.to)) { keep.add(edge.to); queue.push(edge.to); }
        if (edge.to === current && !keep.has(edge.from)) { keep.add(edge.from); queue.push(edge.from); }
      }
    }
    return { nodes: nodes.filter((node) => keep.has(node.id)), edges: edges.filter((edge) => keep.has(edge.from) && keep.has(edge.to)) };
  }, [data, focusFindingId]);

  if (!data) return null;
  const summary = data.summary || {};
  const recon = data.recon || null;
  if (!endpoints.length && !focusFindingId) return null;

  return (
    <section className="report-section" style={{ marginTop: 10 }}>
      <div className="sk-eyebrow">Mapa de endpoints — descobertas, análise e decisões</div>
      {recon && (recon.subdomains_discovered > 0 || recon.p01_executions > 0) && (
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", fontSize: 10.5, margin: "6px 0 4px", padding: "6px 10px", borderRadius: 6, background: "var(--surface-soft)", border: "1px solid var(--line)" }}>
          <span style={{ fontWeight: 700, color: "var(--brand-500)" }}>Recon P01/P02</span>
          <span style={{ color: "var(--ink-muted)" }}>
            <strong className="sk-mono" style={{ color: "var(--ink)" }}>{recon.subdomains_discovered}</strong> subdomínios descobertos
          </span>
          <span style={{ color: "var(--sev-low-solid)" }}>
            <strong className="sk-mono">{recon.subdomains_alive}</strong> vivos
          </span>
          <span style={{ color: "var(--ink-muted)" }}>
            <strong className="sk-mono">{recon.subdomains_dead}</strong> mortos (DNS)
          </span>
          <span style={{ color: "var(--ink-muted)" }}>
            enum: <strong className="sk-mono" style={{ color: "var(--ink)" }}>{recon.p01_executions}</strong> execuções
            {recon.p01_tools?.length > 0 && <> ({recon.p01_tools.slice(0, 8).join(", ")}{recon.p01_tools.length > 8 ? ` +${recon.p01_tools.length - 8}` : ""})</>}
          </span>
          {recon.p02_executions > 0 && (
            <span style={{ color: "var(--ink-muted)" }}>
              portscan: <strong className="sk-mono" style={{ color: "var(--ink)" }}>{recon.p02_executions}</strong> ({(recon.p02_tools || []).join(", ")})
            </span>
          )}
          <button
            type="button"
            onClick={downloadSubdomainsCsv}
            disabled={csvLoading}
            style={{ fontSize: 10, border: "1px solid var(--brand-500)", color: "var(--brand-500)", background: "transparent", borderRadius: 4, padding: "1px 8px", cursor: "pointer" }}
          >
            {csvLoading ? "gerando…" : "📥 CSV subdomínios"}
          </button>
        </div>
      )}
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 10.5, color: "var(--ink-muted)", margin: "6px 0 10px" }}>
        <span>Endpoints <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.endpoints || 0}</strong></span>
        <span>Testados <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.tested || 0}</strong></span>
        <span>Com headers <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.with_headers || 0}</strong></span>
        <span>Variáveis <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.parameters || 0}</strong></span>
        <span>Credenciais <strong className="sk-mono" style={{ color: "var(--sev-critical-solid)" }}>{summary.credentials || 0}</strong></span>
        <span>Findings ligados <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.findings_linked || 0}</strong></span>
        <span>Decisões <strong className="sk-mono" style={{ color: "var(--ink)" }}>{summary.decisions || 0}</strong></span>
      </div>

      <EndpointGraph graph={graph} />

      {endpoints.length > 0 && (
        <div style={{ marginTop: 12, display: "grid", gap: 8, maxHeight: 380, overflowY: "auto", paddingRight: 4 }}>
          {endpoints.map((ep) => (
            <div key={ep.id} style={{ border: "1px solid var(--canvas-muted)", borderRadius: 8, padding: "8px 10px" }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <span className="sk-mono" style={{ fontSize: 9.5, fontWeight: 700, color: "var(--brand-500)" }}>{ep.method}</span>
                <span className="sk-mono" style={{ fontSize: 11, color: "var(--ink)", wordBreak: "break-all" }}>{ep.url}</span>
                {ep.observed_status_codes?.length > 0 && (
                  <span className="sk-mono" style={{ fontSize: 9.5, color: "var(--ink-muted)" }}>[{ep.observed_status_codes.join(", ")}]</span>
                )}
                <span style={{ fontSize: 9.5, color: ep.analysis?.has_headers ? "var(--sev-low-solid)" : "var(--sev-medium-solid)" }}>
                  {ep.analysis?.has_headers ? "headers ✓" : ep.analysis?.probe_terminal ? "probe terminal" : "headers ✗"}
                </span>
                <span style={{ fontSize: 9.5, color: ep.analysis?.tested ? "var(--sev-low-solid)" : "var(--sev-medium-solid)" }}>
                  {ep.analysis?.tested ? "testado ✓" : "sem execução"}
                </span>
                {(ep.tags || []).map((tag) => (
                  <span key={tag} className="sk-badge sk-badge--neutral" style={{ fontSize: 9 }}>{tag}</span>
                ))}
              </div>
              <div style={{ fontSize: 9.5, color: "var(--ink-muted)", marginTop: 3 }}>
                descoberto por {ep.source_tool || "—"}{ep.discovered_from ? ` em ${truncate(ep.discovered_from, 60)}` : ""}
              </div>
              {ep.parameters?.length > 0 && (
                <div style={{ marginTop: 5, fontSize: 10, color: "var(--ink-muted)" }}>
                  Variáveis: {ep.parameters.map((param) => (
                    <span key={param.id} className="sk-mono" style={{ marginRight: 8, color: param.risk_hint ? "var(--sev-high-solid)" : "var(--ink)" }}>
                      {param.name}{param.risk_hint ? ` (${param.risk_hint})` : ""}
                    </span>
                  ))}
                </div>
              )}
              {ep.findings?.length > 0 && (
                <div style={{ marginTop: 5, fontSize: 10 }}>
                  {ep.findings.map((finding) => (
                    <div key={finding.id} style={{ color: "var(--ink-muted)" }}>
                      <strong style={{ color: "var(--ink)" }}>[{finding.severity}]</strong> {finding.title} <span className="sk-mono">· {finding.verification_status}</span>
                    </div>
                  ))}
                </div>
              )}
              {ep.analysis?.decisions?.length > 0 && (
                <div style={{ marginTop: 6, display: "flex", gap: 4, flexWrap: "wrap" }}>
                  {ep.analysis.decisions.map((decision) => <DecisionBadge key={decision.work_item_id} decision={decision} />)}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
