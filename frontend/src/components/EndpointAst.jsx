import { useMemo, useState } from "react";
import { DecisionBadge, ValidationChip } from "./EndpointMap";

// Visão AST da aplicação: a superfície como árvore sintática —
// host → segmentos de path → método → variáveis/findings/decisões.
// Nós clicáveis abrem o detalhe do que foi coletado naquele ponto.

const METHOD_COLORS = {
  GET: "#2563eb", POST: "#16a34a", PUT: "#d97706", PATCH: "#8b5cf6",
  DELETE: "#dc2626", HEAD: "#0d9488", OPTIONS: "#64748b",
};

const SEV_COLORS = {
  critical: "#dc2626", high: "#ea580c", medium: "#d97706", low: "#16a34a", info: "#64748b",
};

const AUTO_EXPAND_DEPTH = 2; // host (0) + 2 níveis de path abertos por padrão

function buildTree(endpoints) {
  const makeNode = (name, depth) => ({ name, depth, children: new Map(), endpoints: [], findings: 0 });
  const root = makeNode("", -1);
  for (const ep of endpoints) {
    let host = "(url inválida)";
    let segments = [];
    try {
      const u = new URL(ep.url);
      host = u.host;
      segments = (u.pathname || "/").split("/").filter(Boolean);
    } catch { /* mantém host placeholder */ }
    let node = root.children.get(host);
    if (!node) { node = makeNode(host, 0); root.children.set(host, node); }
    for (const seg of segments) {
      let child = node.children.get(seg);
      if (!child) { child = makeNode(seg, node.depth + 1); node.children.set(seg, child); }
      node = child;
    }
    node.endpoints.push(ep);
  }
  const aggregate = (node) => {
    let eps = node.endpoints.length;
    let fnd = node.endpoints.reduce((acc, ep) => acc + (ep.findings?.length || 0), 0);
    for (const child of node.children.values()) {
      const [cEps, cFnd] = aggregate(child);
      eps += cEps; fnd += cFnd;
    }
    node.totalEndpoints = eps;
    node.totalFindings = fnd;
    return [eps, fnd];
  };
  const collapsed = new Set();
  const collectCollapsed = (node, path) => {
    for (const [name, child] of node.children) {
      const key = `${path}/${name}`;
      if (child.depth >= AUTO_EXPAND_DEPTH && child.children.size > 0) collapsed.add(key);
      collectCollapsed(child, key);
    }
  };
  for (const node of root.children.values()) aggregate(node);
  collectCollapsed(root, "");
  return { root, collapsed };
}

function worstSeverity(findings) {
  const order = ["critical", "high", "medium", "low", "info"];
  let worst = null;
  for (const f of findings || []) {
    const sev = String(f.severity || "").toLowerCase();
    if (!worst || order.indexOf(sev) < order.indexOf(worst)) worst = sev;
  }
  return worst;
}

function MethodRow({ ep, flowBadges, selected, onSelect }) {
  const color = METHOD_COLORS[String(ep.method || "GET").toUpperCase()] || "#64748b";
  const worst = worstSeverity(ep.findings);
  const tested = ep.analysis?.tested;
  return (
    <button
      type="button"
      onClick={() => onSelect(selected ? null : ep)}
      style={{
        display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap",
        width: "100%", textAlign: "left", cursor: "pointer",
        background: selected ? "var(--surface-soft)" : "transparent",
        border: "none", borderRadius: 5, padding: "2px 6px",
        fontFamily: "var(--font-mono)", fontSize: 10,
      }}
    >
      <span style={{ color, fontWeight: 800, minWidth: 44 }}>{ep.method}</span>
      {ep.observed_status_codes?.length > 0 && (
        <span style={{ color: "var(--ink-muted)" }}>[{ep.observed_status_codes.join(", ")}]</span>
      )}
      <span style={{ color: tested ? "var(--sev-low-solid)" : "var(--sev-medium-solid)" }}>
        {tested ? "✓ testado" : "✗ sem execução"}
      </span>
      {ep.parameters?.length > 0 && (
        <span style={{ color: "var(--ink-muted)" }}>{ep.parameters.length} var</span>
      )}
      {ep.analysis?.decisions?.length > 0 && (
        <span style={{ color: "var(--ink-muted)" }}>{ep.analysis.decisions.length} decisões</span>
      )}
      {ep.findings?.length > 0 && (
        <span style={{
          color: SEV_COLORS[worst] || "var(--ink)", fontWeight: 700,
          border: `1px solid ${SEV_COLORS[worst] || "var(--line)"}`,
          borderRadius: 4, padding: "0 4px",
        }}>
          {ep.findings.length} finding{ep.findings.length > 1 ? "s" : ""}
        </span>
      )}
      {flowBadges}
    </button>
  );
}

function EndpointDetail({ ep }) {
  return (
    <div style={{
      margin: "4px 0 4px 58px", padding: "8px 10px", borderRadius: 8,
      border: "1px solid var(--line)", background: "var(--surface-soft)",
      fontSize: 10.5,
    }}>
      <div className="sk-mono" style={{ fontSize: 10, color: "var(--ink)", wordBreak: "break-all" }}>{ep.url}</div>
      <div style={{ color: "var(--ink-muted)", marginTop: 3 }}>
        descoberto por {ep.source_tool || "—"}{ep.discovered_from ? ` em ${ep.discovered_from}` : ""} ·{" "}
        {ep.analysis?.observations || 0} observações ·{" "}
        {ep.analysis?.has_headers ? "headers ✓" : ep.analysis?.probe_terminal ? "probe terminal" : "headers ✗"}
      </div>
      {(ep.tags || []).length > 0 && (
        <div style={{ marginTop: 4, display: "flex", gap: 4, flexWrap: "wrap" }}>
          {ep.tags.map((tag) => <span key={tag} className="sk-badge sk-badge--neutral" style={{ fontSize: 9 }}>{tag}</span>)}
        </div>
      )}
      {ep.parameters?.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <div style={{ fontWeight: 700, color: "var(--ink)", marginBottom: 2 }}>Variáveis</div>
          {ep.parameters.map((param) => (
            <span key={param.id} className="sk-mono" style={{ marginRight: 10, color: param.risk_hint ? "var(--sev-high-solid)" : "var(--ink)" }}>
              {param.name}{param.location ? ` (${param.location})` : ""}{param.risk_hint ? ` · ${param.risk_hint}` : ""}
            </span>
          ))}
        </div>
      )}
      {ep.findings?.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <div style={{ fontWeight: 700, color: "var(--ink)", marginBottom: 2 }}>Findings</div>
          {ep.findings.map((finding) => (
            <div key={finding.id} style={{ color: "var(--ink-muted)", display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
              <strong style={{ color: SEV_COLORS[String(finding.severity || "").toLowerCase()] || "var(--ink)" }}>
                [{finding.severity}]
              </strong>{" "}
              {finding.title} <span className="sk-mono">· {finding.verification_status}</span>
              <ValidationChip finding={finding} />
            </div>
          ))}
        </div>
      )}
      {ep.analysis?.decisions?.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <div style={{ fontWeight: 700, color: "var(--ink)", marginBottom: 3 }}>Decisões por fase/ferramenta</div>
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
            {ep.analysis.decisions.map((decision) => <DecisionBadge key={decision.work_item_id} decision={decision} />)}
          </div>
        </div>
      )}
    </div>
  );
}

export default function EndpointAst({ data, logic = null }) {
  const endpoints = useMemo(() => (Array.isArray(data?.endpoints) ? data.endpoints : []), [data]);
  const { root, collapsed: initialCollapsed } = useMemo(() => buildTree(endpoints), [endpoints]);
  const [collapsed, setCollapsed] = useState(() => new Set());
  const [selected, setSelected] = useState(null);

  // Reinicia expansão/seleção ao trocar de scan.
  const dataKey = data?.scan_id;
  const [lastKey, setLastKey] = useState(dataKey);
  if (dataKey !== lastKey) {
    setLastKey(dataKey);
    setCollapsed(new Set());
    setSelected(null);
  }
  const effectiveCollapsed = collapsed.size ? collapsed : initialCollapsed;

  const flowOf = useMemo(() => {
    const map = new Map();
    for (const ep of logic?.auth?.endpoints || []) map.set(ep.id, "🔐 auth");
    for (const ep of logic?.user_creation?.endpoints || []) {
      map.set(ep.id, map.has(ep.id) ? `${map.get(ep.id)} · 👤 criação` : "👤 criação");
    }
    return map;
  }, [logic]);

  if (!endpoints.length) {
    return <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Nenhum endpoint no inventário deste teste ainda.</div>;
  }

  const toggle = (key) => {
    const next = new Set(effectiveCollapsed);
    if (next.has(key)) next.delete(key); else next.add(key);
    setCollapsed(next);
  };

  const renderNode = (node, path) => {
    const key = `${path}/${node.name}`;
    const isCollapsed = effectiveCollapsed.has(key);
    const children = [...node.children.values()].sort((a, b) => a.name.localeCompare(b.name));
    return (
      <div key={key}>
        {node.depth >= 0 && (
          <div style={{ display: "flex", alignItems: "center", gap: 6, padding: "1px 0" }}>
            {children.length > 0 ? (
              <button
                type="button"
                onClick={() => toggle(key)}
                style={{
                  border: "none", background: "transparent", cursor: "pointer",
                  color: "var(--ink-muted)", fontSize: 10, padding: 0, width: 14, flex: "none",
                }}
                aria-label={isCollapsed ? "Expandir" : "Recolher"}
              >
                {isCollapsed ? "▸" : "▾"}
              </button>
            ) : <span style={{ width: 14, flex: "none" }} />}
            <span className="sk-mono" style={{ fontSize: 11, fontWeight: 600, color: node.depth === 0 ? "var(--brand-500)" : "var(--ink)" }}>
              {node.depth === 0 ? node.name : `/${node.name}`}
            </span>
            <span className="sk-mono" style={{ fontSize: 9, color: "var(--ink-muted)" }}>
              {node.totalEndpoints} ep{node.totalEndpoints > 1 ? "s" : ""}
              {node.totalFindings > 0 && <> · <span style={{ color: "var(--sev-high-solid)" }}>{node.totalFindings} findings</span></>}
            </span>
          </div>
        )}
        {!isCollapsed && (
          <div style={{ marginLeft: node.depth >= 0 ? 18 : 0, borderLeft: node.depth >= 0 ? "1px solid var(--line-soft)" : "none", paddingLeft: node.depth >= 0 ? 8 : 0 }}>
            {node.endpoints.map((ep) => (
              <div key={ep.id}>
                <MethodRow
                  ep={ep}
                  selected={selected?.id === ep.id}
                  onSelect={setSelected}
                  flowBadges={flowOf.get(ep.id) && (
                    <span style={{ fontSize: 9, color: "var(--brand-500)", fontWeight: 700 }}>{flowOf.get(ep.id)}</span>
                  )}
                />
                {selected?.id === ep.id && <EndpointDetail ep={ep} />}
              </div>
            ))}
            {children.map((child) => renderNode(child, key))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div style={{ maxHeight: 640, overflow: "auto", paddingTop: 4 }}>
      {[...root.children.values()].sort((a, b) => a.name.localeCompare(b.name)).map((node) => renderNode(node, ""))}
    </div>
  );
}
