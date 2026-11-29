import { useCallback, useEffect, useMemo, useState } from "react";
import client from "../api/client";
import EndpointAst from "../components/EndpointAst";
import EndpointMap from "../components/EndpointMap";
import ExplorationEndpointMap from "../components/ExplorationEndpointMap";
import ExplorationGraphPanel from "../components/ExplorationGraphPanel";
import LogicFlows from "../components/LogicFlows";
import ScanSelect from "../components/ScanSelect";
import UtilizationPanel from "../components/UtilizationPanel";
import "../styles/dashboard.css";

// Mapa completo do teste: visão direta (sem depender de um finding) do que o
// scan descobriu e decidiu. Combina o fluxo de fases P01→P22 (como a missão
// foi pensada, com o status real de cada etapa) e o grafo de endpoints
// (JS → endpoint → variável → credencial → finding) do endpoint-map.

const FLOW_STATUS = {
  done:    { color: "var(--sev-low-solid)",      bg: "var(--sev-low-bg)",      border: "var(--sev-low-border)",      label: "Concluída" },
  running: { color: "var(--sev-high-solid)",     bg: "var(--sev-high-bg)",     border: "var(--sev-high-border)",     label: "Executando" },
  partial: { color: "var(--sev-medium-solid)",   bg: "var(--sev-medium-bg)",   border: "var(--sev-medium-border)",   label: "Parcial" },
  queued:  { color: "var(--sev-info-solid)",     bg: "var(--sev-info-bg)",     border: "var(--sev-info-border)",     label: "Na fila" },
  blocked: { color: "var(--ink-muted)",          bg: "var(--surface-soft)",    border: "var(--line)",                label: "Bloqueada" },
  failed:  { color: "var(--sev-critical-solid)", bg: "var(--sev-critical-bg)", border: "var(--sev-critical-border)", label: "Falhou" },
  empty:   { color: "var(--ink-muted)",          bg: "var(--surface-soft)",    border: "var(--line-soft)",           label: "Não executada" },
};

// Macro-estágios do pipeline como desenhado: recon → superfície → testes de
// vulnerabilidade → exploração → evidência/relatório.
const FLOW_STAGES = [
  { label: "Recon", from: "P01", to: "P02" },
  { label: "Superfície", from: "P03", to: "P08" },
  { label: "Testes de vulnerabilidade", from: "P09", to: "P16" },
  { label: "Exploração", from: "P17", to: "P20" },
  { label: "Evidência & Relatório", from: "P21", to: "P22" },
];

function PhaseNode({ phase }) {
  const cfg = FLOW_STATUS[phase.status] || FLOW_STATUS.empty;
  const hasItems = phase.total > 0;
  return (
    <div
      title={`${phase.phase_id} · ${phase.name} — ${cfg.label}${hasItems ? ` · ${phase.completed}/${phase.total} itens` : ""}`}
      style={{
        minWidth: 108,
        border: `1.5px solid ${cfg.border}`,
        background: cfg.bg,
        borderRadius: 8,
        padding: "6px 8px",
        flex: "none",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
        <span
          className="sk-mono"
          style={{
            fontSize: 9, fontWeight: 800, color: cfg.color,
            border: `1px solid ${cfg.color}`, borderRadius: 4, padding: "0 4px",
          }}
        >
          {phase.phase_id}
        </span>
        <span style={{ width: 6, height: 6, borderRadius: 99, background: cfg.color, flex: "none" }} />
      </div>
      <div style={{ fontSize: 9.5, color: "var(--ink)", fontWeight: 600, marginTop: 3, lineHeight: 1.25 }}>
        {phase.name}
      </div>
      <div className="sk-mono" style={{ fontSize: 8.5, color: "var(--ink-muted)", marginTop: 2 }}>
        {hasItems
          ? `${phase.completed}/${phase.total}${phase.running ? ` · ${phase.running}▶` : ""}${phase.failed ? ` · ${phase.failed}✕` : ""}${phase.blocked ? ` · ${phase.blocked}⊘` : ""}`
          : cfg.label}
      </div>
    </div>
  );
}

function PhaseFlow({ scanId, scanStatus }) {
  const [data, setData] = useState(null);

  const load = useCallback(async () => {
    if (!scanId) return;
    try {
      const { data: d } = await client.get(`/api/scans/${scanId}/phase-breakdown`, { _skipToast: true });
      setData(d);
    } catch { /* painel complementar */ }
  }, [scanId]);

  useEffect(() => { setData(null); load(); }, [load]);

  useEffect(() => {
    if (!scanId) return undefined;
    if (!["queued", "running", "retrying"].includes(String(scanStatus || "").toLowerCase())) return undefined;
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [scanId, scanStatus, load]);

  const phases = useMemo(() => (Array.isArray(data?.phases) ? data.phases : []), [data]);
  if (!scanId) return null;

  const stageOf = (phaseId) => {
    const idx = FLOW_STAGES.findIndex((s) => phaseId >= s.from && phaseId <= s.to);
    return idx;
  };

  return (
    <section className="panel p-6" style={{ marginBottom: 10 }}>
      <div className="sk-eyebrow" style={{ marginBottom: 8 }}>Fluxo do teste — fases P01 → P22</div>
      {!data && <div style={{ fontSize: 11, color: "var(--ink-muted)" }}>Carregando fases…</div>}
      {data && (
        <div style={{ overflowX: "auto", paddingBottom: 4 }}>
          <div style={{ display: "flex", alignItems: "stretch", gap: 0, minWidth: "max-content" }}>
            {phases.map((phase, i) => {
              const stage = stageOf(phase.phase_id);
              const prevStage = i > 0 ? stageOf(phases[i - 1].phase_id) : -1;
              const newStage = stage !== prevStage;
              return (
                <div key={phase.phase_id} style={{ display: "flex", alignItems: "center" }}>
                  {i > 0 && (
                    <span style={{ color: "var(--line-strong)", fontSize: 13, padding: "0 4px", flex: "none" }}>→</span>
                  )}
                  <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                    {newStage && stage >= 0 && (
                      <span style={{
                        fontSize: 8.5, fontWeight: 700, letterSpacing: "0.08em",
                        textTransform: "uppercase", color: "var(--brand-500)",
                      }}>
                        {FLOW_STAGES[stage].label}
                      </span>
                    )}
                    {(!newStage || stage < 0) && <span style={{ fontSize: 8.5, lineHeight: 1 }}>&nbsp;</span>}
                    <PhaseNode phase={phase} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
      {data && (
        <div style={{ display: "flex", gap: 12, marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--line-soft)", flexWrap: "wrap" }}>
          {Object.entries(FLOW_STATUS).filter(([k]) => k !== "empty").map(([key, cfg]) => (
            <span key={key} style={{ display: "flex", alignItems: "center", gap: 5 }}>
              <span style={{ width: 8, height: 8, borderRadius: 2, background: cfg.color, display: "inline-block" }} />
              <span className="sk-mono" style={{ fontSize: 9, color: "var(--ink-muted)" }}>{cfg.label}</span>
            </span>
          ))}
        </div>
      )}
    </section>
  );
}

export default function EndpointMapPage() {
  const [scanId, setScanId] = useState("");
  const [scans, setScans] = useState([]);
  const [mapData, setMapData] = useState(null);
  const [view, setView] = useState("ast");

  // Auto-seleciona o scan mais recente para o mapa abrir pronto.
  useEffect(() => {
    client
      .get("/api/scans")
      .then(({ data }) => {
        const list = Array.isArray(data) ? data : [];
        setScans(list);
        if (list.length > 0) setScanId((current) => current || String(list[0].id));
      })
      .catch(() => setScans([]));
  }, []);

  useEffect(() => {
    if (!scanId) return undefined;
    let cancelled = false;
    const load = async () => {
      try {
        const { data: payload } = await client.get(`/api/scans/${scanId}/endpoint-map`, { _skipToast: true });
        if (!cancelled) setMapData(payload || null);
      } catch { /* painel complementar */ }
    };
    setMapData(null);
    load();
    const t = setInterval(load, 12000);
    return () => { cancelled = true; clearInterval(t); };
  }, [scanId]);

  const selected = useMemo(
    () => scans.find((s) => String(s.id) === String(scanId)) || null,
    [scans, scanId],
  );

  const viewButton = (id, label) => (
    <button
      type="button"
      onClick={() => setView(id)}
      style={{
        fontSize: 10.5, fontWeight: view === id ? 700 : 400, cursor: "pointer",
        color: view === id ? "#fff" : "var(--ink-muted)",
        background: view === id ? "var(--brand-500)" : "transparent",
        border: "1px solid var(--line)", borderRadius: 6, padding: "3px 10px",
      }}
    >
      {label}
    </button>
  );

  return (
    <div style={{ padding: "0 4px 24px" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap", marginBottom: 12 }}>
        <ScanSelect value={scanId} onChange={setScanId} allLabel="Selecionar teste…" />
        {selected && (
          <span className="sk-mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
            #{selected.id} · {selected.target_query} · {selected.status}
          </span>
        )}
        {scanId && (
          <span style={{ display: "flex", gap: 4, marginLeft: "auto" }}>
            {viewButton("ast", "Árvore (AST)")}
            {viewButton("graph", "Grafo")}
            {viewButton("exploration", "Exploração (novo fluxo)")}
          </span>
        )}
      </div>

      {!scanId && (
        <div className="panel p-6" style={{ fontSize: 12, color: "var(--ink-muted)" }}>
          Selecione um teste acima para ver o mapa completo: fluxo das fases, lógicas de negócio
          (autenticação, criação de usuário) e a árvore de endpoints com variáveis, credenciais e findings.
        </div>
      )}

      {scanId && (
        <>
          <PhaseFlow scanId={scanId} scanStatus={selected?.status} />
          <UtilizationPanel consumption={mapData?.consumption} />
          <LogicFlows logic={mapData?.logic} />
          {view === "exploration" && (
            <ExplorationGraphPanel scanId={scanId} scanStatus={selected?.status} />
          )}
          <div className="panel p-6">
            {view === "ast" ? (
              <>
                <div className="sk-eyebrow" style={{ marginBottom: 6 }}>
                  Árvore da aplicação — host → path → método (clique no método para o detalhe coletado)
                </div>
                <EndpointAst data={mapData} logic={mapData?.logic} />
              </>
            ) : view === "exploration" ? (
              <>
                <div className="sk-eyebrow" style={{ marginBottom: 6 }}>
                  Overlay do grafo de exploração — clique no endpoint para ver o que foi coletado
                </div>
                <ExplorationEndpointMap scanId={scanId} scanStatus={selected?.status} />
              </>
            ) : (
              <EndpointMap scanId={scanId} data={mapData} />
            )}
          </div>
        </>
      )}
    </div>
  );
}
