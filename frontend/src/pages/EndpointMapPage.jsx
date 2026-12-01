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
// scan descobriu e decidiu. O fluxo do teste é o grafo de exploração
// (goals → intents → facts, dirigido pelo planner) — não existem mais fases
// fixas. Abaixo dele, o grafo/árvore de endpoints
// (JS → endpoint → variável → credencial → finding) do endpoint-map.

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
            {viewButton("overlay", "Overlay da exploração")}
          </span>
        )}
      </div>

      {!scanId && (
        <div className="panel p-6" style={{ fontSize: 12, color: "var(--ink-muted)" }}>
          Selecione um teste acima para ver o mapa completo: o grafo de exploração (o que o planner
          decidiu e descobriu), as lógicas de negócio (autenticação, criação de usuário) e a árvore
          de endpoints com variáveis, credenciais e findings.
        </div>
      )}

      {scanId && (
        <>
          <ExplorationGraphPanel scanId={scanId} scanStatus={selected?.status} />
          <UtilizationPanel consumption={mapData?.consumption} />
          <LogicFlows logic={mapData?.logic} />
          <div className="panel p-6">
            {view === "ast" ? (
              <>
                <div className="sk-eyebrow" style={{ marginBottom: 6 }}>
                  Árvore da aplicação — host → path → método (clique no método para o detalhe coletado)
                </div>
                <EndpointAst data={mapData} logic={mapData?.logic} />
              </>
            ) : view === "overlay" ? (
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
