// Painel de aproveitamento: a informação coletada está REALMENTE sendo usada?
// Métricas derivadas do bloco `consumption` do endpoint-map — endpoints
// testados, findings que alimentaram fases posteriores, dead ends (coletados
// e nunca usados) e a lacuna de instrumentação por variável.

function Bar({ label, value, total, color = "var(--sev-low-solid)" }) {
  const pct = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <div style={{ display: "grid", gridTemplateColumns: "180px 1fr 90px", alignItems: "center", gap: 10 }}>
      <span style={{ fontSize: 10.5, color: "var(--ink)", fontWeight: 600 }}>{label}</span>
      <div style={{ height: 8, borderRadius: 99, background: "var(--bg-muted)", overflow: "hidden" }}>
        <div style={{ width: `${pct}%`, height: "100%", background: color, borderRadius: 99, transition: "width .4s" }} />
      </div>
      <span className="sk-mono" style={{ fontSize: 10, color: "var(--ink-muted)", textAlign: "right" }}>
        {value}/{total} · {pct}%
      </span>
    </div>
  );
}

export default function UtilizationPanel({ consumption }) {
  const util = consumption?.utilization;
  if (!util) return null;
  const hasFindings = util.findings_linked > 0;
  return (
    <section className="panel p-6" style={{ marginBottom: 10 }}>
      <div className="sk-eyebrow" style={{ marginBottom: 8 }}>
        Aproveitamento — a informação coletada está sendo usada?
      </div>
      <div style={{ display: "grid", gap: 8 }}>
        <Bar label="Endpoints testados" value={util.endpoints_tested} total={util.endpoints_total} />
        {hasFindings && (
          <Bar
            label="Findings consumidos"
            value={util.findings_validated}
            total={util.findings_linked}
            color="var(--sev-info-solid)"
          />
        )}
        <div style={{ display: "flex", gap: 14, flexWrap: "wrap", fontSize: 10, color: "var(--ink-muted)" }}>
          {hasFindings && util.findings_wired > util.findings_validated && (
            <span>
              ⏳ <strong className="sk-mono">{util.findings_wired - util.findings_validated}</strong> com validação pendente
            </span>
          )}
          <span>
            <strong className="sk-mono" style={{ color: util.dead_end_endpoints > 0 ? "var(--sev-medium-solid)" : "var(--sev-low-solid)" }}>
              {util.dead_end_endpoints}
            </strong>{" "}
            dead ends (endpoints coletados sem nenhuma decisão/execução)
          </span>
          <span>
            Variáveis exercitadas:{" "}
            {util.param_consumption_tracked ? (
              <strong className="sk-mono" style={{ color: "var(--sev-low-solid)" }}>rastreado</strong>
            ) : (
              <strong className="sk-mono" style={{ color: "var(--sev-medium-solid)" }}>
                não rastreado pelo pipeline
              </strong>
            )}
          </span>
        </div>
      </div>
    </section>
  );
}
