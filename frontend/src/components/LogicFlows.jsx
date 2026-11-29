import { useState } from "react";
import { DecisionBadge, ValidationChip } from "./EndpointMap";

// Fluxos de lógica de negócio do teste: autenticação e criação de usuário.
// Responde "o teste exercitou a lógica?" — endpoints que implementam o fluxo,
// identidades/sessões capturadas, testes executados e findings ligados.

const FLOW_META = {
  auth: { icon: "🔐", title: "Autenticação" },
  user_creation: { icon: "👤", title: "Criação de usuário" },
  password_reset: { icon: "🔑", title: "Recuperação de senha" },
  idor_bola: { icon: "🔀", title: "IDOR / acesso entre usuários" },
  admin_access: { icon: "🛡️", title: "Acesso administrativo" },
  file_upload: { icon: "📎", title: "Upload de arquivos" },
  payments: { icon: "💳", title: "Pagamentos / checkout" },
  graphql: { icon: "◈", title: "GraphQL" },
};

const FLOW_ORDER = Object.keys(FLOW_META);

const STATUS_META = {
  exercised: { label: "Exercitado", color: "var(--sev-low-solid)", bg: "var(--sev-low-bg)", border: "var(--sev-low-border)" },
  detected: { color: "var(--sev-medium-solid)", bg: "var(--sev-medium-bg)", border: "var(--sev-medium-border)", label: "Detectado, sem execução" },
  absent: { color: "var(--ink-muted)", bg: "var(--surface-soft)", border: "var(--line)", label: "Não encontrado" },
};

const SEV_COLORS = {
  critical: "#dc2626", high: "#ea580c", medium: "#d97706", low: "#16a34a", info: "#64748b",
};

function StatusPill({ status }) {
  const meta = STATUS_META[status] || STATUS_META.absent;
  return (
    <span style={{
      fontSize: 9.5, fontWeight: 700, color: meta.color,
      background: meta.bg, border: `1px solid ${meta.border}`,
      borderRadius: 99, padding: "1px 8px",
    }}>
      {meta.label || STATUS_META[status]?.label || status}
    </span>
  );
}

function FlowCard({ flowId, flow }) {
  // Fluxos ausentes começam recolhidos para não poluir a seção.
  const [open, setOpen] = useState(Boolean(flow && flow.status && flow.status !== "absent"));
  const meta = FLOW_META[flowId];
  return (
    <div style={{ border: "1px solid var(--line)", borderRadius: 10, padding: "10px 12px" }}>
      <div
        style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}
        onClick={() => setOpen((v) => !v)}
      >
        <span style={{ fontSize: 14 }}>{meta.icon}</span>
        <span style={{ fontSize: 12, fontWeight: 700, color: "var(--ink)" }}>{meta.title}</span>
        <StatusPill status={flow?.status || "absent"} />
        <span className="sk-mono" style={{ fontSize: 9.5, color: "var(--ink-muted)", marginLeft: "auto" }}>
          {flow?.endpoints?.length || 0} endpoints · {flow?.tests?.length || 0} testes · {flow?.findings?.length || 0} findings {open ? "▲" : "▼"}
        </span>
      </div>

      {open && flow && flow.status !== "absent" && (
        <div style={{ marginTop: 8, display: "grid", gap: 8 }}>
          {flow.endpoints?.length > 0 && (
            <div>
              <div style={{ fontSize: 10, fontWeight: 700, color: "var(--ink-muted)", marginBottom: 3 }}>Endpoints do fluxo</div>
              {flow.endpoints.map((ep) => (
                <div key={ep.id} className="sk-mono" style={{ fontSize: 10, color: "var(--ink)", display: "flex", gap: 6, flexWrap: "wrap", padding: "1px 0" }}>
                  <span style={{ fontWeight: 800, color: "var(--brand-500)", minWidth: 40 }}>{ep.method}</span>
                  <span style={{ wordBreak: "break-all" }}>{ep.url}</span>
                  {ep.observed_status_codes?.length > 0 && <span style={{ color: "var(--ink-muted)" }}>[{ep.observed_status_codes.join(", ")}]</span>}
                  <span style={{ color: ep.tested ? "var(--sev-low-solid)" : "var(--sev-medium-solid)" }}>
                    {ep.tested ? "✓" : "✗"}
                  </span>
                </div>
              ))}
            </div>
          )}

          {flow.identities?.length > 0 && (
            <div>
              <div style={{ fontSize: 10, fontWeight: 700, color: "var(--ink-muted)", marginBottom: 3 }}>Identidades do teste</div>
              {flow.identities.map((identity) => (
                <div key={identity.identity_key} className="sk-mono" style={{ fontSize: 10, color: "var(--ink)", padding: "1px 0" }}>
                  {identity.identity_key}
                  {identity.role && <span style={{ color: "var(--ink-muted)" }}> · {identity.role}</span>}
                  <span style={{ color: "var(--ink-muted)" }}> · {identity.auth_type}</span>
                  <span style={{ color: identity.session_valid ? "var(--sev-low-solid)" : "var(--sev-critical-solid)" }}>
                    {" "}· sessão {identity.session_valid ? "válida" : "inválida"}
                  </span>
                  {identity.last_error && <span style={{ color: "var(--sev-critical-solid)" }}> · {identity.last_error}</span>}
                </div>
              ))}
            </div>
          )}

          {flow.sessions?.length > 0 && (
            <div>
              <div style={{ fontSize: 10, fontWeight: 700, color: "var(--ink-muted)", marginBottom: 3 }}>Sessões capturadas</div>
              {flow.sessions.map((session) => (
                <div key={session.session_key} className="sk-mono" style={{ fontSize: 10, color: "var(--ink)", padding: "1px 0" }}>
                  {session.session_key} <span style={{ color: "var(--ink-muted)" }}>· {session.auth_type} · {session.status}</span>
                </div>
              ))}
            </div>
          )}

          {flow.tests?.length > 0 && (
            <div>
              <div style={{ fontSize: 10, fontWeight: 700, color: "var(--ink-muted)", marginBottom: 3 }}>Testes executados</div>
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                {flow.tests.map((decision) => <DecisionBadge key={decision.work_item_id} decision={decision} />)}
              </div>
            </div>
          )}

          {flow.findings?.length > 0 && (
            <div>
              <div style={{ fontSize: 10, fontWeight: 700, color: "var(--ink-muted)", marginBottom: 3 }}>Findings do fluxo</div>
              {flow.findings.map((finding) => (
                <div key={finding.id} style={{ fontSize: 10, color: "var(--ink-muted)", padding: "1px 0", display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                  <strong style={{ color: SEV_COLORS[String(finding.severity || "").toLowerCase()] || "var(--ink)" }}>
                    [{finding.severity}]
                  </strong>{" "}
                  {finding.title} <span className="sk-mono">· {finding.verification_status}</span>
                  <ValidationChip finding={finding} />
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {open && flow?.status === "absent" && (
        <div style={{ marginTop: 6, fontSize: 10.5, color: "var(--ink-muted)" }}>
          Nenhum endpoint deste fluxo foi encontrado na superfície descoberta deste teste.
        </div>
      )}
    </div>
  );
}

export default function LogicFlows({ logic }) {
  if (!logic) return null;
  return (
    <section className="panel p-6" style={{ marginBottom: 10 }}>
      <div className="sk-eyebrow" style={{ marginBottom: 8 }}>Lógicas de negócio exercitadas pelo teste</div>
      <div style={{ display: "grid", gap: 8 }}>
        {FLOW_ORDER.map((flowId) => (
          <FlowCard key={flowId} flowId={flowId} flow={logic[flowId]} />
        ))}
      </div>
    </section>
  );
}
