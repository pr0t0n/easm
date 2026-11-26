from __future__ import annotations

import json
import re
import socket
import logging
from datetime import datetime
from time import perf_counter
from typing import Any, TypedDict
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from langgraph.graph import END, StateGraph

from app.graph.checkpointer import create_checkpointer
from app.graph.mission import MISSION_ITEMS as AUTONOMOUS_MISSION_ITEMS

# ─────────────────────────────────────────────────────────────
# Re-exports from split modules (keep existing callers working)
# ─────────────────────────────────────────────────────────────
from app.graph.state import (
    AgentState,
    MISSION_PHASE_TO_GROUP,
    TOOL_CAPABILITY_NODES,
    CAPABILITY_SKILL_CATEGORIES,
)
from app.graph.tool_parsers import (
    ANSI_ESCAPE_PATTERN,
    KNOWN_WAF_MODELS,
    WAF_VENDOR_ALIASES,
    _strip_ansi_codes,
    _sanitize_cli_text,
    _normalize_waf_vendor,
    _truncate_log,
    _severity_to_risk_score,
    _extract_asm_findings,
    _extract_tool_output_findings,
    _extract_shodan_findings,
    _extract_wafw00f_findings,
    _extract_shcheck_findings,
    _extract_curl_headers_findings,
    _extract_nikto_findings,
    _extract_nmap_vulscan_findings,
    _extract_sslscan_findings,
    _extract_testssl_findings,
    _extract_wapiti_findings,
    _extract_sqlmap_findings,
    _extract_dalfox_findings,
    _extract_amass_findings,
    _extract_sublist3r_findings,
    _extract_dnsenum_findings,
    _extract_subjack_findings,
    _extract_ffuf_findings,
    _extract_gobuster_findings,
    _extract_cloudenum_findings,
    _extract_whatweb_findings,
    _extract_katana_findings,
)

from app.graph.mission import build_autonomous_mission_contract, select_mission_skills, PENTEST_PHASES, PHASE_CONTRACTS
from app.graph.offensive_state import build_campaign, NOISE_PROFILES
from app.services.risk_service import (
    build_fair_decomposition,
    compute_easm_rating,
    compute_asset_risk,
    METHODOLOGY_VERSION,
)
from app.services.cyber_autoagent_alignment import build_supervisor_prompt_contract
from app.services.worker_dispatcher import execute_tool_with_workers
from app.services.operational_strategy import build_operational_strategy
from app.services.scan_profiles import normalize_scan_level, scan_profile
from app.workers.worker_groups import ScanMode, get_worker_groups


logger = logging.getLogger(__name__)

# Função utilitária para obter o grupo de worker para uma fase
def get_worker_group_for_phase(phase_title: str) -> str:
    for key, group in MISSION_PHASE_TO_GROUP.items():
        if key.lower() in phase_title.lower():
            return group
    return "recon"  # fallback padrão


# Senior Cyber Analyst pipeline (framework-driven)
GROUP_MISSION_ITEMS: list[str] = [
    *AUTONOMOUS_MISSION_ITEMS,
]

ANALYST_CONFIDENCE_THRESHOLDS: dict[str, int] = {
    "high": 80,
    "medium": 50,
    "low": 0,
}

EVIDENCE_RULES: dict[str, Any] = {
    "critical_requires": ["reproducible_steps", "impact", "technical_evidence"],
    "high_requires": ["impact", "technical_evidence"],
    "minimum_confidence_for_promote": 70,
}

checkpointer = create_checkpointer()

# Portas comuns de superficie externa para fallback quando o scanner nao retorna
# uma lista real de portas abertas.
MAX_DISCOVERED_ASSETS = 40


STEP_TOOL_MAP: list[tuple[str, str]] = [
    # Recon
    ("subfinder", "subfinder"),
    ("findomain", "findomain"),
    ("assetfinder", "assetfinder"),
    ("amass", "amass"),
    ("shuffledns", "shuffledns"),
    ("dnsx", "dnsx"),
    ("dnsrecon", "dnsrecon-brt"),
    ("dnsenum", "dnsenum"),
    ("hakrawler", "hakrawler"),
    ("gau", "gau"),
    ("waybackurls", "waybackurls"),
    ("paramspider", "paramspider"),
    # OSINT
    ("shodan", "shodan-cli"),
    ("theharvester", "theHarvester"),
    ("h8mail", "h8mail"),
    # Serviços
    ("nmap", "nmap"),
    ("naabu", "naabu"),
    ("masscan", "masscan"),
    ("httpx", "httpx"),
    ("whatweb", "whatweb"),
    ("sslscan", "sslscan"),
    # Web/HTTP
    ("ffuf", "ffuf"),
    ("gobuster", "gobuster"),
    ("feroxbuster", "feroxbuster"),
    ("dirsearch", "dirsearch"),
    ("katana", "katana"),
    ("waymore", "waymore"),
    # Fingerprint
    ("curl", "curl-headers"),
    ("header", "curl-headers"),
    ("nikto", "nikto"),
    # SAST/Secrets/Deps
    ("semgrep", "semgrep"),
    ("bandit", "bandit"),
    ("gitleaks", "gitleaks"),
    ("trufflehog", "trufflehog"),
    ("retire", "retire"),
    # WAF
    ("wafw00f", "wafw00f"),
    # Vuln Web
    ("vulscan", "nmap-vulscan"),
    ("dalfox", "dalfox"),
    ("wapiti", "wapiti"),
    ("nuclei", "nuclei"),
    # Exploitation
    ("hydra", "hydra"),
    ("john", "john"),
    ("hashcat", "hashcat"),
    ("cme", "CrackMapExec"),
    ("responder", "Responder"),
]


# ─────────────────────────────────────────────────────────────
# Metric / step helpers
# ─────────────────────────────────────────────────────────────

def _metric_start() -> float:
    return perf_counter()


def _metric_end(state: AgentState, node_name: str, started_at: float):
    duration_ms = round((perf_counter() - started_at) * 1000, 2)
    state["activity_metrics"].append(
        {
            "node": node_name,
            "duration_ms": duration_ms,
            "timestamp": datetime.now().isoformat(),
            "mission_index": state.get("mission_index", 0),
        }
    )
    state["node_history"].append(node_name)
    state["last_completed_node"] = node_name


def _node_for_step(step_name: str, scan_mode: str) -> str:
    step = str(step_name or "").strip().lower()
    if step in {"", "done"}:
        return "supervisor"
    if "supervisor" in step:
        return "supervisor"
    if "planning" in step or "strategic" in step:
        return "skill_planner"
    if "selector" in step:
        return "tool_selector"
    if "executor" in step:
        return "tool_executor"
    if "asset" in step or "recon" in step or "discovery" in step:
        return "asset_discovery"
    if "hypothesis" in step:
        return "skill_planner"
    if "risk" in step or "vuln" in step or "assessment" in step:
        return "risk_assessment"
    if "adjudication" in step or "evidence" in step:
        return "evidence_gate"
    if "governance" in step:
        return "governance"
    if "executive" in step:
        return "executive_analyst"
    return "supervisor"


def _sync_step_to_db(state: AgentState, step_label: str) -> None:
    """Persiste current_step, mission_index, e node_history no ScanJob durante execução do grafo."""
    scan_id = state.get("scan_id")
    if not scan_id:
        return
    try:
        from app.db.session import SessionLocal
        from app.models.models import ScanJob
        _db = SessionLocal()
        try:
            job = _db.query(ScanJob).filter(ScanJob.id == scan_id).first()
            if job and job.status not in ("completed", "completed_with_gaps", "failed", "stopped"):
                job.current_step = step_label
                mission_items = state.get("mission_items") or []
                mi = state.get("mission_index", 0)
                total = max(1, len(mission_items))
                phase_pct = int(round(min(mi, total) / total * 100))

                # Phase-ledger progress: count completed/skipped phases out of 22.
                # This is the primary progress signal — it advances smoothly as
                # each pentest phase (P01→P22) finishes, not in one sudden jump
                # when batch mode marks all subdomains scanned simultaneously.
                try:
                    from app.graph.mission import PENTEST_PHASES as _PP
                    _ledger = dict(state.get("phase_ledger") or {})
                    _total_phases = max(1, len(_PP))
                    _done_phases = sum(
                        1 for _p in _PP
                        if dict(_ledger.get(str(_p["id"])) or {}).get("status") in ("completed", "skipped")
                    )
                    # Each completed phase = ~4.5 progress points (22 phases → 99%)
                    phase_ledger_pct = int(_done_phases / _total_phases * 99)
                    # Within the current phase: tool attempts give fractional credit.
                    _cur_ph_id = str(state.get("current_pentest_phase_id") or "")
                    _cur_entry = dict(_ledger.get(_cur_ph_id) or {})
                    _attempted = len(_cur_entry.get("tools_attempted") or [])
                    _intra_phase_bonus = min(4, _attempted)  # up to 4% within phase
                    phase_ledger_pct = min(99, phase_ledger_pct + _intra_phase_bonus)
                except Exception:
                    phase_ledger_pct = phase_pct

                # Subdomain-coverage metric kept for state_data telemetry only —
                # no longer drives mission_progress directly.
                lista_ativos = list(state.get("lista_ativos") or [])
                scanned_assets = list(state.get("scanned_assets") or [])
                findings = list(state.get("vulnerabilidades_encontradas") or [])
                failed_takeover = sum(
                    1 for f in findings
                    if "takeover" in str(f.get("title", "")).lower()
                    and str(f.get("severity", "info")).lower() not in ("info", "low")
                )
                # Denominador honesto: depois da validação DNS, o universo
                # "ativo" é o conjunto resolvido/live — contar a lista bruta da
                # enumeração (spam de CT logs, ex.: 23k entradas em example.com)
                # como "não escaneado" distorce a cobertura para ~0%.
                resolved_hosts = {
                    str(h or "").strip().lower()
                    for h in (
                        list(state.get("dns_resolved_targets") or [])
                        + list(state.get("http_live_targets") or [])
                    )
                    if str(h or "").strip()
                }
                resolved_hosts = {
                    h.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
                    for h in resolved_hosts
                }
                if resolved_hosts:
                    active_total = max(1, len(resolved_hosts))
                else:
                    active_total = max(1, len(lista_ativos) - failed_takeover)
                subdomain_pct = int(round(min(len(scanned_assets), active_total) / active_total * 100))

                # Use phase-ledger progress as the authoritative value.
                # Never go backwards — take the max of phase progress and the
                # old mission-index % so the bar can't regress if ledger is empty.
                raw_pct = max(phase_ledger_pct, phase_pct)
                job.mission_progress = min(99, raw_pct)
                current_node = _node_for_step(step_label, state.get("scan_mode", "unit"))
                snapshot_node_history = list(state.get("node_history", []))
                if current_node and (not snapshot_node_history or snapshot_node_history[-1] != current_node):
                    snapshot_node_history.append(current_node)
                # Snapshot para o frontend consultar via /status
                sd = dict(job.state_data or {})
                sd["mission_index"] = mi
                sd["mission_items"] = mission_items
                sd["node_history"] = snapshot_node_history
                sd["current_node"] = current_node
                sd["capability_ledger"] = dict(state.get("capability_ledger") or {})
                sd["detected_tech_stack"] = list(state.get("detected_tech_stack") or [])
                sd["kill_chain_stage"] = str(state.get("kill_chain_stage") or "RECONNAISSANCE")
                sd["pentest_phase_index"] = int(state.get("pentest_phase_index", 0) or 0)
                sd["pentest_hypotheses"] = list(state.get("pentest_hypotheses") or [])[:30]
                sd["recon_graph"] = dict(state.get("recon_graph") or {})
                sd["recon_skill_recommendations"] = list(state.get("recon_skill_recommendations") or [])[:20]
                sd["recon_reanalyze_queue"] = list(state.get("recon_reanalyze_queue") or [])[:50]
                sd["recon_coverage"] = dict(state.get("recon_coverage") or {})
                sd["recon_coverage_gaps"] = list(state.get("recon_coverage_gaps") or [])
                sd["operational_strategy"] = dict(state.get("operational_strategy") or {})
                sd["strategic_rag_context"] = list(state.get("strategic_rag_context") or [])[-40:]
                sd["mcp_adapter_contracts"] = list(state.get("mcp_adapter_contracts") or [])[-80:]
                sd["agent_orchestration"] = dict(state.get("agent_orchestration") or {})
                sd["llm_reasoning"] = list(state.get("llm_reasoning") or [])[-120:]
                sd["llm_reasoning_feedback"] = list(state.get("llm_reasoning_feedback") or [])[-120:]
                sd["strategy_runtime_timeline"] = list(state.get("strategy_runtime_timeline") or [])[-240:]
                sd["subdomain_coverage"] = {
                    "total_discovered": len(lista_ativos),
                    "scanned": len(scanned_assets),
                    "failed_takeover": failed_takeover,
                    "active_total": active_total,
                    "dns_resolved": len(resolved_hosts),
                    "dns_dead": max(0, len(lista_ativos) - len(resolved_hosts)) if resolved_hosts else 0,
                    "pct": subdomain_pct,
                }
                job.state_data = sd
                # Persist tech_stack to its dedicated column too (queryable by GIN index).
                try:
                    job.tech_stack = list(state.get("detected_tech_stack") or [])
                except Exception:
                    pass
                _db.commit()
        finally:
            _db.close()
    except Exception:
        logger.exception("Falha ao sincronizar step no banco")


def _refresh_tech_stack(state: AgentState) -> bool:
    """Re-detecta a fingerprint do ambiente e persiste no estado.

    Retorna True quando a assinatura mudou em relacao a iteracao anterior,
    sinalizando ao supervisor que deve reavaliar active_skills.
    """
    try:
        from app.services.tech_stack_detector import detect_tech_stack, tech_stack_signature

        stack = detect_tech_stack(
            findings=list(state.get("vulnerabilidades_encontradas") or []),
            target=str(state.get("target") or ""),
        )
    except Exception as exc:
        logger.warning("tech_stack detection failed: %s", exc)
        return False

    signature = tech_stack_signature(stack)
    previous = str(state.get("tech_stack_signature") or "")
    state["detected_tech_stack"] = stack
    state["tech_stack_signature"] = signature

    # ── Hypothesis engine: always refresh after any state change in tech
    # stack or findings. Idempotent: same evidence -> same hypothesis ids.
    try:
        from app.services.hypothesis_engine import extract_pentest_hypotheses
        hypotheses = extract_pentest_hypotheses(dict(state))
        prev_ids = {str(h.get("id") or "") for h in (state.get("pentest_hypotheses") or [])}
        new_ids = {str(h.get("id") or "") for h in hypotheses}
        state["pentest_hypotheses"] = hypotheses
        added = new_ids - prev_ids
        if added:
            state.setdefault("logs_terminais", []).append(
                f"[hypothesis-engine] +{len(added)} novas hipoteses "
                f"(total={len(hypotheses)}, families={sorted({h.get('family') for h in hypotheses})})"
            )
    except Exception as exc:
        logger.warning("hypothesis engine failed: %s", exc)

    if signature != previous:
        state.setdefault("logs_terminais", []).append(
            f"[tech-stack] detectado={','.join(stack) or '-'} (mudanca de fingerprint)"
        )
        return True
    return False


def _refresh_recon_graph(
    state: AgentState,
    *,
    capability: str,
    target: str,
    tools: list[str],
    findings: list[dict[str, Any]],
    ports: list[int],
    assets: list[str],
    port_evidence: dict[int, dict[str, Any]],
) -> None:
    try:
        from app.services.recon_graph_service import update_recon_graph

        update_recon_graph(
            state,
            capability=capability,
            target=target,
            tools=tools,
            findings=findings,
            ports=ports,
            assets=assets,
            port_evidence=port_evidence,
        )
    except Exception as exc:
        logger.warning("recon graph refresh failed: %s", exc)


# ─────────────────────────────────────────────────────────────
# Tool / step helpers
# ─────────────────────────────────────────────────────────────

def _tool_for_step(step_name: str) -> str | None:
    step = str(step_name or "").strip().lower()
    semantic_overrides = [
        (("riskassessment", "risk assessment", "analise de vulnerabilidade"), "nuclei"),
        (("waf",), "wafw00f"),
        (("headers",), "curl-headers"),
    ]
    for keywords, tool in semantic_overrides:
        if any(keyword in step for keyword in keywords):
            return tool
    for keyword, tool in STEP_TOOL_MAP:
        if keyword in step:
            return tool
    return None


def _tools_for_group(scan_mode: str, group_name: str) -> list[str]:
    """Returns the candidate tool catalog for a capability label."""
    groups = get_worker_groups(mode=scan_mode)

    node_to_groups: dict[str, list[str]] = {
        "asset_discovery":        ["reconnaissance", "delivery", "weaponization"],
        "threat_intel":           ["weaponization", "actions_on_objectives", "reconnaissance"],
        "risk_assessment":        ["exploitation", "delivery", "installation", "weaponization", "reconnaissance", "actions_on_objectives"],
        "evidence_adjudication":  ["actions_on_objectives", "exploitation", "reporting"],
        "governance":             ["command_control"],
        "executive_analyst":      ["reporting"],
        # Legacy aliases
        "reconhecimento":         ["reconnaissance"],
        "analise_vulnerabilidade": ["exploitation", "weaponization"],
    }

    target_groups = node_to_groups.get(group_name, [group_name])
    seen: set[str] = set()
    out: list[str] = []
    for g in target_groups:
        for t in (groups.get(g, {}).get("tools") or []):
            if t not in seen:
                seen.add(t)
                out.append(t)
    return out


def _ordered_tools_for_step(scan_mode: str, group_name: str, step_name: str) -> list[str]:
    tools = _tools_for_group(scan_mode, group_name)
    primary_tool = _tool_for_step(step_name)
    if primary_tool and primary_tool in tools:
        return [primary_tool] + [tool for tool in tools if tool != primary_tool]
    if primary_tool and primary_tool not in tools:
        return [primary_tool] + tools
    return tools


def _step_name(state: AgentState) -> str:
    idx = state.get("mission_index", 0)
    items = state.get("mission_items", GROUP_MISSION_ITEMS)
    if idx >= len(items):
        return "done"
    return items[idx]


def _mark_step_metric(state: AgentState, success: bool) -> None:
    metrics = state.get("mission_metrics", {})
    metrics["steps_done"] = int(metrics.get("steps_done", 0)) + 1
    if success:
        metrics["steps_success"] = int(metrics.get("steps_success", 0)) + 1
    state["mission_metrics"] = metrics


def _register_tool_result_metric(state: AgentState, status: str) -> None:
    metrics = state.get("mission_metrics", {})
    metrics["tools_attempted"] = int(metrics.get("tools_attempted", 0)) + 1
    if status == "executed":
        metrics["tools_success"] = int(metrics.get("tools_success", 0)) + 1
    state["mission_metrics"] = metrics


# ─────────────────────────────────────────────────────────────
# Target helpers
# ─────────────────────────────────────────────────────────────

def _target_host(target: str) -> str:
    raw = str(target or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = str(parsed.hostname or "").strip().lower()
    if not host:
        host = raw.split("/")[0].split(":")[0].strip().lower()
    return host.lstrip("*.").strip(".")


def _target_explicit_port(target: str) -> int | None:
    raw = str(target or "").strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        return parsed.port
    except ValueError:
        return None


def _infer_target_type(target: str) -> str:
    raw = str(target or "").strip()
    if not raw:
        return "dominio"

    has_scheme = "://" in raw
    parsed = urlparse(raw if has_scheme else f"http://{raw}")

    if parsed.path.rstrip("/") or parsed.query or parsed.fragment:
        return "site"

    if has_scheme:
        return "site"

    return "dominio"


def _is_local_target(target: str) -> bool:
    host = _target_host(target)
    return host in {"localhost", "127.0.0.1", "::1", "host.docker.internal"}


def _adapt_recon_tools_for_target(target: str, tools: list[str]) -> list[str]:
    if not _is_local_target(target):
        return tools

    if _target_explicit_port(target):
        preferred = ["httpx", "katana", "curl-headers", "whatweb", "wafw00f"]
        filtered = [tool for tool in preferred if tool in tools]
        return filtered or [tool for tool in tools if tool in {"httpx", "katana", "curl-headers"}] or tools[:1]

    preferred = ["httpx", "katana", "gowitness", "naabu"]
    filtered = [tool for tool in preferred if tool in tools]
    return filtered or [tool for tool in tools if tool in {"httpx", "naabu"}] or tools[:1]


def _adapt_vuln_tools_for_target(target: str, tools: list[str]) -> list[str]:
    if not _is_local_target(target):
        return tools

    if _target_explicit_port(target):
        preferred = ["nuclei", "nikto", "wapiti", "dalfox", "sqlmap"]
        filtered = [tool for tool in preferred if tool in tools]
        if filtered:
            return filtered
        return tools[:3]

    preferred = ["nuclei", "nmap-vulscan", "nikto", "wapiti"]
    filtered = [tool for tool in preferred if tool in tools]
    if filtered:
        return filtered
    return tools[:3]


def _split_input_targets(raw_target: str) -> list[str]:
    raw = str(raw_target or "").strip()
    if not raw:
        return []

    targets: list[str] = []
    for token in re.split(r"[;,\n]", raw):
        value = str(token or "").strip()
        if value and value not in targets:
            targets.append(value)
    return targets


# ─────────────────────────────────────────────────────────────
# Port / network helpers
# ─────────────────────────────────────────────────────────────

def _extract_open_ports(result: dict[str, Any], step_name: str = "", tool_name: str = "") -> list[int]:
    raw_ports = result.get("open_ports")
    if isinstance(raw_ports, list):
        parsed = []
        for p in raw_ports:
            try:
                port = int(p)
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535:
                parsed.append(port)
        if parsed:
            return sorted(set(parsed))

    return []


def _extract_url_from_tool_line(line: str) -> str:
    """Extract a URL from raw or JSONL tool output without swallowing JSON fields."""
    raw = str(line or "").strip()
    if not raw:
        return ""

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            for key in ("url", "input", "matched-at", "host"):
                value = str(data.get(key) or "").strip()
                if value.startswith(("http://", "https://")):
                    return value

    url_match = re.search(r"https?://[^\s\]\"'<>]+", raw)
    return url_match.group(0).rstrip(".,;") if url_match else ""


def _extract_port_service_evidence(result: dict[str, Any], tool_name: str = "") -> dict[int, dict[str, str]]:
    normalized_tool = str(tool_name or "").strip().lower()
    stdout = str(result.get("stdout") or "")
    command = _truncate_log(result.get("command"), 350)
    evidence: dict[int, dict[str, str]] = {}

    if normalized_tool in {"nmap", "nmap-vulscan", "vulscan"}:
        line_pattern = re.compile(r"^(?P<port>\d{1,5})/tcp\s+open\s+(?P<service>[a-zA-Z0-9\-_/\.]+)(?:\s+(?P<version>.*))?$")
        for raw in stdout.splitlines():
            line = str(raw or "").strip()
            match = line_pattern.match(line)
            if not match:
                continue
            try:
                port = int(match.group("port"))
            except Exception:
                continue
            if not (1 <= port <= 65535):
                continue
            service = str(match.group("service") or "").strip()
            version = str(match.group("version") or "").strip()
            evidence[port] = {
                "service": service,
                "version": version,
                "evidence": line,
                "command": command,
                "tool": normalized_tool,
            }

    if normalized_tool == "naabu":
        for raw in stdout.splitlines():
            line = str(raw or "").strip()
            match = re.search(r":(\d{1,5})\b", line)
            if not match:
                continue
            try:
                port = int(match.group(1))
            except Exception:
                continue
            if not (1 <= port <= 65535):
                continue
            if port not in evidence:
                evidence[port] = {
                    "service": "",
                    "version": "",
                    "evidence": line,
                    "command": command,
                    "tool": "naabu",
                }

    if normalized_tool in {"httpx", "whatweb"}:
        for raw in stdout.splitlines():
            line = str(raw or "").strip()
            if not line:
                continue
            url_raw = _extract_url_from_tool_line(line)
            if not url_raw:
                continue
            parsed = urlparse(url_raw)
            try:
                port = parsed.port
            except ValueError:
                continue
            if port is None and parsed.scheme == "https":
                port = 443
            elif port is None:
                port = 80
            if not (1 <= int(port) <= 65535):
                continue

            service = "https" if parsed.scheme == "https" else "http"
            version = ""
            if normalized_tool == "whatweb":
                server_match = re.search(r"Server\[([^\]]+)\]", line)
                if server_match:
                    version = str(server_match.group(1) or "").strip()

            if int(port) not in evidence:
                evidence[int(port)] = {
                    "service": service,
                    "version": version,
                    "evidence": line,
                    "command": command,
                    "tool": normalized_tool,
                }

    if normalized_tool == "nikto":
        target_port: int | None = None
        target_proto = ""
        target_host = ""
        for raw in stdout.splitlines():
            line = str(raw or "").strip()
            if not line:
                continue
            port_match = re.search(r"(?i)^\+\s*Target\s+Port:\s*(\d{1,5})\b", line)
            if port_match:
                try:
                    parsed_port = int(port_match.group(1))
                    if 1 <= parsed_port <= 65535:
                        target_port = parsed_port
                except Exception:
                    pass
            host_match = re.search(r"(?i)^\+\s*Target\s+Host(?:name)?:\s*(.+)$", line)
            if host_match:
                target_host = str(host_match.group(1) or "").strip()
            proto_match = re.search(r"(?i)^\+\s*Target\s+IP:\s*\S+\s*\(([^\)]+)\)", line)
            if proto_match:
                target_proto = str(proto_match.group(1) or "").strip().lower()

        if target_port is not None and target_port not in evidence:
            service = "https" if target_port == 443 or "https" in target_proto else "http"
            summary = f"Nikto target={target_host or '-'} port={target_port}"
            evidence[target_port] = {
                "service": service,
                "version": "",
                "evidence": summary,
                "command": command,
                "tool": "nikto",
            }

    return evidence


# ─────────────────────────────────────────────────────────────
# Asset discovery helpers
# ─────────────────────────────────────────────────────────────

DISCOVERED_SUBDOMAIN_DETAIL_KEYS = (
    "subdomains",
    "discovered_subdomains",
    "new_subdomains",
    "high_value_subdomains",
    "nonprod_subdomains",
)


def _normalize_discovered_host(value: Any, scope: str) -> str:
    host = str(value or "").strip().lower().strip(".")
    if not host:
        return ""
    if "://" in host:
        try:
            from urllib.parse import urlparse

            host = str(urlparse(host).hostname or "").strip().lower().strip(".")
        except Exception:
            return ""
    if host == scope or host.endswith(f".{scope}"):
        return host
    return ""


def _extract_assets_from_findings(findings: list[dict[str, Any]], root_domain: str) -> list[str]:
    """Extract discovered subdomains from the structured finding contract.

    Canonical fields for domain enumeration findings live under ``details``:
    ``subdomains`` for legacy LangGraph parsers and ``discovered_subdomains``
    for Kali-runner parsers. ``resolved_records`` supports DNS validators such
    as massdns/dnsx where each item carries ``subdomain`` plus record metadata.
    """
    scope = str(root_domain or "").strip().lower().lstrip("*.").strip(".")
    if not scope:
        return []

    candidates: set[str] = set()
    for finding in findings or []:
        details = finding.get("details") if isinstance(finding, dict) else {}
        if not isinstance(details, dict):
            continue

        for key in DISCOVERED_SUBDOMAIN_DETAIL_KEYS:
            values = details.get(key)
            if isinstance(values, str):
                values = [line.strip() for line in values.splitlines() if line.strip()]
            if not isinstance(values, list):
                continue
            for value in values:
                host = _normalize_discovered_host(value, scope)
                if host:
                    candidates.add(host)

        records = details.get("resolved_records")
        if isinstance(records, list):
            for record in records:
                if not isinstance(record, dict):
                    continue
                host = _normalize_discovered_host(record.get("subdomain"), scope)
                if host:
                    candidates.add(host)

    return sorted(candidates)


def _extract_assets_from_result(result: dict[str, Any], root_domain: str) -> list[str]:
    scope = str(root_domain or "").strip().lower().lstrip("*.").strip(".")
    if not scope:
        return []

    text = "\n".join(
        [
            str(result.get("stdout") or ""),
            str(result.get("output") or ""),
        ]
    )
    if not text.strip():
        return []

    host_pattern = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
    candidates: set[str] = set()
    for match in host_pattern.findall(text):
        host = _normalize_discovered_host(match, scope)
        if not host:
            continue
        candidates.add(host)

    return sorted(candidates)


def _register_discovered_assets(state: AgentState, root_domain: str, assets: list[str]) -> None:
    scope = str(root_domain or "").strip().lower().lstrip("*.").strip(".")
    if not scope:
        return

    current_assets = list(state.get("lista_ativos") or [])
    pending = list(state.get("pending_asset_scans") or [])
    scanned = set(state.get("scanned_assets") or [])

    eligible = [asset for asset in assets if asset and asset != scope]
    if not eligible:
        return

    added_assets = 0
    added_pending = 0
    for asset in sorted(set(eligible))[:MAX_DISCOVERED_ASSETS]:
        if asset not in current_assets:
            current_assets.append(asset)
            added_assets += 1
        if asset not in pending and asset not in scanned:
            pending.append(asset)
            added_pending += 1

    state["lista_ativos"] = current_assets
    state["pending_asset_scans"] = pending
    state["logs_terminais"].append(
        f"ReconNode: subdomains_discovered={len(eligible)} ativos_adicionados={added_assets} fila_scan={added_pending}"
    )


def _persist_discovered_assets_to_db(scan_job_id: int, owner_id: int, assets: list[str], source_tool: str = "recon") -> int:
    """Persiste subdomínios descobertos na tabela Asset do banco de dados."""
    try:
        from app.db.session import SessionLocal
        from app.models.models import Asset
        from datetime import datetime

        _db = SessionLocal()
        try:
            inserted_count = 0
            now = datetime.now()

            for asset_str in (assets or []):
                domain_normalized = str(asset_str or "").strip().lower()
                if not domain_normalized:
                    continue

                try:
                    existing = _db.query(Asset).filter(
                        Asset.owner_id == owner_id,
                        Asset.domain_or_ip == domain_normalized,
                    ).first()

                    if existing:
                        existing.last_seen = now
                        existing.last_scan_id = scan_job_id
                        existing.scan_count = (existing.scan_count or 0) + 1
                    else:
                        new_asset = Asset(
                            owner_id=owner_id,
                            domain_or_ip=domain_normalized,
                            asset_type="domain",
                            first_seen=now,
                            last_seen=now,
                            last_scan_id=scan_job_id,
                            scan_count=1,
                        )
                        _db.add(new_asset)
                        inserted_count += 1
                except Exception:
                    continue

            _db.commit()
            return inserted_count
        finally:
            _db.close()
    except Exception:
        return 0


# ─────────────────────────────────────────────────────────────
# DB execution tracking
# ─────────────────────────────────────────────────────────────

def _has_tool_run_in_db(scan_id: int, tool_name: str, target: str) -> bool:
    """Verifica se ferramenta já teve execução bem-sucedida para este target neste scan."""
    try:
        from app.db.session import SessionLocal
        from app.models.models import ExecutedToolRun

        db = SessionLocal()
        try:
            existing = db.query(ExecutedToolRun).filter(
                ExecutedToolRun.scan_job_id == scan_id,
                ExecutedToolRun.tool_name == tool_name.lower(),
                ExecutedToolRun.target == target.lower(),
                ExecutedToolRun.status == "success",
            ).first()
            return existing is not None
        finally:
            db.close()
    except Exception:
        logger.exception("Falha ao verificar execução idempotente da ferramenta")
        return False


def _record_tool_execution_in_db(scan_id: int, tool_name: str, target: str, execution_status: str = "success", error_msg: str | None = None, exec_time: float | None = None) -> None:
    """Registra execução da ferramenta no banco para idempotência."""
    try:
        from app.db.session import SessionLocal
        from app.models.models import ExecutedToolRun
        from datetime import datetime

        db = SessionLocal()
        try:
            normalized_tool = tool_name.lower()
            normalized_target = target.lower()
            existing = db.query(ExecutedToolRun).filter(
                ExecutedToolRun.scan_job_id == scan_id,
                ExecutedToolRun.tool_name == normalized_tool,
                ExecutedToolRun.target == normalized_target,
            ).first()

            if existing:
                existing.status = execution_status
                existing.error_message = error_msg
                existing.execution_time_seconds = exec_time
                existing.created_at = datetime.now()
            else:
                record = ExecutedToolRun(
                    scan_job_id=scan_id,
                    tool_name=normalized_tool,
                    target=normalized_target,
                    status=execution_status,
                    error_message=error_msg,
                    execution_time_seconds=exec_time,
                    created_at=datetime.now(),
                )
                db.add(record)
            db.commit()
        finally:
            db.close()
    except Exception:
        logger.exception("Falha ao registrar execução da ferramenta")


# ─────────────────────────────────────────────────────────────
# Validation / target resolution helpers
# ─────────────────────────────────────────────────────────────

def _validate_osint_targets(targets: list[str]) -> list[str]:
    import ipaddress

    valid = []
    for target in (targets or []):
        if not target or not isinstance(target, str):
            continue

        target_str = str(target).strip().lower()
        if not target_str or target_str in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
            continue

        try:
            ipaddress.ip_address(target_str.split("/")[0])
            valid.append(target_str)
            continue
        except ValueError:
            pass

        if "." in target_str and len(target_str) > 4:
            if (not target_str.startswith(".") and not target_str.endswith(".") and
                    all(c.isalnum() or c in ".-" for c in target_str)):
                valid.append(target_str)

    return valid


def _normalize_host_for_resolution(target: str) -> str:
    raw = str(target or "").strip().lower()
    if not raw:
        return ""
    try:
        if "://" in raw:
            parsed = urlparse(raw)
            return str(parsed.hostname or "").strip().lower()
    except Exception:
        pass
    return raw.split("/")[0].split(":")[0].strip().lower()


def _is_target_resolvable(target: str) -> bool:
    host = _normalize_host_for_resolution(target)
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}:
        return False
    try:
        socket.getaddrinfo(host, None)
        return True
    except Exception:
        return False


def _filter_resolvable_targets(targets: list[str]) -> tuple[list[str], list[str]]:
    valid: list[str] = []
    invalid: list[str] = []
    for target in targets or []:
        if _is_target_resolvable(target):
            valid.append(target)
        else:
            invalid.append(target)
    return valid, invalid


def _scope_compare_host(target: str) -> str:
    parsed = urlparse(str(target or "") if "://" in str(target or "") else f"http://{target}")
    host = (parsed.hostname or "").strip().lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}:
        return "local"
    return host


def _base_url_for_target(target: str) -> str:
    raw = str(target or "").strip()
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = parsed.hostname or raw.split("/")[0]
    if not host:
        return raw
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return f"{parsed.scheme or 'http'}://{netloc}/"


def _normalize_discovered_url(raw_value: Any, root: str) -> str:
    raw = str(raw_value or "").strip().strip("'\"<>")
    raw = raw.rstrip(".,);]")
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = f"http:{raw}"
    elif raw.startswith("/"):
        raw = urljoin(_base_url_for_target(root), raw)
    elif not re.match(r"^https?://", raw, flags=re.IGNORECASE):
        return ""

    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""

    root_host = _scope_compare_host(root)
    url_host = _scope_compare_host(raw)
    if root_host and url_host and root_host != url_host:
        return ""

    return raw.split("#", 1)[0]


def _collect_url_strings(value: Any, out: list[str]) -> None:
    if value is None:
        return
    if isinstance(value, str):
        out.extend(re.findall(r"https?://[^\s'\"<>]+", value))
        if value.startswith("/"):
            out.append(value)
        return
    if isinstance(value, dict):
        for nested in value.values():
            _collect_url_strings(nested, out)
        return
    if isinstance(value, (list, tuple, set)):
        for nested in value:
            _collect_url_strings(nested, out)


def _is_parameterized_url(url: str) -> bool:
    parsed = urlparse(str(url or "") if "://" in str(url or "") else f"http://{url}")
    return bool(parsed.query and "=" in parsed.query)


def _is_interesting_validation_path(url: str) -> bool:
    parsed = urlparse(str(url or "") if "://" in str(url or "") else f"http://{url}")
    path = (parsed.path or "").lower()
    if _is_parameterized_url(url):
        return True
    tokens = (
        "/api/", "/rest/", "/admin", "/login", "/user", "/users", "/basket",
        "/cart", "/order", "/ftp", "backup", ".bak", ".old", ".zip", ".sql",
        ".env", ".kdbx", "package.json", "package-lock.json", "node_modules",
    )
    return any(token in path for token in tokens)


def _discovered_validation_targets(state: AgentState, root: str, limit: int = 40) -> list[str]:
    raw_values: list[str] = []
    for finding in list(state.get("vulnerabilidades_encontradas") or []):
        if not isinstance(finding, dict):
            continue
        details = finding.get("details") if isinstance(finding.get("details"), dict) else {}
        for key in (
            "discovered_urls",
            "sensitive_urls",
            "candidate_urls",
            "robots_urls",
            "sitemap_urls",
            "urls",
            "endpoints",
            "evidence",
            "discovered_paths",
            "sensitive_paths",
            "exposed_artifacts",
            "exposed_source_paths",
            "sensitive_api_urls",
            "redirect_candidate_urls",
        ):
            _collect_url_strings(details.get(key), raw_values)

    normalized: list[str] = []
    for raw in raw_values:
        url = _normalize_discovered_url(raw, root)
        if url and _is_interesting_validation_path(url) and url not in normalized:
            normalized.append(url)

    normalized.sort(
        key=lambda item: (
            0 if _is_parameterized_url(item) else 1,
            0 if "/rest/" in item.lower() or "/api/" in item.lower() else 1,
            len(item),
        )
    )
    return normalized[: max(1, limit)]


def _targets_for_deep_scan(state: AgentState, limit: int | None = None) -> list[str]:
    """Return root + all discovered assets for deep analysis.

    ``limit`` is kept for backward-compatibility with callers that still pass
    it, but when called without a limit (or with limit=None) the full list is
    returned so every subdomain is analyzed.
    """
    root = str(state.get("target") or "").strip()
    candidates: list[str] = []
    if root:
        for token in re.split(r"[;,]", root):
            value = str(token or "").strip()
            if value and value not in candidates:
                candidates.append(value)

    for asset in list(state.get("scanned_assets") or []):
        host = str(asset or "").strip()
        if host and host not in candidates:
            candidates.append(host)

    for asset in list(state.get("pending_asset_scans") or []):
        host = str(asset or "").strip()
        if host and host not in candidates:
            candidates.append(host)

    url_limit = (limit * 6) if limit else max(60, len(candidates) * 4)
    for url in _discovered_validation_targets(state, root, limit=url_limit):
        if url and url not in candidates:
            candidates.append(url)

    if limit:
        return candidates[: max(1, limit)]
    return candidates


def _tools_for_validation_target(scan_target: str, tools: list[str]) -> list[str]:
    """Avoid running path-fuzzers against full query URLs."""
    if not _is_parameterized_url(scan_target):
        return tools
    preferred = {"sqlmap", "dalfox", "wapiti", "nuclei", "arjun", "curl-headers"}
    selected = [tool for tool in tools if tool in preferred]
    return selected or tools


# ─────────────────────────────────────────────────────────────
# WAF false positive filter
# ─────────────────────────────────────────────────────────────

def _suppress_waf_proxy_false_positives(
    findings: list[dict[str, Any]],
    step_name: str,
    default_target: str,
) -> list[dict[str, Any]]:
    if not findings:
        return findings

    waf_vendors: set[str] = set()
    header_blob_parts: list[str] = []
    nmap_vulscan_cve_findings: list[dict[str, Any]] = []
    evidence_blob_parts: list[str] = []

    for item in findings:
        details = item.get("details") or {}
        tool = str(details.get("tool") or "").strip().lower()

        if tool == "wafw00f" and details.get("waf_detected"):
            vendor = str(details.get("waf_vendor") or "").strip().lower()
            if vendor:
                waf_vendors.add(vendor)

        if tool == "curl-headers":
            raw_headers = str(details.get("http_headers_raw") or "")
            if raw_headers:
                header_blob_parts.append(raw_headers.lower())

        if tool == "nmap-vulscan" and details.get("cve"):
            nmap_vulscan_cve_findings.append(item)
            evidence = str(details.get("evidence") or "").lower()
            if evidence:
                evidence_blob_parts.append(evidence)

    if not nmap_vulscan_cve_findings:
        return findings

    if not waf_vendors:
        return findings

    header_blob = "\n".join(header_blob_parts)
    evidence_blob = "\n".join(evidence_blob_parts)

    header_indicates_waf = any(
        token in header_blob
        for token in ["server: cloudflare", "cf-ray", "cf-cache-status", "__cf_bm", "cloudflare"]
    )
    evidence_indicates_proxy = any(
        token in evidence_blob
        for token in ["cloudflare", "http proxy", "reverse proxy", "proxy"]
    )

    known_waf = any(model in " ".join(sorted(waf_vendors)) for model in KNOWN_WAF_MODELS)

    should_suppress = header_indicates_waf and known_waf and evidence_indicates_proxy
    if not should_suppress:
        return findings

    filtered_findings = [
        item
        for item in findings
        if not (
            str((item.get("details") or {}).get("tool") or "").strip().lower() == "nmap-vulscan"
            and bool((item.get("details") or {}).get("cve"))
        )
    ]

    filtered_findings.append(
        {
            "title": "nmap-vulscan suprimido por possivel falso positivo de WAF/proxy",
            "severity": "info",
            "risk_score": 1,
            "source_worker": "analise_vulnerabilidade",
            "details": {
                "node": "vuln",
                "step": step_name,
                "asset": default_target,
                "tool": "wafw00f",
                "waf_detected": True,
                "waf_vendors": sorted(waf_vendors),
                "header_validated": True,
                "suppressed_tool": "nmap-vulscan",
                "suppressed_cve_count": len(nmap_vulscan_cve_findings),
                "reason": "target protegido por WAF/proxy (ex.: Cloudflare) com comportamento de resposta em portas/proxy que gera CVEs nao aplicaveis",
            },
        }
    )

    return filtered_findings


# ─────────────────────────────────────────────────────────────
# Core tool execution engine
# ─────────────────────────────────────────────────────────────

def _run_tools_and_collect(
    state: AgentState,
    tools: list[str],
    scan_target: str,
    step_name: str,
    log_prefix: str,
    root_domain: str = "",
    skill_context: dict[str, Any] | None = None,
    all_targets: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[int], list[str], dict[int, dict[str, str]]]:
    """Runs the given tools against `scan_target` with parallel dispatch.

    When ``all_targets`` is supplied and contains more than one host, batch-
    capable tools (naabu, nmap, httpx, nuclei, etc.) receive the full list so
    the Kali runner can invoke them ONCE against all hosts via ``-iL`` /
    ``-list`` / ``-l``.  Tools that do not have a batch profile ignore the
    list and run single-target as usual.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from time import perf_counter
    # Import autonomy helpers lazily to avoid circular import at module level
    from app.graph.nodes.supervisor import (
        _append_action,
        _append_observation,
        _append_error,
        _update_tool_runtime_metrics,
    )

    all_findings: list[dict[str, Any]] = []
    discovered_ports: set[int] = set()
    discovered_assets: set[str] = set()
    port_evidence: dict[int, dict[str, str]] = {}
    step_success = False
    skill_context = dict(skill_context or {})
    skill_id = str(skill_context.get("skill_id") or "").strip()

    # 1) Skip tools already executed (in-state) — dedup key is
    # `{phase_id}|{target}|{tool}`. The SAME tool legitimately runs in
    # multiple pentest phases for DIFFERENT views (httpx in P02 port
    # probe vs P05 header fingerprint; nuclei in P09/P11/P13/...; nmap in
    # P02/P18). Deduping globally by `tool|target` wrongly skipped the
    # tool in every later phase. The phase id scopes the dedup so the
    # tool runs once PER PHASE, never 3x within one phase.
    pending_tools: list[str] = []
    scan_id = state.get("scan_id")
    try:
        from app.graph.mission import PENTEST_PHASES as _PP
        _idx = int(state.get("pentest_phase_index", 0) or 0)
        _phase_id = str(_PP[_idx]["id"]) if 0 <= _idx < len(_PP) else "P00"
    except Exception:
        _phase_id = "P00"
    runs_so_far = state.get("executed_tool_runs", []) or []
    for tool in tools:
        run_key = f"{_phase_id}|{scan_target}|{tool}".lower()
        runtime_meta = dict((state.get("tool_runtime") or {}).get(tool) or (state.get("tool_runtime") or {}).get(str(tool).lower()) or {})
        tool_done = int(runtime_meta.get("success", 0) or 0) >= 1 or int(runtime_meta.get("skipped", 0) or 0) >= 1
        retry_exhausted = int(runtime_meta.get("attempts", 0) or 0) >= 2
        if run_key in (r.lower() for r in runs_so_far):
            if tool_done or retry_exhausted:
                state["logs_terminais"].append(
                    f"{log_prefix}: tool={tool} skipped=already_executed_in_{_phase_id}"
                )
                continue
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} retrying_after_failure_in_{_phase_id}"
            )
        pending_tools.append(tool)

    if not pending_tools:
        return all_findings, sorted(discovered_ports), sorted(discovered_assets), port_evidence

    # 2) Dispatch in parallel
    state["logs_terminais"].append(
        f"{log_prefix}: dispatching {len(pending_tools)} tools in parallel: {', '.join(pending_tools)}"
    )

    # Per-tool extra_args derived from the selected technique. The supervisor
    # may have populated tactic.extra_args (e.g. `--dbms=mssql` for sqlmap on
    # ASP/MSSQL stacks) via the tech-stack auto-lock. We thread that down to
    # the Kali runner so the materialised command reflects the strategy.
    technique_extra_args_by_tool: dict[str, list[str]] = {}
    raw_tech_args = (skill_context.get("technique") or {}).get("extra_args") or {}
    if isinstance(raw_tech_args, dict):
        for key, value in raw_tech_args.items():
            if isinstance(value, list):
                technique_extra_args_by_tool[str(key).strip().lower()] = [str(v) for v in value]
    contract_extra_args = (skill_context.get("skill_contract") or {}).get("extra_args") or {}
    if isinstance(contract_extra_args, dict):
        for key, value in contract_extra_args.items():
            if isinstance(value, list):
                technique_extra_args_by_tool.setdefault(str(key).strip().lower(), [str(v) for v in value])

    def _dispatch_one(tool: str) -> tuple[str, dict, float]:
        exec_start = perf_counter()
        tool_args = technique_extra_args_by_tool.get(str(tool).strip().lower(), [])
        try:
            r = execute_tool_with_workers(
                tool,
                scan_target,
                scan_mode=state["scan_mode"],
                scan_id=scan_id if isinstance(scan_id, int) else None,
                skill_id=skill_id or None,
                skill_contract={
                    **dict(skill_context.get("skill_contract") or {}),
                    "mcp_adapter_contract": dict(skill_context.get("mcp_adapter_contract") or {}),
                    "agent_contract": dict(skill_context.get("agent_contract") or {}),
                    "multi_agent": bool(skill_context.get("multi_agent")),
                    "llm_reasoning": dict(skill_context.get("llm_reasoning") or {}),
                    "operational_strategy_id": (state.get("operational_strategy") or {}).get("id"),
                },
                technique=dict(skill_context.get("technique") or {}),
                evidence_required=list(skill_context.get("evidence_required") or []),
                constraints=list(skill_context.get("constraints") or []),
                worker_rules=dict(skill_context.get("worker_rules") or {}),
                sub_agent_plan=list(skill_context.get("sub_agent_plan") or []),
                playbook=str(skill_context.get("playbook_title") or ""),
                extra_args=tool_args,
                targets=all_targets if all_targets and len(all_targets) > 1 else None,
            )
        except Exception as exc:
            r = {"status": "error", "dispatch_error": f"{type(exc).__name__}: {exc}"}
        return tool, r, perf_counter() - exec_start

    completions: list[tuple[str, dict, float]] = []
    with ThreadPoolExecutor(max_workers=6, thread_name_prefix=f"tool-{log_prefix}") as ex:
        future_map = {ex.submit(_dispatch_one, t): t for t in pending_tools}
        for fut in as_completed(future_map):
            try:
                completions.append(fut.result())
            except Exception as exc:
                t = future_map[fut]
                completions.append((t, {"status": "error", "dispatch_error": str(exc)}, 0.0))

    # 3) Serial post-processing — mutates state safely
    for tool, result, exec_time in completions:
        # Phase-scoped run id — matches the dedup key above so the SAME
        # tool can run once per phase (P02 httpx vs P05 httpx) but not
        # twice within the same phase.
        run_id = f"{_phase_id}|{scan_target}|{tool}".lower()
        _sync_step_to_db(state, f"{step_name} · {tool}")
        # Update phase_ledger for current pentest phase
        current_phase_id = str(state.get("current_pentest_phase_id") or "")
        if current_phase_id:
            _update_phase_ledger_for_tool(state, current_phase_id, tool, result, exec_time)
        _append_action(
            state,
            "tool_start",
            {
                "tool": tool,
                "target": scan_target,
                "step": step_name,
                "group": log_prefix,
                "skill_id": skill_id,
                "skill_invocation_id": skill_context.get("skill_invocation_id"),
                "technique": (skill_context.get("technique") or {}).get("name"),
            },
        )
        if skill_id:
            result.setdefault("skill_id", skill_id)
            result.setdefault("skill_invocation_id", skill_context.get("skill_invocation_id"))
            result.setdefault("technique", (skill_context.get("technique") or {}).get("name"))
        state["executed_tool_runs"].append(run_id)

        raw_command = str(result.get("command") or "").strip()
        raw_return_code = result.get("return_code")
        raw_stdout = str(result.get("stdout") or "").strip()
        raw_stderr = str(result.get("stderr") or "").strip()
        raw_dispatch_error = str(result.get("dispatch_error") or "").strip()

        execution_blob_parts: list[str] = []
        if raw_command:
            execution_blob_parts.append(f"command={raw_command}")
        if raw_return_code is not None:
            execution_blob_parts.append(f"return_code={raw_return_code}")
        if raw_dispatch_error:
            execution_blob_parts.append(f"dispatch_error={raw_dispatch_error}")
        if raw_stdout:
            execution_blob_parts.append(f"stdout:\n{raw_stdout}")
        if raw_stderr:
            execution_blob_parts.append(f"stderr:\n{raw_stderr}")
        execution_blob = "\n\n".join(execution_blob_parts)

        if scan_id:
            exec_status = result.get("status", "unknown")
            if exec_status == "executed":
                db_status = "success"
            elif exec_status == "skipped":
                db_status = "skipped"
            else:
                db_status = "failed"
            _record_tool_execution_in_db(
                scan_id=scan_id,
                tool_name=tool,
                target=scan_target,
                execution_status=db_status,
                error_msg=_truncate_log(execution_blob, 12000) if execution_blob else None,
                exec_time=exec_time,
            )

        state["logs_terminais"].append(f"{log_prefix}: tool={tool} status={result.get('status', 'unknown')}")
        if result.get("source_agent_name"):
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} agent={result.get('source_agent_name')}"
            )
        if result.get("source_agent_id"):
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} agent_id={result.get('source_agent_id')}"
            )
        if result.get("dispatch_task_name"):
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} dispatch_task={result.get('dispatch_task_name')}"
            )
        if result.get("dispatch_task_id"):
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} dispatch_id={result.get('dispatch_task_id')}"
            )
        if result.get("dispatch_error"):
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} dispatch_error={_truncate_log(result.get('dispatch_error'), 220)}"
            )
            _append_error(
                state,
                f"tool={tool} dispatch_error={_truncate_log(result.get('dispatch_error'), 220)}",
                source=log_prefix,
            )
        _register_tool_result_metric(state, str(result.get("status") or ""))
        _update_tool_runtime_metrics(state, tool=tool, status=str(result.get("status") or ""))
        # Fase 2 — consume o envelope v1 do MCP (findings_raw extraídos na
        # borda, conservadores). Vai para um acumulador dedicado no state,
        # com cap (state slim), para o evidence gate / findings_extractor
        # usarem sem re-varrer stdout.
        envelope = result.get("envelope") if isinstance(result.get("envelope"), dict) else None
        if envelope:
            findings_raw = list(envelope.get("findings_raw") or [])
            if findings_raw:
                bucket = list(state.get("envelope_findings") or [])
                bucket.append({
                    "tool": tool,
                    "target": scan_target,
                    "phase_id": _phase_id,
                    "job_id": envelope.get("job_id") or "",
                    "findings_raw": findings_raw[:20],
                    "findings_raw_count": len(findings_raw),
                    "quality_flags": list(envelope.get("quality_flags") or []),
                })
                state["envelope_findings"] = bucket[-200:]
                metrics = dict(state.get("mission_metrics") or {})
                metrics["envelope_findings_total"] = int(metrics.get("envelope_findings_total") or 0) + len(findings_raw)
                state["mission_metrics"] = metrics
                state["logs_terminais"].append(
                    f"{log_prefix}: tool={tool} envelope_findings={len(findings_raw)} flags={','.join(envelope.get('quality_flags') or []) or '-'}"
                )
        if result.get("status") == "executed":
            step_success = True
            _append_observation(
                state,
                f"tool={tool} target={scan_target} executed em {round(exec_time, 2)}s",
                source=log_prefix,
            )
        else:
            _append_error(
                state,
                f"tool={tool} target={scan_target} status={result.get('status', 'unknown')}",
                source=log_prefix,
            )

        cmd = _truncate_log(result.get("command"))
        if cmd:
            state["logs_terminais"].append(f"{log_prefix}: tool={tool} cmd={cmd}")

        rc = result.get("return_code")
        if rc is not None:
            state["logs_terminais"].append(f"{log_prefix}: tool={tool} return_code={rc}")

        preview_limit = 300

        stdout_preview = _truncate_log(result.get("stdout"), preview_limit)
        if stdout_preview:
            state["logs_terminais"].append(f"{log_prefix}: tool={tool} stdout={stdout_preview}")

        stderr_preview = _truncate_log(result.get("stderr"), preview_limit)
        if stderr_preview:
            state["logs_terminais"].append(f"{log_prefix}: tool={tool} stderr={stderr_preview}")

        tool_specific_findings = _extract_tool_output_findings(result, step_name, scan_target)
        # Backend-local tools (code-analyzer) ship findings inside the dict
        # directly — bypass the regex parsers since the analyzer already
        # produced structured items via convert_to_findings().
        extracted_local = list(result.get("findings_extracted") or [])
        if extracted_local:
            tool_specific_findings = list(tool_specific_findings or []) + extracted_local
        if tool_specific_findings:
            all_findings.extend(tool_specific_findings)
            _append_observation(
                state,
                f"tool={tool} generated_findings={len(tool_specific_findings)}",
                source=log_prefix,
            )
            state["logs_terminais"].append(
                f"{log_prefix}: tool={tool} tool_findings={len(tool_specific_findings)}"
            )
            for asset in _extract_assets_from_findings(tool_specific_findings, root_domain=root_domain):
                discovered_assets.add(asset)
            # Propaga inject_to_state do WhatWeb para o state global do scan.
            # O parser WhatWeb rico emite allowed_http_methods, edge_control_detected,
            # site_classes, low_priority_targets e trigger_origin_discovery.
            if tool == "whatweb":
                for finding in tool_specific_findings:
                    _inject = (finding.get("details") or {}).get("inject_to_state") or {}
                    if _inject.get("allowed_http_methods"):
                        existing = list(state.get("allowed_http_methods") or [])
                        for v in _inject["allowed_http_methods"]:
                            if v not in existing:
                                existing.append(v)
                        state["allowed_http_methods"] = existing
                    if _inject.get("edge_control_detected"):
                        state["edge_control_detected"] = True
                    if _inject.get("site_classes"):
                        existing_cls = list(state.get("site_classes") or [])
                        for cls in _inject["site_classes"]:
                            if cls not in existing_cls:
                                existing_cls.append(cls)
                        state["site_classes"] = existing_cls
                    if _inject.get("low_priority_targets"):
                        lp = list(state.get("low_priority_targets") or [])
                        for t in _inject["low_priority_targets"]:
                            if t not in lp:
                                lp.append(t)
                        state["low_priority_targets"] = lp
                    if _inject.get("trigger_origin_discovery"):
                        state["trigger_origin_discovery"] = True
                        state["logs_terminais"].append(
                            f"{log_prefix}: whatweb detectou CDN — agendando origin discovery"
                        )
        extracted_ports = _extract_open_ports(result, step_name=step_name, tool_name=tool)
        for port in extracted_ports:
            discovered_ports.add(port)

        for port, evidence in _extract_port_service_evidence(result, tool_name=tool).items():
            if port not in port_evidence:
                port_evidence[port] = evidence
            else:
                existing = port_evidence.get(port, {})
                if not existing.get("version") and evidence.get("version"):
                    existing["version"] = evidence.get("version", "")
                if not existing.get("service") and evidence.get("service"):
                    existing["service"] = evidence.get("service", "")
                if not existing.get("evidence") and evidence.get("evidence"):
                    existing["evidence"] = evidence.get("evidence", "")
                if not existing.get("command") and evidence.get("command"):
                    existing["command"] = evidence.get("command", "")
                port_evidence[port] = existing

        for asset in _extract_assets_from_result(result, root_domain=root_domain):
            discovered_assets.add(asset)

    all_findings = _suppress_waf_proxy_false_positives(
        all_findings,
        step_name=step_name,
        default_target=scan_target,
    )
    try:
        from app.services.vulnerability_learning_service import enrich_findings_with_accepted_learning

        all_findings = enrich_findings_with_accepted_learning(all_findings)
    except Exception:
        pass

    # ── Offensive Reasoning: evaluate findings through attacker lens ──────────
    if all_findings:
        _apply_offensive_reasoning_to_findings(state, all_findings, step_name, scan_target)

    _mark_step_metric(state, step_success)
    return all_findings, sorted(discovered_ports), sorted(discovered_assets), port_evidence


def _apply_offensive_reasoning_to_findings(
    state: AgentState,
    findings: list[dict[str, Any]],
    phase_id: str,
    target: str,
) -> None:
    """Hook called after every tool batch execution.

    Runs offensive reasoning on new findings, updates campaign state,
    generates hypotheses, attack paths, post-exploitation tasks, and
    adjusts noise profile and phase priorities.
    """
    try:
        from app.services.offensive_reasoning import apply_offensive_reasoning, get_offensive_priority_phases
        from app.services.exploit_chain import correlate_findings_to_chains

        campaign = dict(state.get("campaign") or {})
        if not campaign:
            return  # Campaign not initialized — skip (will be initialized in initial_state)

        # Apply offensive reasoning
        updated_campaign = apply_offensive_reasoning(campaign, findings, phase_id, target)

        # Run chain correlation
        observations = list(updated_campaign.get("offensive_observations") or [])
        fragments = list(updated_campaign.get("chaining_candidates") or [])
        chain_result = correlate_findings_to_chains(observations, fragments)

        # Update validated chains
        existing_chain_ids = {c.get("chain_instance_id") for c in (state.get("validated_chains") or [])}
        new_confirmed = [
            c for c in (chain_result.get("confirmed") or [])
            if c.get("chain_instance_id") not in existing_chain_ids
        ]
        if new_confirmed:
            chains = list(state.get("validated_chains") or [])
            chains.extend(new_confirmed)
            state["validated_chains"] = chains
            updated_campaign["validated_chains"] = chains
            for chain in new_confirmed:
                logger.info(
                    "EXPLOIT_CHAIN confirmed chain=%s impact=%s cvss=%.1f",
                    chain.get("name"), chain.get("impact"), float(chain.get("cvss_estimate") or 0),
                )
                from app.graph.nodes.supervisor import _append_observation
                _append_observation(
                    state,
                    f"EXPLOIT_CHAIN_CONFIRMED: {chain['name']} (CVSS ~{chain.get('cvss_estimate')})",
                    source=phase_id,
                )

        # Persist campaign state
        state["campaign"] = updated_campaign
        state["attack_paths"] = list(updated_campaign.get("attack_paths") or [])
        state["active_hypotheses"] = list(updated_campaign.get("active_hypotheses") or [])
        state["offensive_observations"] = list(updated_campaign.get("offensive_observations") or [])[-200:]
        state["post_exploitation_queue"] = list(updated_campaign.get("post_exploitation_queue") or [])
        state["chaining_candidates"] = list(updated_campaign.get("chaining_candidates") or [])

        # Update noise profile on state
        new_noise = str(updated_campaign.get("noise_profile") or "balanced")
        if new_noise != state.get("noise_profile"):
            state["noise_profile"] = new_noise
            state["logs_terminais"].append(
                f"[offensive_reasoning] noise_profile={new_noise} "
                f"reason={updated_campaign.get('noise_profile_reason', '')}"
            )

        # Log offensive state advancement
        stage = str(updated_campaign.get("current_stage") or "initial_access")
        state["logs_terminais"].append(
            f"[offensive_reasoning] phase={phase_id} "
            f"stage={stage} "
            f"hypotheses={len(state.get('active_hypotheses') or [])} "
            f"paths={len(state.get('attack_paths') or [])} "
            f"chains_confirmed={chain_result.get('chains_confirmed', 0)} "
            f"promotions={len(updated_campaign.get('phase_promotions') or [])}"
        )

        # Update offensive_priority_queue from phase promotions
        promotions = list(updated_campaign.get("phase_promotions") or [])
        if promotions:
            ledger = dict(state.get("phase_ledger") or {})
            pending_phases = [
                p["id"] for p in PENTEST_PHASES
                if dict(ledger.get(p["id"]) or {}).get("status") not in ("completed", "skipped")
            ]
            prioritized = get_offensive_priority_phases(updated_campaign, pending_phases)
            state["offensive_priority_queue"] = [
                {"phase_id": pid, "reason": "offensive_promotion"}
                for pid in prioritized[:10]
            ]

    except Exception:
        logger.exception("Offensive reasoning hook failed — continuing without it")


# ─────────────────────────────────────────────────────────────
# Phase ledger helpers — deterministic P01–P22 pentest orchestration
# ─────────────────────────────────────────────────────────────

def _init_phase_ledger() -> dict[str, Any]:
    """Returns a fresh phase_ledger with all 22 phases set to 'pending'."""
    ledger: dict[str, Any] = {}
    for phase in PENTEST_PHASES:
        pid = str(phase["id"])
        ledger[pid] = {
            "phase_id": pid,
            "name": phase.get("title", ""),
            "status": "pending",
            "started_at": None,
            "completed_at": None,
            "tools_attempted": [],
            "tools_succeeded": [],
            "tools_failed": [],
            "tools_skipped": [],
            "evidence_ids": [],
            "evidence_persisted": False,
            "parser_result": None,
            "exit_criteria_met": False,
            "can_advance": False,
            "validation_result": {"status": "pending", "reason": "not started", "can_advance": False},
            "retry_count": 0,
            "skip_reason": None,
            "mcp_status": "not_attempted",
            "mcp_failures": [],
            "skill_context": {},
            "tool_execution_log": [],
            "learning_feedback": {
                "payloads_effective": [],
                "tool_errors": [],
                "next_phase_recommendations": [],
            },
        }
    return ledger


def _update_phase_ledger_for_tool(
    state: AgentState,
    phase_id: str,
    tool: str,
    result: dict[str, Any],
    exec_time: float = 0.0,
) -> None:
    """Updates the phase_ledger entry for a tool execution result.

    Called from _run_tools_and_collect after each tool completes.
    Updates tool lists, evidence flags, and MCP status.
    """
    if not phase_id:
        return

    ledger = dict(state.get("phase_ledger") or {})
    if phase_id not in ledger:
        ledger[phase_id] = _init_phase_ledger().get(phase_id, {})

    entry = dict(ledger[phase_id])

    tool_lower = str(tool or "").strip().lower()
    status = str(result.get("status") or "").strip()
    dispatch_error = str(result.get("dispatch_error") or "").strip()
    mcp_used = bool(result.get("mcp_used") or result.get("via_mcp"))

    # Track MCP usage and failures
    if dispatch_error and "mcp" in dispatch_error.lower():
        mcp_failures = list(entry.get("mcp_failures") or [])
        mcp_failures.append({
            "tool": tool_lower,
            "error": dispatch_error[:500],
            "ts": datetime.now().isoformat(),
        })
        entry["mcp_failures"] = mcp_failures
        if str(entry.get("mcp_status") or "") != "unavailable":
            entry["mcp_status"] = "unavailable"
    elif mcp_used:
        entry["mcp_status"] = "available"
    elif entry.get("mcp_status") == "not_attempted":
        entry["mcp_status"] = "direct"

    # Track tool results
    attempted = list(entry.get("tools_attempted") or [])
    succeeded = list(entry.get("tools_succeeded") or [])
    failed = list(entry.get("tools_failed") or [])
    skipped_list = list(entry.get("tools_skipped") or [])

    if tool_lower not in attempted:
        attempted.append(tool_lower)

    if status == "executed":
        if tool_lower not in succeeded:
            succeeded.append(tool_lower)
        entry["evidence_persisted"] = True
    elif status == "skipped":
        if tool_lower not in skipped_list:
            skipped_list.append(tool_lower)
    else:
        if tool_lower not in failed:
            failed.append(tool_lower)

    entry["tools_attempted"] = attempted
    entry["tools_succeeded"] = succeeded
    entry["tools_failed"] = failed
    entry["tools_skipped"] = skipped_list

    # Record in tool_execution_log
    tool_log = list(entry.get("tool_execution_log") or [])
    tool_log.append({
        "tool": tool_lower,
        "status": status,
        "exit_code": result.get("return_code"),
        "mcp_used": mcp_used,
        "dispatch_error": dispatch_error[:200] if dispatch_error else None,
        "exec_time_s": round(exec_time, 2),
        "ts": datetime.now().isoformat(),
    })
    entry["tool_execution_log"] = tool_log

    # Set running status if pending
    if entry.get("status") == "pending":
        entry["status"] = "running"
        entry["started_at"] = entry.get("started_at") or datetime.now().isoformat()

    # Register parser_result when a tool executes successfully.
    # A tool that ran IS the parser result — phases must not be blocked
    # because a tool found zero items (e.g. subfinder finds no subs on a
    # fresh domain). We also extract findings for the count, but execution
    # alone is sufficient to satisfy the exit criterion.
    if status == "executed" and not entry.get("parser_result"):
        findings = _extract_tool_output_findings(result, phase_id, str(state.get("target") or ""))
        entry["parser_result"] = {
            "tool": tool_lower,
            "findings_count": len(findings) if findings else 0,
            "ts": datetime.now().isoformat(),
            "status": "executed",
        }

    ledger[phase_id] = entry
    state["phase_ledger"] = ledger


def validate_phase_exit_criteria(
    state: AgentState,
    phase_id: str,
) -> tuple[bool, str, str]:
    """Check whether phase_id satisfies all exit criteria from its PHASE_CONTRACT.

    Returns:
        (can_advance: bool, status: str, reason: str)

    Statuses:
        completed   — all criteria met; supervisor may advance to next phase
        partial     — tools attempted but not all criteria satisfied; may retry
        failed      — required tools attempted and all failed; skip with reason
        not_started — no tools attempted yet
        skipped     — phase was explicitly skipped with a recorded reason
        error       — contract not found for phase_id
    """
    contract = PHASE_CONTRACTS.get(phase_id)
    if not contract:
        return False, "error", f"No PHASE_CONTRACT found for {phase_id}"

    ledger = dict(state.get("phase_ledger") or {})
    entry = dict(ledger.get(phase_id) or {})

    # Already finalized
    entry_status = str(entry.get("status") or "pending")
    if entry_status == "skipped":
        skip_reason = str(entry.get("skip_reason") or "not recorded")
        return True, "skipped", f"Phase {phase_id} skipped: {skip_reason}"
    if entry_status == "completed":
        return True, "completed", f"Phase {phase_id} already marked completed"

    tools_attempted = list(entry.get("tools_attempted") or [])
    tools_succeeded = list(entry.get("tools_succeeded") or [])
    evidence_persisted = bool(entry.get("evidence_persisted"))
    parser_result = entry.get("parser_result")
    mcp_failures = list(entry.get("mcp_failures") or [])

    required_tools = list(contract.get("required_tools") or [])
    exit_c = dict(contract.get("exit_criteria") or {})
    retry_policy = dict(contract.get("retry_policy") or {})

    min_attempted = int(exit_c.get("min_required_tools_attempted", 1))
    min_succeeded = int(exit_c.get("min_required_tools_succeeded", 1))
    needs_evidence = bool(exit_c.get("evidence_persisted", True))
    # Default False: parser_result auto-registers on execution in
    # _update_phase_ledger_for_tool; phases that never set this key
    # explicitly should not be permanently blocked.
    needs_parser = bool(exit_c.get("parser_result_registered", False))
    max_retries = int(retry_policy.get("max_retries", 2))

    req_attempted = [t for t in required_tools if t in tools_attempted]
    req_succeeded = [t for t in required_tools if t in tools_succeeded]
    req_failed = [t for t in required_tools if t in entry.get("tools_failed", [])]

    # MCP architectural failure: MCP required but all tools failed via MCP
    if mcp_failures and not tools_succeeded:
        # After max_retries MCP failures the scan must continue — mark as
        # partial-skip rather than blocking the entire pipeline forever.
        if len(mcp_failures) > max_retries:
            reason = (
                f"Phase {phase_id}: MCP unavailable after {len(mcp_failures)} failures "
                f"(max_retries={max_retries}). Advancing as partial skip."
            )
            logger.warning("PHASE_LEDGER [%s] mcp_failure_skip errors=%d", phase_id, len(mcp_failures))
            return True, "partial", reason
        reason = (
            f"Phase {phase_id}: MCP architectural failure — {len(mcp_failures)} MCP error(s). "
            "Tools attempted but MCP was unavailable. Phase is PARTIAL. "
            "Advance blocked until MCP is restored or phase explicitly skipped."
        )
        logger.error("PHASE_LEDGER [%s] mcp_architectural_failure errors=%d", phase_id, len(mcp_failures))
        return False, "mcp_failure", reason

    if not tools_attempted:
        return False, "not_started", f"Phase {phase_id}: no tools attempted yet"

    if len(req_attempted) < min_attempted:
        reason = (
            f"Phase {phase_id}: required tools not attempted "
            f"({len(req_attempted)}/{min_attempted}). Required: {required_tools}"
        )
        return False, "partial", reason

    if len(req_succeeded) < min_succeeded:
        # All required tools failed — advance as failed-skip after retries
        # so the pipeline doesn't stall on an unreachable service.
        if req_failed and len(req_failed) >= len(required_tools):
            tool_log = list(entry.get("tool_execution_log") or [])
            req_attempts = sum(
                1 for e in tool_log
                if e.get("tool", "").lower() in {t.lower() for t in required_tools}
            )
            if req_attempts > max_retries:
                reason = (
                    f"Phase {phase_id}: all required tools failed after "
                    f"{req_attempts} attempts (max_retries={max_retries}). "
                    f"Advancing as failed-skip — {req_failed}."
                )
                logger.warning("PHASE_LEDGER [%s] all_required_failed_skip tools=%s", phase_id, req_failed)
                return True, "partial", reason
            reason = (
                f"Phase {phase_id}: all required tools failed — {req_failed}. "
                "Phase cannot complete. Mark as failed+skip or retry with optional tools."
            )
            return False, "failed", reason
        reason = (
            f"Phase {phase_id}: required tools succeeded {len(req_succeeded)}/{min_succeeded}. "
            f"Failed: {req_failed}. Try optional tools."
        )
        return False, "partial", reason

    if needs_evidence and not evidence_persisted:
        return False, "partial", f"Phase {phase_id}: tool ran but evidence not persisted yet"

    if needs_parser and not parser_result:
        return False, "partial", f"Phase {phase_id}: parser/validator result not registered"

    return True, "completed", (
        f"Phase {phase_id}: all exit criteria met — "
        f"tools_succeeded={tools_succeeded}, evidence_persisted={evidence_persisted}"
    )


def route_next_required_phase(state: AgentState) -> str | None:
    """Returns the next phase_id to execute, or None if all phases done.

    Normally follows sequential P01→P22 order. When the offensive_priority_queue
    has promoted phases (based on high-impact findings), those are moved to the
    front — but only if they are still pending in the ledger.
    """
    ledger = dict(state.get("phase_ledger") or {})
    pending = [
        str(phase["id"])
        for phase in PENTEST_PHASES
        if dict(ledger.get(str(phase["id"])) or {}).get("status") not in ("completed", "skipped")
    ]

    if not pending:
        return None

    # Check offensive priority queue for promoted phases
    priority_queue = list(state.get("offensive_priority_queue") or [])
    for item in priority_queue:
        pid = str(item.get("phase_id") or "")
        if pid in pending:
            logger.info(
                "OFFENSIVE_PRIORITY routing to promoted phase=%s reason=%s",
                pid, item.get("reason", ""),
            )
            return pid

    # Default: next sequential pending phase
    return pending[0]


def finalize_phase_in_ledger(
    state: AgentState,
    phase_id: str,
    can_advance: bool,
    status: str,
    reason: str,
) -> None:
    """Writes the final validation result into phase_ledger and updates pentest_phase_index."""
    ledger = dict(state.get("phase_ledger") or {})
    entry = dict(ledger.get(phase_id) or {})

    entry["status"] = status if not can_advance else "completed"
    entry["exit_criteria_met"] = can_advance
    entry["can_advance"] = can_advance
    entry["validation_result"] = {
        "status": status,
        "reason": reason,
        "can_advance": can_advance,
        "ts": datetime.now().isoformat(),
    }
    if can_advance and not entry.get("completed_at"):
        entry["completed_at"] = datetime.now().isoformat()

    ledger[phase_id] = entry
    state["phase_ledger"] = ledger

    # Advance pentest_phase_index when phase is completed or skipped
    if can_advance:
        current_index = int(state.get("pentest_phase_index") or 0)
        state["pentest_phase_index"] = current_index + 1
        next_phase = route_next_required_phase(state)
        state["current_pentest_phase_id"] = next_phase or ""
        logger.info(
            "PHASE_LEDGER [%s] finalized status=%s can_advance=%s next_phase=%s",
            phase_id, entry["status"], can_advance, next_phase or "all_done",
        )
    else:
        logger.warning(
            "PHASE_LEDGER [%s] blocked status=%s reason=%s",
            phase_id, status, reason[:120],
        )

    # Persist phase_ledger snapshot to DB
    scan_id = state.get("scan_id")
    if scan_id:
        try:
            from app.db.session import SessionLocal
            from app.models.models import ScanJob
            _db = SessionLocal()
            try:
                job = _db.query(ScanJob).filter(ScanJob.id == scan_id).first()
                if job:
                    sd = dict(job.state_data or {})
                    sd["phase_ledger"] = ledger
                    sd["pentest_phase_index"] = int(state.get("pentest_phase_index") or 0)
                    sd["current_pentest_phase_id"] = str(state.get("current_pentest_phase_id") or "")
                    job.state_data = sd
                    _db.commit()
            finally:
                _db.close()
        except Exception:
            logger.exception("Falha ao persistir phase_ledger no banco")


def skip_phase_with_reason(
    state: AgentState,
    phase_id: str,
    reason: str,
) -> None:
    """Marks a phase as skipped with a mandatory recorded reason.

    Must only be called when the skip_condition from the contract is met.
    """
    ledger = dict(state.get("phase_ledger") or {})
    entry = dict(ledger.get(phase_id) or {})
    entry["status"] = "skipped"
    entry["skip_reason"] = str(reason)
    entry["can_advance"] = True
    entry["completed_at"] = datetime.now().isoformat()
    entry["validation_result"] = {
        "status": "skipped",
        "reason": reason,
        "can_advance": True,
        "ts": datetime.now().isoformat(),
    }
    ledger[phase_id] = entry
    state["phase_ledger"] = ledger
    logger.info("PHASE_LEDGER [%s] skipped reason=%s", phase_id, reason[:120])
    finalize_phase_in_ledger(state, phase_id, can_advance=True, status="skipped", reason=reason)


# ─────────────────────────────────────────────────────────────
# Node imports (lazy via the node modules)
# Import here so workflow.py can expose them for re-export
# ─────────────────────────────────────────────────────────────
from app.graph.nodes.supervisor import (
    _count_high_signal_findings,
    _has_verified_or_strong_evidence,
    _route_from_supervisor,
    _append_autonomy_entry,
    _append_note,
    _append_todo,
    _append_action,
    _append_observation,
    _append_error,
    _refresh_active_skills,
    _register_delegation_task,
    _complete_delegation_task,
    _update_execution_guardrails,
    _rank_tools_for_iteration,
    _default_skill_playbook,
    _build_skill_playbook_for_context,
    _invoke_skill_for_context,
    _select_tool_batch_for_iteration,
    _update_tool_runtime_metrics,
    _find_node_with_uncovered_tools,
    _select_skill_for_capability,
    supervisor_node,
)

from app.graph.nodes.skill_pipeline import (
    rag_enrichment_node,
    _bootstrap_skill_group,
    _candidate_tools_for_skill_bootstrap,
    skill_selector_node,
    skill_planner_node,
    _technique_for_selected_tool,
    tool_selector_node,
    _targets_for_tool_pipeline,
    _apply_tool_execution_findings,
    tool_executor_node,
    agent_reporter_node,
    evidence_gate_node,
    _evaluate_evidence_gate,
)

from app.graph.nodes.reporting import (
    governance_node,
    executive_analyst_node,
    _fallback_executive_summary,
)


# ─────────────────────────────────────────────────────────────
# Graph builder
# ─────────────────────────────────────────────────────────────

def build_graph(mode: ScanMode = "unit"):
    """Single-Agent Meta-Everything (Supervisor-Centric) LangGraph."""
    graph = StateGraph(AgentState)

    graph.add_node("rag_enrichment", rag_enrichment_node)
    graph.add_node("skill_selector", skill_selector_node)
    graph.add_node("skill_planner", skill_planner_node)
    graph.add_node("tool_selector", tool_selector_node)
    graph.add_node("tool_executor", tool_executor_node)
    graph.add_node("agent_reporter", agent_reporter_node)
    graph.add_node("evidence_gate", evidence_gate_node)
    graph.add_node("supervisor", supervisor_node)
    graph.add_node("governance",        governance_node)
    graph.add_node("executive_analyst", executive_analyst_node)

    graph.set_entry_point("rag_enrichment")
    graph.add_edge("rag_enrichment", "supervisor")
    graph.add_conditional_edges(
        "supervisor",
        _route_from_supervisor,
        {
            "skill_selector": "skill_selector",
            "governance": "governance",
            "executive_analyst": "executive_analyst",
            END: END,
        },
    )
    graph.add_edge("skill_selector", "skill_planner")
    graph.add_edge("skill_planner", "tool_selector")
    graph.add_edge("tool_selector", "tool_executor")
    # Evidence must be adjudicated before narrative/reporting can summarize it.
    graph.add_edge("tool_executor", "evidence_gate")
    graph.add_edge("evidence_gate", "agent_reporter")
    graph.add_edge("agent_reporter", "supervisor")

    for node_name in ["governance", "executive_analyst"]:
        graph.add_edge(node_name, "supervisor")

    return graph.compile(checkpointer=checkpointer)


def initial_state(
    scan_id: int,
    owner_id: int,
    target: str,
    scan_mode: ScanMode = "unit",
    known_vulnerability_patterns: list[str] | None = None,
    segment: str | None = None,
    scan_level: str | None = "full",
) -> AgentState:
    parsed_targets = _split_input_targets(target)
    primary_target = parsed_targets[0] if parsed_targets else str(target or "").strip()
    target_type = _infer_target_type(primary_target)

    mission_items = GROUP_MISSION_ITEMS.copy()
    trace_id = str(uuid4())
    initial_skills = select_mission_skills(
        target=primary_target,
        findings=[],
        target_type=target_type,
        discovered_ports=[],
        max_skills=5,
    )
    operational_strategy = build_operational_strategy(
        target=primary_target,
        target_type=target_type,
        scan_mode=str(scan_mode),
        segment=segment,
    )
    normalized_scan_level = normalize_scan_level(scan_level)
    profile = scan_profile(normalized_scan_level)
    mission_contract = build_autonomous_mission_contract()
    return {
        "trace_id": trace_id,
        "scan_id": scan_id,
        "owner_id": owner_id,
        "target": primary_target,
        "scan_mode": scan_mode,
        "scan_level": normalized_scan_level,
        "scan_profile": profile,
        "target_type": target_type,
        "easm_segment": segment or "Digital Services",
        "input_targets": parsed_targets or ([primary_target] if primary_target else []),
        "lista_ativos": [],
        "logs_terminais": [],
        "vulnerabilidades_encontradas": [],
        "proxima_ferramenta": "skill_selector",
        "discovered_ports": [],
        "pending_port_tests": [],
        "pending_asset_scans": [],
        "scanned_assets": [],
        "discovered_subdomains_persisted": [],
        "port_followup_done": False,
        "activity_metrics": [],
        "mission_metrics": {
            "steps_done": 0,
            "steps_success": 0,
            "tools_attempted": 0,
            "tools_success": 0,
        },
        "node_history": [],
        "mission_index": 0,
        "mission_items": mission_items,
        "known_vulnerability_patterns": known_vulnerability_patterns or [],
        "executed_tool_runs": [],
        "analyst_framework": {
            "name": "senior-cyber-analyst-framework",
            "version": "2026.04",
            "confidence_thresholds": ANALYST_CONFIDENCE_THRESHOLDS,
            "prompt_contract": build_supervisor_prompt_contract(
                target=primary_target,
                objective=f"Assess external attack surface and exploitable risk for {primary_target}",
                active_skills=initial_skills,
            ),
            "mission_contract": mission_contract,
        },
        "operation_plan": {},
        "confidence_state": {
            "global_confidence": 60,
            "reason": "initial_state",
            "last_updated": datetime.now().isoformat(),
        },
        "evidence_contract": {
            "rules": EVIDENCE_RULES,
            "status_values": ["hypothesis", "unverified", "verified"],
        },
        "completed_capabilities": [],
        "capability_ledger": {},
        "loop_iteration": 0,
        "objective_met": False,
        "termination_reason": "",
        "routing_next_node": "skill_selector",
        "pending_capability_node": "",
        "current_phase": "",
        "last_completed_node": "",
        "agent_validation": {},
        "active_skills": initial_skills,
        "active_skill": "",
        "current_skill": "",
        "skill_selector_ready": False,
        "skill_selector_gate": {},
        "skill_invocation": {},
        "skill_contract": {},
        "skill_plan_contract": {},
        "skill_invocations": [],
        "selected_skill": {},
        "capability_context": {},
        "tool_selection_contract": {},
        "tool_execution_results": [],
        "operational_strategy": operational_strategy,
        "strategic_rag_context": [],
        "mcp_adapter_contracts": [],
        "agent_orchestration": {},
        "llm_reasoning": [],
        "llm_reasoning_feedback": [],
        "strategy_runtime_timeline": [
            {
                "type": "workflow_initialized",
                "ts": datetime.now().isoformat(),
                "strategy_id": operational_strategy.get("id"),
                "agent_orchestrator": True,
                "llm_reasoning": True,
                "mcp_adapter_policy": operational_strategy.get("mcp_adapter_policy") or {},
            }
        ],
        "pentest_strategy": {},
        "pending_pentest_tactic": {},
        "pentest_tactics_completed": [],
        "pentest_phase_index": 0,
        "current_pentest_phase_id": "",
        "phase_ledger": _init_phase_ledger(),
        "last_routed_phase_id": "",
        "kill_chain_stage": "RECONNAISSANCE",
        "current_activity_demand": {},
        "noise_profile": "balanced",
        "campaign": {},
        "active_hypotheses": [],
        "validated_chains": [],
        "offensive_priority_queue": [],
        # Chaves antes não declaradas (Fase 1) — inicialização explícita.
        "max_iterations": {
            # Orçamento de iterações do supervisor por profundidade do perfil:
            # standard/agressivo é o default do sponsor (decisão 2026-11-04) —
            # profundidade de referência: sqlmap mapeando tabelas.
            "low": 10,
            "medium": 24,
            "high": 48,
        }.get(str((profile or {}).get("depth") or "medium"), 24),
        "detected_tech_stack": [],
        "tech_stack_signature": "",
        "authorization_gate": {},
        "auth_summary": {},
        "agent_report": {},
        "attack_paths": [],
        "chaining_candidates": [],
        "completed_activity_types": [],
        "current_activity_log_id": None,
        "current_node": "",
        "kill_chain_progress": {},
        "llm_reasoning_feedback": [],
        "offensive_observations": [],
        "pending_skill_refresh": False,
        "pentest_hypotheses": [],
        "post_exploitation_queue": [],
        "rag_enriched": False,
        "rag_patterns": [],
        "recon_coverage": {},
        "recon_coverage_gaps": [],
        "recon_graph": {},
        "recon_reanalyze_queue": [],
        "recon_skill_recommendations": [],
        "risk_targets_resolvable": [],
        "risk_targets_unresolved": [],
        "skill_library_context": {},
        "subdomain_coverage": {},
        "supervisor_evaluations": [],
        "loop_guard_runs_at_route": 0,
        "envelope_findings": [],
        "delegated_tasks": [],
        "delegation_log": [],
        "autonomy_notes": [],
        "autonomy_todos": [],
        "autonomy_actions": [],
        "autonomy_observations": [],
        "autonomy_errors": [],
        "execution_control": {
            "last_findings_total": 0,
            "no_progress_iterations": 0,
            "approaching_limit": False,
            "remaining_iterations": None,
        },
        "tool_runtime": {},
        "validation_backlog": [],
        "detected_tech_stack": [],
        "tech_stack_signature": "",
        "kill_chain_stage": "RECONNAISSANCE",
        "pentest_phase_index": 0,
        "pentest_hypotheses": [],
        "recon_graph": {},
        "recon_skill_recommendations": [],
        "recon_reanalyze_queue": [],
        "recon_coverage": {},
        "recon_coverage_gaps": [],
        # Rating fields (preenchidos pelos agents 4 e 5)
        "asset_fingerprints": {},
        "fair_decomposition": {},
        "easm_rating": {},
        "executive_summary": "",
        # Ciclo supervisor ↔ agente
        "current_activity_demand": {},
        "completed_activity_types": [],
        "agent_report": {},
        "supervisor_evaluations": [],
        "loop_guard_runs_at_route": 0,
        "envelope_findings": [],
        "kill_chain_progress": {},
        "current_activity_log_id": None,
        # ── Phased pentest execution (P01–P22) ──────────────────────────────
        "pentest_phase_index": 0,
        "current_pentest_phase_id": PENTEST_PHASES[0]["id"] if PENTEST_PHASES else "",
        "phase_ledger": _init_phase_ledger(),
        # ── Offensive Reasoning Model ────────────────────────────────────────
        "campaign": build_campaign(
            target=primary_target,
            objective=f"Obtain unauthorized access and map full attack surface of {primary_target}",
        ),
        "attack_paths": [],
        "active_hypotheses": [],
        "validated_chains": [],
        "offensive_observations": [],
        "post_exploitation_queue": [],
        "noise_profile": str(profile.get("noise_profile") or "balanced"),
        "post_exploitation_enabled": bool(profile.get("post_exploitation")),
        "offensive_priority_queue": [],
        "chaining_candidates": [],
    }
