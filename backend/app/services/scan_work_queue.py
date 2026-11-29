from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import and_, func, or_, text
from sqlalchemy.orm import Session

from app.services.work_item_contract import build_scan_work_item
from app.core.config import settings
from app.models.models import ScanJob, ScanLog, ScanWorkItem
from app.services.scan_scope import authorized_scope_for_scan, is_host_in_scope


# ── Global Redis semaphore — garante cap TOTAL cross-scans ───────────────────
# Dois scans simultâneos não devem despachar 2×100=200 tarefas para 100 workers.
# Usamos INCR/DECR atômico no Redis por resource_class como semáforo leve.
# Se Redis estiver indisponível (timeout/conexão), fail-open — despacha normalmente.

def _redis_client():
    """Lazy Redis client. Reconecta se necessário."""
    import redis
    return redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)


def clear_work_item_execute_locks(item_ids: list[int] | tuple[int, ...] | set[int]) -> int:
    """Remove execute locks for work items that were explicitly requeued.

    A worker killed by OOM cannot run the task's ``finally`` block, so its
    Redis execute lock survives. Without clearing it, the DB lease reaper
    requeues the item after 30 minutes only for the stale 2-hour Redis lock to
    reject the retry. Keep cleanup coupled to the durable DB requeue paths.
    """
    keys = [f"work_item_execute_lock:{int(item_id)}" for item_id in item_ids]
    if not keys:
        return 0
    try:
        return int(_redis_client().delete(*keys) or 0)
    except Exception:
        return 0


def kali_inflight_get(rc: str) -> int:
    """Retorna contagem atual de tarefas em voo para a resource class."""
    try:
        val = _redis_client().get(f"kali:inflight:{rc}")
        return max(0, int(val or 0))
    except Exception:
        return 0


def kali_inflight_claim(rc: str, count: int, cap: int) -> bool:
    """Tenta reservar `count` slots para `rc`. Retorna True se dentro do cap.

    Usa INCR atômico: se o novo valor exceder o cap, faz rollback com DECR.
    Fail-open: se Redis estiver indisponível, permite o despacho.
    """
    if count <= 0:
        return True
    try:
        r = _redis_client()
        key = f"kali:inflight:{rc}"
        new_val = r.incrby(key, count)
        r.expire(key, max(3600, int(settings.scan_work_queue_lease_seconds) * 2))
        if new_val > cap:
            r.decrby(key, count)
            return False
        return True
    except Exception:
        return True  # fail-open: Redis down → permite despacho


def kali_inflight_release(rc: str, count: int = 1) -> None:
    """Libera `count` slots ao completar/falhar uma tarefa."""
    if count <= 0:
        return
    try:
        r = _redis_client()
        key = f"kali:inflight:{rc}"
        new_val = r.decrby(key, count)
        if new_val < 0:
            r.set(key, 0)  # floor
    except Exception:
        pass
from app.services.offensive_operator_core import PHASE_CONTRACTS, PHASE_TOOL_BINDINGS, ToolCatalog


def _is_batch_target(target: str | None) -> bool:
    return str(target or "").strip().startswith("__batch__")


def _batch_target_key_for_source(source: str) -> str:
    match = re.search(r"provided_target_inventory_batch_(\d+)", str(source or ""))
    if match:
        return f"__batch__:{int(match.group(1))}"
    return "__batch__"


def _scope_host_from_target(target: str) -> str:
    raw = str(target or "").strip()
    if not raw or _is_batch_target(raw):
        return ""
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlparse(candidate)
        return str(parsed.hostname or "").strip().lower()
    except Exception:
        return ""


def is_target_in_authorized_scope(target: str, authorized_scope: list[str]) -> bool:
    """Queue-side scope policy: fail closed once an authorized scope exists."""
    if not authorized_scope:
        return True
    host = _scope_host_from_target(target)
    return bool(host and is_host_in_scope(host, authorized_scope))


def filter_targets_to_authorized_scope(
    targets: list[str],
    authorized_scope: list[str],
) -> tuple[list[str], list[str]]:
    clean: list[str] = []
    skipped: list[str] = []
    seen: set[str] = set()
    for target in targets:
        value = str(target or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        if is_target_in_authorized_scope(value, authorized_scope):
            clean.append(value)
        else:
            skipped.append(value)
    return clean, skipped


def _mark_work_item_out_of_scope(item: ScanWorkItem, *, now: datetime, skipped_targets: list[str] | None = None) -> None:
    metadata = dict(item.item_metadata or {})
    if skipped_targets:
        metadata["out_of_scope_targets_skipped"] = sorted({str(t) for t in skipped_targets if str(t)})
    item.status = "skipped"
    item.lease_until = None
    item.finished_at = now
    item.updated_at = now
    item.last_error = "skipped:out_of_scope"
    item.result = {
        "status": "skipped",
        "skipped_reason": "out_of_scope",
        "target": item.target,
        "out_of_scope_targets_skipped": metadata.get("out_of_scope_targets_skipped") or [],
        "finished_at": now.isoformat(),
    }
    item.item_metadata = metadata


def enforce_work_item_scope(
    db: Session,
    item: ScanWorkItem,
    job: ScanJob | None = None,
    *,
    authorized_scope: list[str] | None = None,
) -> dict[str, Any]:
    scope = authorized_scope if authorized_scope is not None else authorized_scope_for_scan(db, item.scan_job_id)
    if not scope:
        return {"in_scope": True, "authorized_scope": []}

    now = datetime.now()
    if _is_batch_target(item.target):
        metadata = dict(item.item_metadata or {})
        batch_targets = [str(t).strip() for t in metadata.get("batch_targets") or [] if str(t or "").strip()]
        kept, skipped = filter_targets_to_authorized_scope(batch_targets, scope)
        if skipped:
            metadata["batch_targets"] = kept
            metadata["batch_count"] = len(kept)
            metadata["out_of_scope_targets_skipped"] = sorted(set((metadata.get("out_of_scope_targets_skipped") or []) + skipped))
            item.item_metadata = metadata
            item.updated_at = now
        if not kept and batch_targets:
            _mark_work_item_out_of_scope(item, now=now, skipped_targets=skipped)
            db.add(ScanLog(
                scan_job_id=item.scan_job_id,
                source="work-queue",
                level="WARNING",
                message=f"work_item_scope_blocked id={item.id} tool={item.tool_name} target=__batch__ skipped={len(skipped)} scope={scope}",
            ))
            return {"in_scope": False, "authorized_scope": scope, "skipped_targets": skipped}
        return {"in_scope": True, "authorized_scope": scope, "skipped_targets": skipped, "batch_targets": kept}

    if is_target_in_authorized_scope(str(item.target or ""), scope):
        return {"in_scope": True, "authorized_scope": scope}

    _mark_work_item_out_of_scope(item, now=now, skipped_targets=[str(item.target or "")])
    db.add(ScanLog(
        scan_job_id=item.scan_job_id,
        source="work-queue",
        level="WARNING",
        message=f"work_item_scope_blocked id={item.id} tool={item.tool_name} target={item.target} scope={scope}",
    ))
    return {"in_scope": False, "authorized_scope": scope, "skipped_targets": [str(item.target or "")]}


def skip_out_of_scope_queued_work_items(db: Session, scan_id: int) -> int:
    scope = authorized_scope_for_scan(db, scan_id)
    if not scope:
        return 0
    items = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status.in_(["queued", "retry", "blocked"]),
        )
        .all()
    )
    changed = 0
    for item in items:
        before_status = item.status
        before_meta = dict(item.item_metadata or {})
        decision = enforce_work_item_scope(db, item, authorized_scope=scope)
        after_meta = dict(item.item_metadata or {})
        if not decision.get("in_scope") or before_meta != after_meta or before_status != item.status:
            changed += 1
    if changed:
        db.flush()
    return changed


MODULE_TOOL_REQUIREMENTS: dict[str, set[str]] = {
    "recon": {
        "subfinder", "httpx", "naabu", "dnsx", "shuffledns", "alterx",
        "katana", "katana-js", "interactsh-client", "amass", "amass-brute",
        "amass-intel", "assetfinder", "waybackurls", "gau", "hakrawler",
        "gospider", "subjack", "massdns", "paramspider", "linkfinder",
    },
    "nuclei": {"nuclei"},
    "web": {"ffuf", "ffuf-params", "ffuf-content", "dalfox", "sqlmap", "wapiti", "arjun"},
    "secrets": {"bandit", "gitleaks", "retire", "semgrep", "trivy", "trufflehog", "trufflehog-filesystem"},
    "weaponization": {"shodan-cli", "wpscan"},
    "post_exploit": {"jwt_tool"},
}

LOCAL_SOURCE_TOOLS = {"semgrep", "bandit", "retire", "trivy"}
REPOSITORY_SOURCE_TOOLS = {
    "gitleaks",
    "trufflehog",
    "trufflehog-filesystem",
}


def _source_input_available(tool_name: str, target: str, state: dict[str, Any]) -> bool:
    """Return whether a SAST/secret scanner has an actual source input."""
    tool = str(tool_name or "").strip().lower()
    candidates = [
        target,
        state.get("source_path"),
        state.get("repository_path"),
        state.get("repository_url"),
        state.get("repo_url"),
        state.get("git_url"),
    ]
    for candidate in candidates:
        raw = str(candidate or "").strip()
        if not raw:
            continue
        if tool in LOCAL_SOURCE_TOOLS:
            try:
                from app.services.semgrep_local import _local_path

                if _local_path(raw) is not None:
                    return True
            except Exception:
                pass
            continue
        if tool in REPOSITORY_SOURCE_TOOLS:
            try:
                from app.services.semgrep_local import _local_path

                if _local_path(raw) is not None:
                    return True
            except Exception:
                pass
            lowered = raw.lower()
            if (
                lowered.startswith(("git@", "ssh://", "git://"))
                or lowered.endswith(".git")
                or "github.com/" in lowered
                or "gitlab.com/" in lowered
                or "bitbucket.org/" in lowered
            ):
                return True
    return False


def _tool_module_id(tool: str) -> str | None:
    name = str(tool or "").strip().lower()
    if name.startswith("nuclei"):
        return "nuclei"
    for module_id, tools in MODULE_TOOL_REQUIREMENTS.items():
        if name in tools:
            return module_id
    return None


def _installed_kali_modules() -> dict[str, str]:
    try:
        from urllib.request import urlopen

        with urlopen(f"{settings.kali_runner_url.rstrip('/')}/modules", timeout=4) as response:
            payload = json.loads(response.read().decode("utf-8"))
        modules = payload.get("modules") if isinstance(payload, dict) else payload
        if not isinstance(modules, list):
            return {}
        return {
            str(module.get("id") or "").strip(): str(module.get("status") or "").strip().lower()
            for module in modules
            if isinstance(module, dict) and str(module.get("id") or "").strip()
        }
    except Exception:
        return {}


def _filter_tools_by_kali_modules(tools: list[str], module_status: dict[str, str]) -> tuple[list[str], list[str]]:
    if not module_status:
        return tools, []
    selected: list[str] = []
    missing: list[str] = []
    for tool in tools:
        module_id = _tool_module_id(tool)
        if module_id and module_status.get(module_id) != "installed":
            missing.append(tool)
            continue
        selected.append(tool)
    return selected, missing


HEAVY_TOOLS = {
    "amass",
    "amass-brute",
    "masscan",
    "nmap",
    "nmap-vuln",
    "nmap-vulscan",
    "nmap-http",
    "nmap-smb",
    "nmap-ssh",
    "nmap-ssl",
    "nmap-dns",
    "sqlmap",
    "nikto",
    "wpscan",
    "wapiti",
    "zap-active",   # ZAP active scan — full OWASP Top 10 fuzzing
    "zap-api",      # ZAP API scan — tests all OpenAPI/Swagger endpoints
}
MEDIUM_TOOLS = {
    "zap-baseline",  # ZAP passive scan + quick spider — low noise, fast
    "zap-ajax",      # ZAP AJAX spider for SPA/JS-heavy targets
    "nuclei",
    "nuclei-xss",
    "nuclei-sqli",
    "nuclei-ssrf",
    "nuclei-lfi",
    "nuclei-ssti",
    "nuclei-xxe",
    "nuclei-cors",
    "nuclei-redirect",
    "nuclei-idor",
    "nuclei-csrf",
    "nuclei-crlf",
    "nuclei-graphql",
    "nuclei-race",
    "nuclei-rce",
    "nuclei-auth",
    "nuclei-jwt",
    "nuclei-exposure",
    "nuclei-js-secrets",
    "nuclei-js-analysis",
    "nuclei-misconfiguration",
    "nuclei-file-upload",
    "nuclei-swagger",
    "nuclei-cloud",
    "nuclei-deserialization",
    "nuclei-clickjacking",
    "nuclei-headers",
    "nuclei-spoofing",
    "nuclei-takeover",
    "ffuf",
    "ffuf-params",
    "ffuf-content",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "dirsearch-api",
    "dirsearch-api-post",
    "wfuzz",
    "dalfox",
    "subjack",
}
OOB_TOOLS = {"interactsh", "interactsh-client"}
MANUAL_TOOLS = {"manual_review", "manual_correlation", "manual_http_probe", "report-builder", "manual_scope_review"}

# Sondas RAW de TCP — existem exatamente para portas SEM superfície HTTP
# (ex.: refutar/confirmar tcpwrapped). Exigir superfície HTTP delas
# contradiz o propósito: o gate no_http_surface nunca pode pular nc-probe.
RAW_TCP_PROBE_TOOLS = {"nc-probe", "ncat-probe", "banner-grab"}

WEB_HEAVY_PHASES = {
    # P06 is the HTTP/surface fingerprint gate itself. It must run after P02
    # even when HTTP is not yet known; otherwise httpx/whatweb/curl are skipped
    # for the exact targets they are supposed to classify.
    "P03", "P04", "P05", "P07", "P08", "P09", "P10",
    "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P19",
}
HTTP_SURFACE_TOOLS = {
    "arjun", "paramspider", "ffuf", "ffuf-params", "ffuf-content",
    "gobuster", "feroxbuster", "dirsearch", "dirsearch-api", "dirsearch-api-post", "wfuzz", "katana",
    "katana-js", "hakrawler", "gospider", "curl", "curl-headers",
    "httpx", "whatweb", "whatweb-basic", "nikto", "wpscan", "wapiti",
    "dalfox", "sqlmap", "zap-baseline", "zap-ajax", "zap-active",
    "zap-api", "bl-test", "chromium-capture",
}
HTTP_NUCLEI_TOOLS = {
    "nuclei", "nuclei-cves", "nuclei-headers", "nuclei-exposure",
    "nuclei-js-secrets", "nuclei-js-analysis", "nuclei-misconfiguration",
    "nuclei-file-upload", "nuclei-swagger",
    "nuclei-cors", "nuclei-crlf", "nuclei-redirect", "nuclei-graphql",
    "nuclei-xss", "nuclei-sqli", "nuclei-ssrf", "nuclei-lfi",
    "nuclei-ssti", "nuclei-xxe", "nuclei-idor", "nuclei-csrf",
    "nuclei-race", "nuclei-rce", "nuclei-auth", "nuclei-deserialization",
    "nuclei-clickjacking", "nuclei-jwt", "nuclei-cloud",
}
PORT_REQUIRED_TOOLS: dict[str, set[int]] = {
    "crackmapexec": {139, 445, 389, 636, 5985, 5986},
    "nmap-smb": {139, 445},
    "nmap-ssh": {22},
    "nmap-dns": {53},
    "sslscan": {443, 8443, 9443, 10443},
    "testssl": {443, 8443, 9443, 10443},
    "nmap-ssl": {443, 8443, 9443, 10443},
}
TECH_REQUIRED_TOOLS: dict[str, set[str]] = {
    "wpscan": {"wordpress", "wp-content", "wp-includes"},
}
# Tools that are structurally useless without a specific prior finding. Unlike
# PORT/TECH_REQUIRED_TOOLS, unknown context is not enough here: these tools need
# proof that there is something concrete to test. Each inner tuple is an OR
# clause; if any key in any clause has target-relevant evidence, the tool may run.
TOOL_EVIDENCE_CONTRACTS: dict[str, list[tuple[str, ...]]] = {
    "sqlmap": [("discovered_parameterized_urls", "known_parameters", "parameterized_endpoints")],
    "dalfox": [("discovered_parameterized_urls", "known_parameters", "reflected_parameters", "xss_candidates")],
    "nuclei-xss": [("discovered_parameterized_urls", "known_parameters", "reflected_parameters", "xss_candidates")],
    "nuclei-sqli": [("discovered_parameterized_urls", "known_parameters", "parameterized_endpoints")],
    "nuclei-ssrf": [("ssrf_candidate_params", "url_like_parameters", "callback_parameters")],
    "nuclei-lfi": [("file_path_parameters", "path_traversal_candidates", "discovered_parameterized_urls")],
    "nuclei-ssti": [("template_parameters", "template_injection_candidates", "discovered_parameterized_urls")],
    "nuclei-xxe": [("xml_endpoints", "soap_endpoints", "xml_upload_forms")],
    "nuclei-redirect": [("redirect_parameters", "url_like_parameters", "discovered_parameterized_urls")],
    "nuclei-idor": [("object_reference_endpoints", "id_parameters", "known_parameters")],
    "nuclei-csrf": [("discovered_forms", "state_changing_endpoints", "post_endpoints")],
    "nuclei-race": [("state_changing_endpoints", "transaction_endpoints", "race_condition_candidates")],
    "nuclei-rce": [("command_parameters", "upload_endpoints", "rce_candidates")],
    "nuclei-auth": [("login_forms", "auth_endpoints", "default_credential_targets")],
    "nuclei-auth-bypass": [("login_forms", "auth_endpoints", "auth_config")],
    "nuclei-default-credentials": [("login_forms", "auth_endpoints", "default_credential_targets")],
    "nuclei-jwt": [("jwt_tokens", "jwt_endpoints", "auth_config")],
    "nuclei-oauth": [("oauth_endpoints", "oidc_metadata_urls", "auth_config")],
    "jwt_tool": [("jwt_tokens", "jwt_endpoints", "auth_config")],
    "h8mail": [("discovered_emails", "employee_emails", "breach_candidate_emails")],
    "nuclei-graphql": [("graphql_endpoints", "graphql_schema_urls")],
    "nuclei-deserialization": [("serialized_parameters", "deserialization_candidates", "java_endpoints")],
    "nuclei-crlf": [("header_reflection_candidates", "redirect_parameters", "discovered_parameterized_urls")],
    "ffuf-values": [("known_parameters", "discovered_parameterized_urls", "parameterized_endpoints")],
    "ffuf-post": [("discovered_forms", "post_endpoints", "fuzz_post_templates")],
    "zap-active": [("discovered_endpoints", "crawled_endpoints", "discovered_forms", "discovered_parameterized_urls")],
    "zap-api": [("openapi_urls", "swagger_urls", "api_specs", "openapi_specs")],
    "wapiti": [("discovered_endpoints", "crawled_endpoints", "discovered_forms", "discovered_parameterized_urls")],
}
EVIDENCE_REQUIRED_TOOLS: dict[str, str] = {
    tool: "|".join(dict.fromkeys(key for clause in clauses for key in clause))
    for tool, clauses in TOOL_EVIDENCE_CONTRACTS.items()
}
SKILL_SELECTION_THRESHOLD = 0.35
EVIDENCE_REQUEUE_REOPEN_STATUSES = {"completed_with_gaps", "blocked"}

# ─────────────────────────────────────────────────────────────────────────────
# High-risk subdomain keywords → prioridade elevada no scanner
# Estes targets expõem gestão de infra, dados sensíveis ou env de dev.
# ─────────────────────────────────────────────────────────────────────────────
HIGH_RISK_SUBDOMAIN_KEYWORDS = {
    # Gestão de infraestrutura (prioridade máxima)
    "portainer", "rancher", "k8s", "kubernetes", "consul", "vault",
    "jenkins", "gitlab", "grafana", "kibana", "elastic", "logstash",
    "prometheus", "alertmanager", "jaeger", "zipkin",
    # Message brokers e filas
    "rabbitmq", "kafka", "activemq", "celery", "flower", "worker",
    # Monitoramento
    "zabbix", "nagios", "icinga", "netdata", "datadog", "newrelic",
    # Serviços internos expostos
    "internal", "intranet", "private", "mgmt", "management", "admin",
    "backdoor", "debug", "staging", "homolog", "hml", "dev-",
    # Segurança / autenticação
    "auth", "sso", "oauth", "saml", "token", "secret", "credential",
    "key-manager", "kms", "hsm", "pki", "cert",
    # Dados sensíveis
    "crm", "erp", "bi-", "dashboard", "analytics", "report",
    "database", "db-", "redis", "mongo", "postgres", "mysql",
    # Comunicação
    "mail", "smtp", "imap", "exchange", "mattermost", "rocketchat",
    # IoT / telecom
    "scada", "iot", "telecom", "gateway", "vpn", "bastion",
}

# Boost de prioridade para subdomínios de alto risco (menor número = maior prioridade)
HIGH_RISK_PRIORITY_BOOST = -30   # sobe 30 posições na fila


def _high_risk_priority_boost(target: str) -> int:
    """Retorna boost negativo de prioridade se o target for de alto risco."""
    t = target.lower()
    # Extract subdomain prefix (before first dot)
    subdomain = t.split(".")[0] if "." in t else t
    full = t  # also check full string
    for kw in HIGH_RISK_SUBDOMAIN_KEYWORDS:
        if kw in subdomain or kw in full:
            return HIGH_RISK_PRIORITY_BOOST
    return 0


PHASE_PRIORITY = {
    "P02": 10,
    "P06": 15,
    "P07": 20,
    "P03": 25,
    "P04": 30,
    "P05": 35,
    "P08": 40,
    "P09": 50,
    "P10": 60,
    "P11": 60,
    "P12": 60,
    "P13": 65,
    "P14": 70,
    "P15": 55,
    "P16": 45,
    "P17": 80,
    "P18": 55,
    "P19": 85,
    "P20": 90,
}


def resource_class_for_tool(tool_name: str) -> str:
    tool = str(tool_name or "").strip().lower()
    if tool in OOB_TOOLS:
        return "oob"
    if tool in HEAVY_TOOLS:
        return "heavy"
    if tool in MEDIUM_TOOLS or tool.startswith("nuclei-"):
        return "medium"
    return "light"


def capacity_limits() -> dict[str, int]:
    # ADAPTATIVO: o cap sobe/desce conforme a saúde do ambiente (AIMD), em vez
    # de fixo. Fail-safe: se o controlador falhar, usa os caps de config.
    try:
        from app.services.adaptive_capacity import get_capacity
        cap = get_capacity()
        if cap:
            return cap
    except Exception:
        pass
    return {
        "light": max(1, int(settings.scan_work_queue_cap_light)),
        "medium": max(1, int(settings.scan_work_queue_cap_medium)),
        "heavy": max(1, int(settings.scan_work_queue_cap_heavy)),
        "oob": max(1, int(settings.scan_work_queue_cap_oob)),
    }


def _phase_tools(phase_id: str) -> list[str]:
    contract = PHASE_CONTRACTS.get(phase_id) or {}
    tools = list(contract.get("required_tools") or []) + list(contract.get("optional_tools") or [])
    out: list[str] = []
    seen: set[str] = set()
    for tool in tools:
        normalized = str(tool or "").strip()
        if not normalized or normalized in seen or normalized in MANUAL_TOOLS:
            continue
        seen.add(normalized)
        out.append(normalized)
    return out


def _skill_ids_for_phase_tool(phase_id: str, tool_name: str) -> list[str]:
    """Return skills that should be credited for a phase/tool work item."""
    try:
        from app.services.test_families import family_for_skill_id
    except Exception:
        family_for_skill_id = None

    def _canon(skill_id: str) -> str:
        if family_for_skill_id is None:
            return skill_id
        family_id = str(family_for_skill_id(skill_id) or "")
        return f"skill.family.{family_id}" if family_id else skill_id

    contract = PHASE_CONTRACTS.get(phase_id) or {}
    skills = [_canon(str(s)) for s in contract.get("required_skills") or [] if str(s)]
    tool = str(tool_name or "").strip()
    bound = (PHASE_TOOL_BINDINGS.get(phase_id) or {}).get(tool)
    if bound is not None:
        allowed = {_canon(str(s)) for s in bound}
        skills = [s for s in skills if s in allowed]
    return list(dict.fromkeys(skills))


def skill_ids_for_phase_tool(phase_id: str, tool_name: str) -> list[str]:
    """Public wrapper used by auxiliary schedulers to keep skill attribution consistent."""
    return _skill_ids_for_phase_tool(phase_id, tool_name)


def gate_reason_for_phase(phase_id: str) -> str | None:
    """Return the explicit gate reason for a newly-blocked phase item."""
    gate = PHASE_GATE.get(str(phase_id or ""))
    return f"waiting_for:{gate}" if gate else None


# Fases cujos itens atuam sobre um PARÂMETRO injetável (P10–P14).
_PARAMETER_BOUND_PHASES = {"P10", "P11", "P12", "P13", "P14"}


def extract_target_parameter(target: str, parameterized_urls: list[str] | None = None) -> str:
    """Extrai o nome do parâmetro que um work item deve atacar.

    Prioridade: (1) query string do próprio target; (2) URL parametrizada
    descoberta com o mesmo host+path. Vazio quando não há evidência."""
    from urllib.parse import parse_qs, urlparse

    raw = str(target or "")
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else "//" + raw)
    query = parse_qs(parsed.query)
    if query:
        return sorted(query.keys())[0]
    norm = (parsed.hostname or "", parsed.path.rstrip("/"))
    for url in parameterized_urls or []:
        other = urlparse(str(url) if "://" in str(url) else "//" + str(url))
        if (other.hostname or "", other.path.rstrip("/")) != norm:
            continue
        other_query = parse_qs(other.query)
        if other_query:
            return sorted(other_query.keys())[0]
    return ""


def resolve_target_parameter_for_item(db: Session, item: Any) -> str:
    """Resolve o target_parameter de um item P10–P14 na hora do dispatch.

    O seed da fila acontece antes das fases de descoberta (P03/P04), então o
    parâmetro não existia no enqueue — resolve aqui, quando a superfície já
    foi mapeada. O endpoint-map lê esse campo (metadata.target_parameter) para
    provar que a informação coletada está REALMENTE sendo usada."""
    if str(getattr(item, "phase_id", "") or "") not in _PARAMETER_BOUND_PHASES:
        return ""
    meta = dict(getattr(item, "item_metadata", None) or {})
    existing = str(meta.get("target_parameter") or "")
    if existing:
        return existing
    target = str(getattr(item, "target", "") or "")
    param = extract_target_parameter(target)
    if param:
        return param
    try:
        from urllib.parse import urlparse

        from app.models.models import OffensiveEndpoint, OffensiveParameter

        def _norm(url: str) -> tuple[str, str]:
            parsed = urlparse(str(url) if "://" in str(url) else "//" + str(url))
            return (parsed.hostname or "", parsed.path.rstrip("/"))

        target_norm = _norm(target)
        rows = (
            db.query(OffensiveParameter.name, OffensiveEndpoint.url)
            .join(OffensiveEndpoint, OffensiveParameter.endpoint_id == OffensiveEndpoint.id)
            .filter(OffensiveParameter.scan_job_id == item.scan_job_id)
            .order_by(OffensiveParameter.id.asc())
            .limit(600)
            .all()
        )
        for name, url in rows:
            if name and _norm(str(url or "")) == target_norm:
                return str(name)
    except Exception:  # noqa: BLE001
        pass
    return ""


def apply_phase_tool_metadata(
    metadata: dict[str, Any] | None,
    phase_id: str,
    tool_name: str,
    *,
    source: str = "",
    decision_source: str = "supervisor_skill_contract+accepted_learning",
) -> dict[str, Any]:
    """Attach skill + gate metadata to any work item producer.

    Several services create ScanWorkItem rows outside enqueue_scan_work_items
    (PoC validation, JS endpoint extraction, tech correlation, etc.). This keeps
    all of them aligned with the same supervisor model used by the main queue.
    """
    result = dict(metadata or {})
    if source and not result.get("source"):
        result["source"] = source
    skill_ids = result.get("skill_ids") or _skill_ids_for_phase_tool(phase_id, tool_name)
    skill_ids = [str(s) for s in skill_ids if str(s)]
    result["skill_ids"] = list(dict.fromkeys(skill_ids))
    result["skill_id"] = str(result.get("skill_id") or (skill_ids[0] if skill_ids else ""))
    result.setdefault("skill_attribution", "phase_contract_tool_binding")
    result.setdefault("skill_decision_source", decision_source)
    reason = gate_reason_for_phase(phase_id)
    if reason:
        result.setdefault("gate_reason", reason)
        result.setdefault("blocked_reason", reason)
    if str(tool_name or "").strip().lower() in {"zap-api", "api-skill-top20"}:
        api_config = dict(result.get("api_scan_config") or {})
        spec_url = str(result.get("openapi_url") or result.get("swagger_url") or api_config.get("spec_url") or "").strip()
        if spec_url:
            result["openapi_url"] = spec_url
            result["swagger_url"] = spec_url
    if result.get("skill_id") and not result.get("mcp_adapter_contract"):
        try:
            from app.services.operational_strategy import build_mcp_adapter_contract

            result["mcp_adapter_contract"] = build_mcp_adapter_contract(
                strategy=dict(result.get("operational_strategy") or {}),
                capability=str(phase_id or ""),
                skill_id=str(result.get("skill_id") or ""),
                tools=[str(tool_name or "")],
                evidence_required=list(result.get("expected_evidence") or []),
            )
        except Exception:
            pass
    return result


def _api_scan_base_target(job: ScanJob, state: dict[str, Any], clean_targets: list[str]) -> str:
    api_config = dict(state.get("api_scan_config") or {})
    spec_url = str(api_config.get("spec_url") or "").strip()
    candidates = [spec_url, str(getattr(job, "target_query", "") or "")]
    candidates.extend(clean_targets or [])
    for value in candidates:
        raw = str(value or "").strip()
        if not raw:
            continue
        try:
            parsed = urlparse(raw if "://" in raw else f"https://{raw}")
            host = str(parsed.hostname or "").strip().lower()
            if host:
                # Preserva porta explícita — sem ela o alvo derivado aponta para
                # 80/443 e as skills API morrem em replan contra um serviço que
                # não existe (scan #22: 27 api-top20 broken glass em
                # juiceshop.easm.local sem :3000).
                try:
                    port = parsed.port
                except ValueError:
                    port = None
                default_port = 443 if (parsed.scheme or "https") == "https" else 80
                netloc = f"{host}:{port}" if port and port != default_port else host
                return f"{parsed.scheme or 'https'}://{netloc}"
        except Exception:
            continue
    return ""


def _api_scan_spec_url(state: dict[str, Any]) -> str:
    api_config = dict(state.get("api_scan_config") or {})
    candidates = [api_config.get("spec_url")]
    candidates.extend(state.get("openapi_urls") or [])
    candidates.extend(state.get("swagger_urls") or [])
    for value in candidates:
        raw = str(value or "").strip()
        if raw and raw != "inline":
            return raw
    return ""


def _seed_api_scan_work_item(
    db: Session,
    job: ScanJob,
    state: dict[str, Any],
    clean_targets: list[str],
    authorized_scope: list[str],
    *,
    source: str,
) -> tuple[int, int, int]:
    api_config = dict(state.get("api_scan_config") or {})
    if not api_config.get("enabled"):
        return 0, 0, 0
    spec_url = _api_scan_spec_url(state)
    target = _api_scan_base_target(job, state, clean_targets)
    if not target:
        return 0, 0, 1
    target_host = str(urlparse(target).hostname or "").strip().lower()
    if authorized_scope and not is_host_in_scope(target_host, authorized_scope):
        db.add(ScanLog(
            scan_job_id=job.id,
            source="api-scan",
            level="WARNING",
            message=f"api_scan_seed_scope_blocked target={target} authorized_scope={authorized_scope}",
        ))
        return 0, 0, 1
    skill_ids = _skill_ids_for_phase_tool("P16", "zap-api") or ["vuln-api-graphql"]
    observability = {
        "enabled": True,
        "scanner": "OWASP ZAP",
        "activity": "openapi_dast",
        "spec_url": spec_url,
        "spec_type": api_config.get("spec_type") or "openapi",
        "ingested_endpoints": int(dict(api_config.get("ingestion") or {}).get("endpoints") or 0),
        "execution_contexts": list(api_config.get("execution_contexts") or ["anonymous"]),
        "allow_mutations": bool(api_config.get("allow_mutations")),
    }
    metadata = apply_phase_tool_metadata({
        "source": source,
        "engine": "api_scan_orchestrator",
        "api_scan_config": api_config,
        "openapi_url": spec_url,
        "swagger_url": spec_url,
        "openapi_file": str(api_config.get("inline_spec_file") or ""),
        "api_observability": observability,
        "queue_ready_at": datetime.now().isoformat(),
        "skill_ids": skill_ids,
        "skill_id": skill_ids[0],
        "applicability": _tool_applicability_decision("P16", "zap-api", target, state, at="enqueue"),
    }, "P16", "zap-api", source=source)
    status = "queued" if metadata.get("applicability", {}).get("applicable") else "skipped"
    last_error = None if status == "queued" else f"skipped:applicability:{metadata.get('applicability', {}).get('reason') or 'not_applicable'}"
    existing_item = db.query(ScanWorkItem).filter(
        ScanWorkItem.scan_job_id == job.id,
        ScanWorkItem.execution_context == "external",
        ScanWorkItem.phase_id == "P16",
        ScanWorkItem.tool_name == "zap-api",
        ScanWorkItem.target == target[:500],
    ).first()
    if existing_item:
        current_meta = dict(existing_item.item_metadata or {})
        current_meta.update(metadata)
        existing_item.item_metadata = current_meta
        if existing_item.status in {"blocked", "skipped", "queued", "retry"}:
            existing_item.status = status
            existing_item.last_error = last_error
            if status == "queued":
                existing_item.lease_until = None
        existing_item.updated_at = datetime.now()
        db.flush()
        db.add(ScanLog(
            scan_job_id=job.id,
            source="api-scan",
            level="INFO",
            message=(
                f"api_scan_seed existing=1 item={existing_item.id} status={existing_item.status} "
                f"target={target} spec_url={spec_url} endpoints={observability['ingested_endpoints']}"
            )[:4000],
        ))
        return 0, 1, 0
    item = build_scan_work_item(
        scan_job_id=job.id,
        execution_context="external",
        phase_id="P16",
        target=target[:500],
        tool_name="zap-api",
        profile=_tool_profile("zap-api")[:120],
        resource_class=resource_class_for_tool("zap-api"),
        priority=max(1, PHASE_PRIORITY.get("P16", 45) - 12),
        status=status,
        last_error=last_error,
        max_attempts=2,
        item_metadata=metadata,
        created_at=datetime.now(),
        updated_at=datetime.now(),
    )
    db.add(item)
    db.flush()
    db.add(ScanLog(
        scan_job_id=job.id,
        source="api-scan",
        level="INFO",
        message=(
            f"api_scan_seed created=1 item={item.id} status={item.status} "
            f"target={target} spec_url={spec_url} endpoints={observability['ingested_endpoints']} "
            f"contexts={observability['execution_contexts']}"
        )[:4000],
    ))
    return 1, 0, 0


def _seed_api_top20_skill_work_items(
    db: Session,
    job: ScanJob,
    state: dict[str, Any],
    clean_targets: list[str],
    authorized_scope: list[str],
    *,
    source: str,
) -> tuple[int, int, int]:
    api_config = dict(state.get("api_scan_config") or {})
    target = _api_scan_base_target(job, state, clean_targets)
    if not target:
        return 0, 0, 1
    evidence = _tool_evidence_decision("api-skill-top20", target, state)
    if not evidence.get("present"):
        return 0, 0, 0
    target_host = str(urlparse(target).hostname or "").strip().lower()
    if authorized_scope and not is_host_in_scope(target_host, authorized_scope):
        return 0, 0, 1
    try:
        from app.services.api_skill_top20_runner import load_api_top20_skills
        from app.services.skill_activity_materializer import build_skill_activity_plan

        catalog = load_api_top20_skills()
        skills = [dict(item) for item in list(catalog.get("skills") or []) if isinstance(item, dict)]
    except Exception as exc:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="api-skill-top20",
            level="WARNING",
            message=f"api_top20_catalog_unavailable error={exc!s}"[:2000],
        ))
        return 0, 0, 1
    learning_playbook: dict[str, Any] = {}
    try:
        from app.services.vulnerability_learning_service import build_runtime_learning_playbook

        learning_playbook = dict(build_runtime_learning_playbook(
            candidate_tools=["api-skill-top20"],
            phase="P16",
            limit=20,
            tech_stack=list(state.get("detected_tech_stack") or state.get("technologies") or []),
        ) or {})
    except Exception:
        learning_playbook = {}
    learning_techniques = [
        dict(item) for item in list(learning_playbook.get("techniques") or []) if isinstance(item, dict)
    ]
    learning_sources = [
        dict(item) for item in list(learning_playbook.get("sources") or []) if isinstance(item, dict)
    ]
    created = 0
    existing = 0
    skipped = 0
    consultations: list[dict[str, Any]] = []
    base_priority = max(1, PHASE_PRIORITY.get("P16", 45) - 10)
    for skill in skills:
        skill_id = str(skill.get("id") or "").strip()
        if not skill_id:
            skipped += 1
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", skill_id.lower()).strip("-")
        item_target = f"{target}#api-top20-{slug}"[:500]
        metadata = apply_phase_tool_metadata({
            "source": source,
            "engine": "api_skill_top20_orchestrator",
            "api_scan_config": {**api_config, "enabled": bool(api_config.get("enabled") or evidence.get("present"))},
            "api_skill_id": skill_id,
            "api_skill_name": skill.get("name"),
            "api_skill_priority": skill.get("priority"),
            "api_skill_catalog": catalog.get("catalog_id"),
            "api_skill_catalog_version": catalog.get("version"),
            "execution_target": target,
            "openapi_url": _api_scan_spec_url(state),
            "swagger_url": _api_scan_spec_url(state),
            "skill_ids": [skill_id],
            "skill_id": skill_id,
            "applicability": _tool_applicability_decision("P16", "api-skill-top20", target, state, at="enqueue"),
        }, "P16", "api-skill-top20", source=source, decision_source="api_top20_yaml_catalog")
        activity_plan = build_skill_activity_plan(skill, phase_id="P16", target=target)
        matching_techniques = [
            item for item in learning_techniques
            if not item.get("affected_skills")
            or skill_id in {str(value) for value in item.get("affected_skills") or []}
        ][:8]
        matching_sources = [
            item for item in learning_sources
            if any(
                str(value or "").lower() in json.dumps(technique, ensure_ascii=False).lower()
                for technique in matching_techniques
                for value in (item.get("title"), item.get("vulnerability_type"))
            )
        ][:8]
        metadata["skill_activity_plan"] = activity_plan
        metadata["skill_activity_contract"] = {
            "version": "surface-to-evidence-v1",
            "skill_id": skill_id,
            "phase_id": "P16",
            "surface_target": target,
            "activity_ids": [str(item.get("activity_id")) for item in activity_plan],
            "required_evidence": list(skill.get("evidence_required") or []),
            "validator": str(skill.get("validator") or "independent-evidence-validator"),
            "learning_sources": matching_sources,
            "learning_techniques": matching_techniques,
        }
        metadata["learning_sources"] = matching_sources
        metadata["learning_techniques"] = matching_techniques
        metadata["skill_activity_execution"] = {
            "consulted": True,
            "selected": False,
            "materialized": bool(activity_plan),
            "activity_count": len(activity_plan),
            "executed_count": 0,
            "evidence_complete_count": 0,
            "validated_count": 0,
            "blocked_count": 0,
            "activities": activity_plan,
        }
        status = "queued" if metadata.get("applicability", {}).get("applicable") else "skipped"
        metadata["skill_activity_execution"]["selected"] = status == "queued"
        metadata["skill_activity_execution"]["learning_used"] = bool(matching_sources or matching_techniques)
        last_error = None if status == "queued" else f"skipped:applicability:{metadata.get('applicability', {}).get('reason') or 'not_applicable'}"
        applicability = dict(metadata.get("applicability") or {})
        consultations.append({
            "consultation_id": hashlib.sha256(json.dumps({
                "scan_id": job.id,
                "phase_id": "P16",
                "target": target,
                "skill_id": skill_id,
                "tool": "api-skill-top20",
            }, sort_keys=True, default=str).encode()).hexdigest()[:16],
            "phase_id": "P16",
            "target": target,
            "skill_id": skill_id,
            "consulted": True,
            "selected": status == "queued",
            "selection_threshold": SKILL_SELECTION_THRESHOLD,
            "applicability_score": float(applicability.get("score") or 0.0),
            "applicability_decisions": list(applicability.get("skill_decisions") or [applicability]),
            "source": source,
            "decision_source": "api_top20_yaml_catalog",
            "contract_required": True,
            "candidate_tools": ["api-skill-top20"],
            "recommended_tools": ["api-skill-top20"],
            "learning_sources": matching_sources,
            "learning_techniques": matching_techniques,
            "learning_used": bool(matching_sources or matching_techniques),
            "reason": (
                f"Skill {skill_id} consultada para P16; selecionada={status == 'queued'} "
                "via catalogo API Top 20."
            ),
            "created_at": datetime.now().isoformat(),
        })
        current = db.query(ScanWorkItem).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.execution_context == "external",
            ScanWorkItem.phase_id == "P16",
            ScanWorkItem.tool_name == "api-skill-top20",
            ScanWorkItem.target == item_target,
        ).first()
        if current:
            current_meta = dict(current.item_metadata or {})
            current_meta.update(metadata)
            current.item_metadata = current_meta
            if current.status in {"blocked", "skipped", "queued", "retry"}:
                current.status = status
                current.last_error = last_error
                if status == "queued":
                    current.lease_until = None
            current.updated_at = datetime.now()
            existing += 1
            continue
        item = build_scan_work_item(
            scan_job_id=job.id,
            execution_context="external",
            phase_id="P16",
            target=item_target,
            tool_name="api-skill-top20",
            profile="api_skill_top20",
            resource_class=resource_class_for_tool("api-skill-top20"),
            priority=base_priority + int(skill.get("priority") or 99),
            status=status,
            last_error=last_error,
            max_attempts=2,
            item_metadata=metadata,
            created_at=datetime.now(),
            updated_at=datetime.now(),
        )
        db.add(item)
        db.flush()
        created += 1
    _append_skill_consultations_to_state(db, job, consultations)
    db.add(ScanLog(
        scan_job_id=job.id,
        source="api-skill-top20",
        level="INFO",
        message=(
            f"api_top20_seed created={created} existing={existing} skipped={skipped} "
            f"target={target} skills={len(skills)} spec_url={_api_scan_spec_url(state)}"
        )[:4000],
    ))
    return created, existing, skipped


def initial_status_for_phase(phase_id: str) -> str:
    return "blocked" if phase_id in _BLOCKED_AT_CREATE else "queued"


def initial_last_error_for_phase(phase_id: str) -> str | None:
    return gate_reason_for_phase(phase_id) if phase_id in _BLOCKED_AT_CREATE else None


def _qualification_satisfies_gate(state: dict[str, Any], target: str, gate_phase: str) -> bool:
    profile = _preflight_profile_for_target(state, target)
    if gate_phase == "P02":
        # P02 completion means the target was actually covered by the port-scan
        # contract. It may still have zero open ports; that is enough to allow
        # P06/httpx to make the HTTP-live decision, but not enough for web-heavy
        # phases.
        return bool(profile.get("p02_complete"))
    if gate_phase == "P06":
        # P06 is the authoritative gate for anything that needs a web surface.
        # A completed httpx run with no response is a terminal negative, not a
        # qualification signal.
        return bool(profile.get("p06_http_live"))
    return False


def initial_status_for_target_phase(
    phase_id: str,
    targets: list[str],
    state: dict[str, Any],
) -> str:
    gate = PHASE_GATE.get(phase_id)
    if gate in {"P02", "P06"} and targets:
        if all(_qualification_satisfies_gate(state, target, gate) for target in targets):
            return "queued"
    return initial_status_for_phase(phase_id)


def _skill_consultations_for_phase(
    phase_id: str,
    target: str,
    selected_tools: list[str],
    *,
    state: dict[str, Any],
    source: str,
    learning_playbook: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic supervisor skill-consultation records for a phase.

    This is the missing bridge between skill library / accepted learning and
    work queue execution. The queue may still execute tools, but every tool is
    now traceable back to a consulted skill decision.
    """
    contract = PHASE_CONTRACTS.get(phase_id) or {}
    skill_ids = [str(s) for s in contract.get("required_skills") or [] if str(s)]
    if not skill_ids:
        return []

    selected = [str(t) for t in selected_tools if str(t or "").strip()]
    learning_playbook = dict(learning_playbook or {})
    from app.services.skill_activity_materializer import build_skill_activity_plan

    learning_tools = [str(t) for t in learning_playbook.get("recommended_tools") or [] if str(t)]
    learning_sources = list(learning_playbook.get("sources") or [])[:8]
    learning_techniques = list(learning_playbook.get("techniques") or [])[:8]
    consultations: list[dict[str, Any]] = []
    for skill_id in skill_ids:
        bound_tools = {
            tool for tool in selected
            if skill_id in _skill_ids_for_phase_tool(phase_id, tool)
        }
        if not bound_tools:
            bound_tools = set(selected)
        recommended = list(dict.fromkeys(
            [tool for tool in selected if tool in bound_tools]
            + [tool for tool in learning_tools if tool in bound_tools]
        ))
        applicability_decisions = [
            validate_skill_applicability(phase_id, skill_id, tool, target, state, at="enqueue")
            for tool in recommended
        ]
        applicable_tools = [
            str(decision.get("tool_name"))
            for decision in applicability_decisions
            if decision.get("applicable") and decision.get("tool_name")
        ]
        best_score = max(
            (float(decision.get("score") or 0.0) for decision in applicability_decisions),
            default=0.0,
        )
        selected_for_execution = bool(applicable_tools) and best_score >= SKILL_SELECTION_THRESHOLD
        matching_techniques = [
            technique for technique in learning_techniques
            if not technique.get("affected_skills")
            or skill_id in {str(s) for s in technique.get("affected_skills") or []}
        ][:5]
        consultation_id = "SC-" + hashlib.sha256(
            json.dumps(
                {"phase_id": phase_id, "skill_id": skill_id, "target": target, "tools": selected},
                sort_keys=True,
                default=str,
            ).encode()
        ).hexdigest()[:16]
        consultations.append({
            "consultation_id": consultation_id,
            "phase_id": phase_id,
            "target": target,
            "skill_id": skill_id,
            "consulted": True,
            "selected": selected_for_execution,
            "selection_threshold": SKILL_SELECTION_THRESHOLD,
            "applicability_score": round(best_score, 4),
            "applicability_decisions": applicability_decisions,
            "source": source,
            "decision_source": "supervisor_skill_contract+accepted_learning",
            "contract_required": skill_id in skill_ids,
            "candidate_tools": selected,
            "recommended_tools": applicable_tools,
            "learning_sources": learning_sources,
            "learning_techniques": matching_techniques,
            "learning_used": bool(matching_techniques or learning_sources),
            "reason": (
                f"Skill {skill_id} consultada para {phase_id}; selecionada={selected_for_execution} "
                f"score={round(best_score, 4)} com ferramentas aplicáveis: {', '.join(applicable_tools) or 'nenhuma'}."
            ),
            "created_at": datetime.now().isoformat(),
            "activity_plan": build_skill_activity_plan(
                {
                    "skill_id": skill_id,
                    "name": skill_id,
                    "objective": f"Executar objetivo {skill_id}",
                    "evidence_required": [
                        str(value) for value in list(learning_playbook.get("evidence_signals") or [])[:5] if str(value)
                    ],
                },
                phase_id=phase_id,
                target=target,
            ),
        })
    return consultations


def _append_skill_consultations_to_state(
    db: Session,
    job: ScanJob,
    consultations: list[dict[str, Any]],
) -> None:
    if not consultations:
        return
    from app.models.models import AgentTraceEvent

    state = dict(job.state_data or {})
    existing = list(state.get("skill_consultations") or [])
    existing_keys = {
        (str(c.get("phase_id")), str(c.get("target")), str(c.get("skill_id")))
        for c in existing
        if isinstance(c, dict)
    }
    added = []
    for consultation in consultations:
        key = (str(consultation.get("phase_id")), str(consultation.get("target")), str(consultation.get("skill_id")))
        if key in existing_keys:
            continue
        existing_keys.add(key)
        added.append(consultation)
        db.add(AgentTraceEvent(
            scan_id=job.id,
            event_type="skill_consulted",
            from_node="supervisor",
            to_node="work_queue",
            skill_id=str(consultation.get("skill_id") or "")[:120] or None,
            tool_name=",".join(consultation.get("recommended_tools") or [])[:100] or None,
            capability=str(consultation.get("phase_id") or "")[:100],
            status="selected" if consultation.get("selected") else "consulted",
            payload=consultation,
            created_at=datetime.now(),
        ))
        activity_plan = [
            dict(item) for item in list(consultation.get("activity_plan") or []) if isinstance(item, dict)
        ]
        if activity_plan:
            db.add(AgentTraceEvent(
                scan_id=job.id,
                event_type="skill_activity_materialized",
                from_node="work_queue",
                to_node="executor",
                skill_id=str(consultation.get("skill_id") or "")[:120] or None,
                tool_name=",".join(consultation.get("recommended_tools") or [])[:100] or None,
                capability=str(consultation.get("phase_id") or "")[:100],
                status="materialized",
                payload={
                    "consultation_id": consultation.get("consultation_id"),
                    "activity_count": len(activity_plan),
                    "activity_ids": [str(item.get("activity_id")) for item in activity_plan],
                    "target": consultation.get("target"),
                },
                created_at=datetime.now(),
            ))
    if not added:
        return
    from app.services.scan_state_sanitizer import sanitize_scan_state_for_hot_update

    existing.extend(added)
    state["skill_consultations"] = existing
    state["selected_skills"] = list(dict.fromkeys(
        list(state.get("selected_skills") or [])
        + [str(c.get("skill_id")) for c in added if c.get("skill_id") and c.get("selected")]
    ))
    state["skill_invocation"] = list(state.get("skill_invocation") or [])[-500:] + [
        {
            "phase_id": c.get("phase_id"),
            "skill_id": c.get("skill_id"),
            "target": c.get("target"),
            "source": c.get("decision_source"),
            "recommended_tools": c.get("recommended_tools") or [],
            "learning_used": bool(c.get("learning_used")),
            "created_at": c.get("created_at"),
        }
        for c in added
    ]
    job.state_data = sanitize_scan_state_for_hot_update(state)
    db.flush()


def _tool_profile(tool_name: str) -> str:
    try:
        from app.services.kali_executor import profile_for_tool

        profile = profile_for_tool(tool_name)
        if profile:
            return profile
    except Exception:
        pass
    entry = ToolCatalog().get(tool_name)
    return entry.profile if entry else tool_name


def _target_host(target: str) -> str:
    raw = str(target or "").strip()
    if not raw or _is_batch_target(raw):
        return ""
    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        return (parsed.hostname or raw.split("/")[0].split(":")[0]).lower()
    except Exception:
        return raw.split("/")[0].split(":")[0].lower()


def _scan_primary_hosts(state: dict[str, Any]) -> set[str]:
    raw_values: list[str] = []
    for key in ("target_query", "scan_target", "root_target", "current_pentest_target"):
        value = state.get(key)
        if isinstance(value, str) and value.strip():
            raw_values.extend(part.strip() for part in re.split(r"[;,]", value) if part.strip())
    for key in ("input_targets", "original_targets", "root_targets"):
        value = state.get(key)
        if isinstance(value, list):
            raw_values.extend(str(part).strip() for part in value if str(part or "").strip())
    return {_target_host(value) for value in raw_values if _target_host(value)}


def _is_primary_scan_target(target: str, state: dict[str, Any]) -> bool:
    target_host = _target_host(target)
    primary_hosts = _scan_primary_hosts(state)
    return bool(target_host and primary_hosts and target_host in primary_hosts)


def _target_type(target: str) -> str:
    raw = str(target or "").strip()
    if _is_batch_target(raw):
        return "batch"
    try:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""
        if "://" in raw:
            if query:
                return "parameterized_endpoint"
            if "/api" in path.lower():
                return "api_endpoint"
            return "url"
        try:
            ipaddress.ip_address(host)
            return "ip"
        except ValueError:
            pass
        return "subdomain" if host.count(".") >= 2 else "domain"
    except Exception:
        return "unknown"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, set):
        return list(value)
    return [value]


def _extract_ports(*values: Any) -> list[int]:
    ports: list[int] = []
    for value in values:
        for entry in _as_list(value):
            if isinstance(entry, dict):
                entry = entry.get("port") or entry.get("number") or entry.get("port_id")
            try:
                port = int(entry)
            except (TypeError, ValueError):
                continue
            if 0 < port < 65536:
                ports.append(port)
    return sorted(set(ports))


def _flatten_tokens(value: Any) -> set[str]:
    tokens: set[str] = set()
    if value is None:
        return tokens
    if isinstance(value, dict):
        for nested in value.values():
            tokens.update(_flatten_tokens(nested))
        return tokens
    if isinstance(value, (list, tuple, set)):
        for nested in value:
            tokens.update(_flatten_tokens(nested))
        return tokens
    raw = str(value or "").lower()
    for token in raw.replace("/", " ").replace("_", " ").replace("-", " ").split():
        cleaned = "".join(ch for ch in token if ch.isalnum() or ch in {".", "#", "+"})
        if len(cleaned) >= 2:
            tokens.add(cleaned)
    if raw:
        tokens.add(raw)
    return tokens


def _preflight_profile_for_target(state: dict[str, Any], target: str) -> dict[str, Any]:
    preflight_targets = ((state.get("preflight") or {}).get("targets") or {})
    if not isinstance(preflight_targets, dict):
        return {}
    host = _target_host(target)
    candidates = [
        target, host,
        f"http://{host}", f"https://{host}",
        f"http://{host}/", f"https://{host}/",
    ]
    for candidate in candidates:
        if candidate and isinstance(preflight_targets.get(candidate), dict):
            return dict(preflight_targets[candidate])
    # Preflight profiles are keyed by whatever exact URL P02/P06 probed (often
    # with a path/trailing slash); a bare-host target (e.g. from
    # provided_targets) never matches that key literally. Fall back to
    # matching by host so a target string format mismatch can't masquerade as
    # "P06 never confirmed this target" (confirmed live: scan #52 stranded
    # P10-P20 as blocked-then-drained for a host P06 had already qualified).
    for key, profile in preflight_targets.items():
        if isinstance(profile, dict) and _target_host(str(key)) == host and host:
            return dict(profile)
    return {}


def _work_item_targets(item: ScanWorkItem) -> list[str]:
    if not _is_batch_target(item.target):
        return [str(item.target)]
    metadata = dict(item.item_metadata or {})
    return [str(value) for value in metadata.get("batch_targets") or [] if str(value)]


def _covered_recon_targets(
    item: ScanWorkItem,
    targets: list[str],
    state: dict[str, Any],
) -> set[str]:
    """Map the runner's materialized-input manifest back to canonical targets."""
    if not _is_batch_target(item.target):
        return set(targets)
    result = dict(item.result or {})
    manifest = [
        str(value)
        for value in (
            result.get("batch_targets")
            or result.get("attempted_targets")
            or []
        )
        if str(value or "")
    ]
    if not manifest:
        # Contract v3 fails closed.  Older in-flight scans retain their legacy
        # behavior during a rolling deployment and can be explicitly recovered.
        if int(state.get("qualification_contract_version") or 0) >= 3:
            return set()
        return set(targets)
    manifest_hosts = {_target_host(value) for value in manifest}
    return {
        target
        for target in targets
        if _target_host(target) in manifest_hosts
    }


def _work_item_result_text(item: ScanWorkItem) -> str:
    result = dict(item.result or {})
    return str(
        result.get("stdout")
        or result.get("stdout_full")
        or result.get("stdout_preview")
        or result.get("output")
        or ""
    )


def _ports_from_recon_result(
    item: ScanWorkItem,
    targets: list[str],
    state: dict[str, Any] | None = None,
) -> dict[str, list[int]]:
    """Return per-target ports from naabu or nmap output."""
    target_by_host = {_target_host(target): target for target in targets}
    current_state = dict(state or {})
    host_ip_map = dict(current_state.get("host_ip_map") or {})
    host_ips_map = dict(current_state.get("host_ips_map") or {})
    for target in targets:
        host = _target_host(target)
        values = [host_ip_map.get(target), host_ip_map.get(host)]
        values.extend(_as_list(host_ips_map.get(target) or host_ips_map.get(host)))
        for value in values:
            if str(value or ""):
                target_by_host[str(value).strip().lower()] = target
    observed: dict[str, set[int]] = {target: set() for target in targets}
    text_value = _work_item_result_text(item)
    result = dict(item.result or {})
    parsed = result.get("parsed_result")
    if isinstance(parsed, list):
        text_value += "\n" + "\n".join(str(value) for value in parsed)

    for host, port_raw in re.findall(
        r"(?i)(?:https?://)?([a-z0-9.-]+):(\d{1,5})(?:\b|/)",
        text_value,
    ):
        target = target_by_host.get(host.rstrip(".").lower())
        if target:
            port = int(port_raw)
            if 1 <= port <= 65535:
                observed[target].add(port)

    # Normal nmap output is scoped by a "scan report for" header followed by
    # one or more "80/tcp open" rows.
    current_target: str | None = targets[0] if len(targets) == 1 else None
    for line in text_value.splitlines():
        report = re.search(r"(?i)Nmap scan report for\s+([^\s(]+)", line)
        if report:
            current_target = target_by_host.get(_target_host(report.group(1)))
            continue
        match = re.match(r"\s*(\d{1,5})/(?:tcp|udp)\s+open\b", line, re.I)
        if match and current_target:
            observed[current_target].add(int(match.group(1)))
    return {target: sorted(ports) for target, ports in observed.items()}


def _coerce_int(value: Any) -> int | None:
    try:
        if value in (None, ""):
            return None
        return int(value)
    except Exception:
        return None


def _http_observations_from_result(item: ScanWorkItem, targets: list[str]) -> dict[str, list[dict[str, Any]]]:
    target_by_host = {_target_host(target): target for target in targets}
    result = dict(item.result or {})
    candidates: list[Any] = []
    parsed = result.get("parsed_result")
    if isinstance(parsed, list):
        candidates.extend(parsed)
    candidates.extend(_work_item_result_text(item).splitlines())
    observations: dict[str, list[dict[str, Any]]] = {target: [] for target in targets}
    for candidate in candidates:
        values: list[tuple[str, dict[str, Any]]] = []
        if isinstance(candidate, dict):
            if candidate.get("failed") is True:
                continue
            values.extend((str(candidate.get(key) or ""), candidate) for key in ("input", "url", "host", "final_url"))
        else:
            values.append((str(candidate or ""), {}))
        for value, raw in values:
            target = target_by_host.get(_target_host(value))
            if not target:
                continue
            parsed_url = urlparse(value if "://" in value else str(raw.get("url") or ""))
            scheme = (str(raw.get("scheme") or parsed_url.scheme or "")).lower()
            port = _coerce_int(raw.get("port") or parsed_url.port)
            if port is None and scheme in {"http", "https"}:
                port = 443 if scheme == "https" else 80
            observation = {
                "source": "httpx",
                "url": str(raw.get("url") or value),
                "final_url": str(raw.get("final_url") or raw.get("location") or ""),
                "scheme": scheme,
                "port": port,
                "status_code": _coerce_int(raw.get("status_code")),
                "title": str(raw.get("title") or "")[:300],
                "content_type": str(raw.get("content_type") or "")[:160],
                "webserver": str(raw.get("webserver") or (raw.get("header") or {}).get("server") or "")[:160],
                "tech": list(raw.get("tech") or [])[:50] if isinstance(raw.get("tech"), list) else [],
                "cdn": bool(raw.get("cdn")),
                "cdn_name": str(raw.get("cdn_name") or "")[:120],
            }
            if observation not in observations[target]:
                observations[target].append(observation)
    # Fallback curl/curl-headers: a saída crua (`HTTP/1.1 302` + headers) não é
    # JSON httpx e não casa por host nas linhas de texto. Sem este fallback o
    # fold gravava no_http_response para URLs que responderam com headers
    # completos — envenenando o preflight e fazendo o follow-up (httpx P09)
    # pular por no_http_surface (scan #18, drenagem de gaps).
    tool = str(getattr(item, "tool_name", "") or "").lower()
    if tool in {"curl", "curl-headers"} and len(targets) == 1:
        from app.services.execution_context_service import _parse_raw_curl_headers

        raw_block = _parse_raw_curl_headers(str(result.get("stdout_full") or result.get("stdout_preview") or result.get("stdout") or ""))
        status_code = _coerce_int(raw_block.get("status_code"))
        headers = dict(raw_block.get("headers") or {})
        target = targets[0]
        if status_code is not None and not observations.get(target):
            parsed_url = urlparse(target if "://" in target else f"https://{target}")
            scheme = (parsed_url.scheme or "https").lower()
            port = parsed_url.port or (443 if scheme == "https" else 80)
            observations[target].append({
                "source": tool,
                "url": target,
                "final_url": str(headers.get("Location") or headers.get("location") or ""),
                "scheme": scheme,
                "port": port,
                "status_code": int(status_code),
                "title": "",
                "content_type": str(headers.get("Content-Type") or headers.get("content-type") or "")[:160],
                "webserver": str(headers.get("Server") or headers.get("server") or "")[:160],
                "tech": [],
                "cdn": False,
                "cdn_name": "",
            })
    # Fallback whatweb: linha "http://alvo [200 OK] Country[..], ..." — a URL é
    # o primeiro token e o status vem no colchete. Sem isto um whatweb 200 OK
    # (prova de superfície viva) gerava 0 observações e o gate p06_http_live
    # ficava refém exclusivo do httpx (scan #21).
    if tool == "whatweb":
        import re as _re

        for line in str(result.get("stdout_full") or result.get("stdout_preview") or result.get("stdout") or "").splitlines():
            match = _re.match(r"\s*(\S+://\S+)\s+\[(\d{3})[^\]]*\]", str(line or ""))
            if not match:
                continue
            url_value, status_value = match.group(1), match.group(2)
            target = target_by_host.get(_target_host(url_value))
            if not target:
                continue
            parsed_url = urlparse(url_value)
            scheme = (parsed_url.scheme or "http").lower()
            observation = {
                "source": "whatweb",
                "url": url_value,
                "final_url": "",
                "scheme": scheme,
                "port": parsed_url.port or (443 if scheme == "https" else 80),
                "status_code": _coerce_int(status_value),
                "title": "",
                "content_type": "",
                "webserver": "",
                "tech": [],
                "cdn": False,
                "cdn_name": "",
            }
            if observation["status_code"] is not None and observation not in observations[target]:
                observations[target].append(observation)
    return observations


def _http_live_targets_from_result(item: ScanWorkItem, targets: list[str]) -> set[str]:
    observations = _http_observations_from_result(item, targets)
    return {target for target, values in observations.items() if values}


P06_CONNECTIVITY_PROBE_TOOLS = {"httpx", "curl", "curl-headers", "wafw00f", "whatweb"}


def _p06_runner_connectivity_failure(item: ScanWorkItem) -> bool:
    result = dict(item.result or {})
    status = str(item.status or result.get("status") or "").strip().lower()
    haystack = " ".join(
        str(value or "")
        for value in (
            item.last_error,
            result.get("error"),
            result.get("stderr"),
            result.get("stderr_full"),
            result.get("stdout"),
            result.get("stdout_full"),
        )
    ).lower()
    if status == "timeout":
        return True
    failure_markers = (
        "connecttimeout",
        "connection timed out",
        "connection timeout",
        "network is unreachable",
        "no route to host",
        "proxy_unreachable",
        "cannot connect to proxy",
        "proxyconnect",
        "timeout after",
        "runner watchdog marked stale",
        "no_output_for_",
    )
    return any(marker in haystack for marker in failure_markers)


def record_recon_work_item_evidence(job: ScanJob, item: ScanWorkItem) -> dict[str, Any]:
    """Fold authoritative P02/P06 work-item evidence into per-target state."""
    phase_id = str(item.phase_id or "")
    tool = str(item.tool_name or "").lower()
    if phase_id == "P02" and tool not in {"naabu", "nmap", "masscan"}:
        return {}
    if phase_id == "P06" and tool not in P06_CONNECTIVITY_PROBE_TOOLS:
        return {}

    targets = _work_item_targets(item)
    if not targets:
        return {}
    state = dict(job.state_data or {})
    covered_targets = _covered_recon_targets(item, targets, state)
    preflight = dict(state.get("preflight") or {})
    profiles = dict(preflight.get("targets") or {})
    completed = str(item.status or "") in {"completed", "done"}
    checked_at = (item.finished_at or item.updated_at or datetime.now()).isoformat()
    result_payload = dict(item.result or {})
    execution_profile = str(getattr(item, "profile", None) or tool)
    execution_contract = {
        "item_id": item.id,
        "tool": tool,
        "profile": execution_profile,
        "transport": "tcp" if phase_id == "P02" else "http",
        "coverage": (
            "full_tcp_1_65535"
            if "masscan" in execution_profile
            else "top_tcp_1000"
            if tool == "naabu"
            else "top_tcp_200_service_detection"
            if tool == "nmap"
            else "http_https_default_or_explicit_origin"
        ),
        "runner_manifest_sha256": result_payload.get("batch_target_file_sha256"),
        "command": str(result_payload.get("command") or "")[:1000],
        "completed": completed,
        "checked_at": checked_at,
    }

    if phase_id == "P02":
        ports_by_target = _ports_from_recon_result(item, targets, state)
        for target in targets:
            profile = dict(profiles.get(target) or {})
            success_tools = set(profile.get("p02_success_tools") or [])
            terminal_tools = set(profile.get("p02_terminal_tools") or [])
            terminal_tools.add(tool)
            observed_ports = set(ports_by_target.get(target) or [])
            positive_evidence = bool(observed_ports)
            if (completed and target in covered_targets) or positive_evidence:
                success_tools.add(tool)
            ports = sorted(set(profile.get("open_ports") or []) | observed_ports)
            contracts = [
                dict(value)
                for value in list(profile.get("p02_scan_contracts") or [])
                if isinstance(value, dict) and value.get("item_id") != item.id
            ]
            contracts.append(execution_contract)
            profile.update(
                {
                    "target": target,
                    "host": _target_host(target),
                    "open_ports": ports,
                    "p02_success_tools": sorted(success_tools),
                    "p02_terminal_tools": sorted(terminal_tools),
                    "p02_complete": bool(success_tools),
                    "p02_positive_evidence": bool(
                        profile.get("p02_positive_evidence") or positive_evidence
                    ),
                    "p02_checked_at": checked_at,
                    "p02_input_covered": target in covered_targets or positive_evidence,
                    "p02_scan_contracts": contracts[-10:],
                }
            )
            if success_tools:
                profile["status"] = "tcp_live" if ports else "tcp_scanned_no_open_ports"
                profile["reason"] = (
                    f"P02 encontrou {len(ports)} porta(s) aberta(s)"
                    if ports
                    else "P02 executado sem porta aberta observada; aguardando P06 HTTP"
                )
            else:
                profile["status"] = "p02_inconclusive"
                profile["reason"] = "P02 sem execução conclusiva"
            profiles[target] = profile
    else:
        observations_by_target = _http_observations_from_result(item, targets)
        live_targets = {target for target, values in observations_by_target.items() if values}
        runner_connectivity_failure = _p06_runner_connectivity_failure(item)
        runner_failure_applies_to_silent_targets = runner_connectivity_failure and (len(targets) <= 1 or not live_targets)
        for target in targets:
            profile = dict(profiles.get(target) or {})
            observations = observations_by_target.get(target) or []
            is_live = bool(observations)
            target_attempted = target in covered_targets or is_live
            target_completed = (completed and target_attempted) or is_live or (runner_failure_applies_to_silent_targets and target_attempted)
            previously_http_live = bool(profile.get("p06_http_live") or profile.get("p06_positive_evidence"))
            previous_observations = [
                dict(value)
                for value in list(profile.get("http") or [])
                if isinstance(value, dict)
            ]
            merged_observations = list(previous_observations)
            for observation in observations:
                if observation not in merged_observations:
                    merged_observations.append(observation)
            observed_ports = {
                int(obs["port"])
                for obs in merged_observations
                if isinstance(obs.get("port"), int) and 1 <= int(obs["port"]) <= 65535
            }
            ports = sorted(set(profile.get("open_ports") or []) | observed_ports)
            terminal_tools = set(profile.get("p06_terminal_tools") or [])
            if target_attempted:
                terminal_tools.add(tool)
            failure_tools = set(profile.get("p06_runner_failure_tools") or [])
            if runner_failure_applies_to_silent_targets and target_attempted:
                failure_tools.add(tool)
            contracts = [
                dict(value)
                for value in list(profile.get("p06_probe_contracts") or [])
                if isinstance(value, dict) and value.get("item_id") != item.id
            ]
            contracts.append(execution_contract)
            profile.update(
                {
                    "target": target,
                    "host": _target_host(target),
                    "p06_complete": bool(profile.get("p06_complete") or target_completed or previously_http_live),
                    "p06_http_live": bool(previously_http_live or is_live),
                    "p06_positive_evidence": bool(profile.get("p06_positive_evidence") or is_live),
                    "p06_checked_at": checked_at,
                    "p06_input_covered": target in covered_targets or is_live,
                    "p06_probe_contracts": contracts[-10:],
                    "p06_terminal_tools": sorted(terminal_tools),
                    "p06_runner_connectivity_failure": bool(profile.get("p06_runner_connectivity_failure") or (runner_failure_applies_to_silent_targets and target_attempted)),
                    "p06_runner_failure_tools": sorted(failure_tools),
                    "http_observed_ports": sorted(observed_ports),
                    "open_ports": ports,
                }
            )
            if profile.get("p06_complete"):
                if profile.get("p06_http_live"):
                    profile["status"] = "http_live"
                    profile["reason"] = "P06 confirmou superfície HTTP; falhas posteriores não removem evidência positiva"
                elif profile.get("p06_runner_connectivity_failure"):
                    profile["status"] = "runner_connectivity_blocked"
                    profile["reason"] = (
                        "P06 tentou o alvo, mas o runner/Kali não conseguiu conectar; "
                        "não classificar como ausência de superfície do alvo"
                    )
                else:
                    profile["status"] = "no_http_response"
                    profile["reason"] = "P06/httpx não observou resposta HTTP para este alvo"
                profile["http"] = merged_observations
            else:
                profile["status"] = "p06_inconclusive"
                profile["reason"] = "P06/httpx sem execução conclusiva"
            profiles[target] = profile

    preflight.update({"enabled": True, "version": 3, "mode": "p01_dns+p02_ports+p06_http", "targets": profiles})
    state["preflight"] = preflight
    state["qualification_contract_version"] = max(
        3,
        int(state.get("qualification_contract_version") or 0),
    )
    job.state_data = state
    if phase_id == "P02":
        qualified_targets = [
            target for target in targets
            if bool((profiles.get(target) or {}).get("p02_complete"))
        ]
        positive_targets = [
            target for target in targets
            if bool((profiles.get(target) or {}).get("p02_positive_evidence"))
        ]
        observed = sum(
            len((profiles.get(target) or {}).get("open_ports") or [])
            for target in targets
        )
        state["tcp_live_targets"] = sorted({
            *[str(t) for t in state.get("tcp_live_targets") or [] if str(t)],
            *positive_targets,
        })
    else:
        qualified_targets = [
            target for target in targets
            if bool((profiles.get(target) or {}).get("p06_http_live"))
        ]
        positive_targets = list(qualified_targets)
        observed = len(qualified_targets)
        state["http_live_targets"] = sorted({
            *[str(t) for t in state.get("http_live_targets") or [] if str(t)],
            *qualified_targets,
        })
        state["qualified_target_set"] = list(state["http_live_targets"])
    job.state_data = state
    return {
        "phase_id": phase_id,
        "tool": tool,
        "item_id": item.id,
        "item_status": item.status,
        "targets": len(targets),
        "covered_targets": len(covered_targets),
        "qualified_targets": len(qualified_targets),
        "positive_targets": len(positive_targets),
        "observations": int(observed),
        "batch": _is_batch_target(item.target),
        "manifest_present": bool((item.result or {}).get("batch_targets")),
        "execution_contract": execution_contract,
    }


def qualified_targets_for_gate(
    state: dict[str, Any] | None,
    gate_phase: str,
    targets: list[str],
) -> list[str]:
    """Filter a gate handoff by per-target evidence.

    Contract-v2+ scans require a successful P02 scan and an actual P06/httpx
    response before web-heavy phases are released. Missing/legacy contract
    metadata fails closed; callers that need to recover an old scan should run
    prepare_scan_for_requalification(), which stamps contract v3 explicitly.
    """
    current = dict(state or {})
    if int(current.get("qualification_contract_version") or 0) < 2:
        return []
    if gate_phase == "P02":
        return [
            target
            for target in targets
            if bool(_preflight_profile_for_target(current, target).get("p02_complete"))
        ]
    if gate_phase == "P06":
        return [
            target
            for target in targets
            if bool(_preflight_profile_for_target(current, target).get("p06_http_live"))
        ]
    if gate_phase == "P09":
        # Gate ancestry is transitive: a P09 result cannot authorize later web
        # exploitation for a target that P06 never confirmed as HTTP-live.
        return [
            target
            for target in targets
            if bool(_preflight_profile_for_target(current, target).get("p06_http_live"))
        ]
    return list(targets)


def _target_context(state: dict[str, Any], target: str) -> dict[str, Any]:
    profile = _preflight_profile_for_target(state, target)
    status = str(profile.get("status") or "").lower()
    http_signals = list(profile.get("http") or [])
    ports = _extract_ports(
        profile.get("open_ports"),
        profile.get("ports"),
        state.get("preflight_ports"),
    )
    tech_tokens = _flatten_tokens(state.get("detected_tech_stack"))
    tech_tokens.update(_flatten_tokens(state.get("technologies")))
    tech_tokens.update(_flatten_tokens(state.get("technology_hints")))
    tech_tokens.update(_flatten_tokens(state.get("tech_stack")))
    for signal in http_signals:
        tech_tokens.update(_flatten_tokens(signal))
    waf_tokens = _flatten_tokens(state.get("waf_fingerprints"))
    waf_tokens.update(_flatten_tokens(state.get("waf")))
    has_http = bool(http_signals) or status == "http_live"
    return {
        "target": target,
        "host": _target_host(target),
        "target_type": _target_type(target),
        "preflight_known": bool(status),
        "preflight_status": status,
        "preflight_reason": profile.get("reason") or "",
        "open_ports": ports,
        "ports_known": bool(profile) and ("open_ports" in profile or "ports" in profile),
        "has_http": has_http,
        "tech_tokens": sorted(tech_tokens),
        "tech_known": bool(tech_tokens),
        "waf_tokens": sorted(waf_tokens),
    }


def _state_value_present_for_target(value: Any, target: str) -> bool:
    """Return True when a state evidence value exists and is relevant to target."""
    if value in (None, "", [], {}, ()):
        return False
    target_host = _target_host(target)

    def _matches(raw: Any) -> bool:
        if raw in (None, "", [], {}, ()):
            return False
        if isinstance(raw, dict):
            nested_values = []
            for key in (
                "url", "endpoint", "target", "host", "asset", "base_url", "action",
                "page", "openapi_url", "swagger_url", "value", "name",
            ):
                if key in raw:
                    nested_values.append(raw.get(key))
            if not nested_values:
                nested_values = list(raw.values())
            return any(_matches(v) for v in nested_values)
        if isinstance(raw, (list, tuple, set)):
            return any(_matches(v) for v in raw)
        text_value = str(raw).strip()
        if not text_value:
            return False
        if not target_host:
            return True
        raw_host = _target_host(text_value)
        if raw_host:
            return raw_host == target_host or raw_host.endswith(f".{target_host}")
        if "/" not in text_value and "?" not in text_value and "=" not in text_value:
            return True
        return target_host in text_value.lower()

    return _matches(value)


def _tool_evidence_decision(tool_name: str, target: str, state: dict[str, Any]) -> dict[str, Any]:
    tool = str(tool_name or "").strip().lower()
    if tool in {"zap-api", "api-skill-top20"}:
        api_config = dict((state or {}).get("api_scan_config") or {})
        ingestion = api_config.get("ingestion") if isinstance(api_config.get("ingestion"), dict) else {}
        spec_candidates = [
            api_config.get("spec_url"),
            api_config.get("swagger_url"),
            api_config.get("openapi_url"),
            ingestion.get("spec_url"),
        ]
        matched_api_keys = [
            key
            for key in ("openapi_urls", "swagger_urls", "api_specs", "openapi_specs")
            if _state_value_present_for_target((state or {}).get(key), target)
        ]
        matched_api_keys.extend(
            key
            for key in (
                "discovered_endpoints",
                "internal_discovered_endpoints",
                "endpoint_test_targets",
                "parameterized_endpoints",
                "object_reference_endpoints",
            )
            if _state_value_present_for_target((state or {}).get(key), target)
        )
        if any(_state_value_present_for_target(candidate, target) for candidate in spec_candidates):
            matched_api_keys.append("api_scan_config.spec_url")
        try:
            ingested_endpoints = int(ingestion.get("endpoints") or 0)
        except Exception:
            ingested_endpoints = 0
        if bool(api_config.get("enabled")) and ingested_endpoints > 0:
            matched_api_keys.append("api_scan_config.ingestion")
        if matched_api_keys:
            return {
                "required": True,
                "present": True,
                "matched_keys": list(dict.fromkeys(matched_api_keys)),
                "missing_keys": [],
                "reason": f"required_evidence_present:{','.join(dict.fromkeys(matched_api_keys))}",
            }
        if tool == "api-skill-top20":
            return {
                "required": True,
                "present": False,
                "matched_keys": [],
                "missing_keys": ["openapi_urls", "swagger_urls", "discovered_endpoints", "endpoint_test_targets"],
                "reason": "required_evidence_absent:api_inventory",
            }
    clauses = TOOL_EVIDENCE_CONTRACTS.get(tool) or []
    if not clauses:
        return {
            "required": False,
            "present": True,
            "matched_keys": [],
            "missing_keys": [],
            "reason": "evidence_not_required",
        }

    missing_keys: list[str] = []
    for clause in clauses:
        matched = [
            key for key in clause
            if _state_value_present_for_target(state.get(key), target)
        ]
        if matched:
            return {
                "required": True,
                "present": True,
                "matched_keys": matched,
                "missing_keys": [],
                "reason": f"required_evidence_present:{','.join(matched)}",
            }
        missing_keys.extend([key for key in clause if key not in missing_keys])

    return {
        "required": True,
        "present": False,
        "matched_keys": [],
        "missing_keys": missing_keys,
        "reason": f"required_evidence_absent:{','.join(missing_keys)}",
    }


def _has_mutating_body_surface_for_target(state: dict[str, Any], target: str) -> bool:
    for row in state.get("discovered_parameterized_requests") or []:
        if not isinstance(row, dict):
            continue
        if str(row.get("method") or "").upper() not in {"POST", "PUT", "PATCH"}:
            continue
        if not (row.get("body_parameters") or str(row.get("body_template") or "").strip()):
            continue
        if _state_value_present_for_target(row, target):
            return True
    for key in ("post_endpoints", "state_changing_endpoints", "fuzz_post_templates"):
        if _state_value_present_for_target(state.get(key), target):
            return True
    return False


def _requires_http_surface(phase_id: str, tool_name: str) -> bool:
    if str(phase_id or "") == "P06":
        return False
    tool = str(tool_name or "").strip().lower()
    if tool in RAW_TCP_PROBE_TOOLS:
        return False
    return phase_id in WEB_HEAVY_PHASES or tool in HTTP_SURFACE_TOOLS or tool in HTTP_NUCLEI_TOOLS or tool.startswith("nuclei-")


def validate_skill_applicability(
    phase_id: str,
    skill_id: str,
    tool_name: str,
    target: str,
    state: dict[str, Any] | None,
    *,
    at: str = "enqueue",
) -> dict[str, Any]:
    """Return a conservative skill/tool applicability decision.

    Missing reconnaissance is never treated as a hard reject. Hard skips happen
    only when fresh state proves the tool cannot produce useful evidence.
    """
    state = dict(state or {})
    phase_id = str(phase_id or "")
    skill_id = str(skill_id or "")
    tool = str(tool_name or "").strip()
    tool_l = tool.lower()
    ctx = _target_context(state, target)

    decision = {
        "applicable": True,
        "score": 1.0,
        "reason": "applicable",
        "phase_id": phase_id,
        "skill_id": skill_id,
        "tool_name": tool,
        "target": target,
        "validated_at": at,
        "context": {
            "target_type": ctx["target_type"],
            "preflight_known": ctx["preflight_known"],
            "preflight_status": ctx["preflight_status"],
            "has_http": ctx["has_http"],
            "open_ports": ctx["open_ports"],
            "tech_known": ctx["tech_known"],
            "tech_tokens": ctx["tech_tokens"][:20],
        },
    }

    if _is_batch_target(target):
        decision["reason"] = "batch_item_validated_per_target_at_dispatch"
        decision["score"] = 0.75
        return decision

    if tool_l in LOCAL_SOURCE_TOOLS | REPOSITORY_SOURCE_TOOLS:
        if not _source_input_available(tool_l, target, state):
            decision.update(
                applicable=False,
                score=0.0,
                reason="source_code_required",
            )
            return decision

    if tool_l == "nmap-db-creds" and not state.get("active_exploit_authorized"):
        decision.update(
            applicable=False,
            score=0.0,
            reason="active_exploit_not_authorized",
        )
        return decision

    if tool_l == "zap-api" and not bool((state.get("api_scan_config") or {}).get("allow_mutations")):
        decision.update(
            applicable=False,
            score=0.0,
            reason="api_mutation_guardrail_requires_explicit_authorization",
        )
        return decision

    if tool_l == "masscan":
        scan_level = str(state.get("scan_level") or "full").lower()
        target_host = _target_host(target)
        crown_hosts = {
            _target_host(str(row.get("target") or row.get("subdomain") or ""))
            for row in list(state.get("crown_jewels") or [])
            if isinstance(row, dict)
        }
        if scan_level not in {"aggressive", "agressivo"} and target_host not in crown_hosts:
            decision.update(
                applicable=False,
                score=0.0,
                reason="full_tcp_requires_aggressive_profile_or_crown_jewel",
            )
            return decision
        decision["reason"] = (
            "full_tcp_authorized_by_aggressive_profile"
            if scan_level in {"aggressive", "agressivo"}
            else "full_tcp_authorized_for_crown_jewel"
        )

    dead_statuses = {"invalid", "dns_dead", "dead", "unresolved", "no_tcp"}
    if ctx["preflight_status"] in dead_statuses and phase_id not in {"P21", "P22"}:
        decision.update(
            applicable=False,
            score=0.0,
            reason=f"target_not_reachable:{ctx['preflight_status']}",
        )
        return decision

    api_evidence_decision = _tool_evidence_decision(tool_l, target, state) if tool_l in {"zap-api", "api-skill-top20"} else None
    api_evidence_present = bool(api_evidence_decision and api_evidence_decision.get("required") and api_evidence_decision.get("present"))

    if _requires_http_surface(phase_id, tool) and ctx["preflight_known"] and not api_evidence_present:
        if ctx["preflight_status"] == "runner_connectivity_blocked" and not ctx["has_http"]:
            decision.update(applicable=False, score=0.0, reason="runner_connectivity_blocked")
            return decision
        if ctx["preflight_status"] in {"tcp_closed", "tcp_scanned_no_open_ports", "no_http_response"} and not ctx["has_http"]:
            decision.update(applicable=False, score=0.0, reason="no_http_surface:tcp_closed")
            return decision

    if phase_id == "P12" and tool_l == "curl" and not _has_mutating_body_surface_for_target(state, target):
        decision.update(
            applicable=False,
            score=0.0,
            reason="stored_xss_requires_state_changing_body_surface",
        )
        return decision

    required_ports = PORT_REQUIRED_TOOLS.get(tool_l)
    if required_ports and ctx["ports_known"]:
        if not (set(ctx["open_ports"]) & set(required_ports)):
            decision.update(
                applicable=False,
                score=0.0,
                reason=f"required_port_absent:{','.join(str(p) for p in sorted(required_ports))}",
            )
            return decision

    required_tech = TECH_REQUIRED_TOOLS.get(tool_l)
    if required_tech and ctx["tech_known"]:
        tech_blob = " ".join(ctx["tech_tokens"])
        if not any(token in tech_blob for token in required_tech):
            decision.update(
                applicable=False,
                score=0.0,
                reason=f"required_technology_absent:{','.join(sorted(required_tech))}",
            )
            return decision

    evidence_decision = api_evidence_decision or _tool_evidence_decision(tool_l, target, state)
    decision["evidence"] = evidence_decision
    if evidence_decision.get("required") and not evidence_decision.get("present"):
        decision.update(
            applicable=False,
            score=0.0,
            reason=str(evidence_decision.get("reason") or "required_evidence_absent"),
        )
        return decision
    if evidence_decision.get("required"):
        decision["reason"] = str(evidence_decision.get("reason") or "required_evidence_present")

    if not ctx["preflight_known"] and at == "enqueue":
        decision["score"] = 0.65
        decision["reason"] = "insufficient_context_defer_to_dispatch"
    elif not ctx["preflight_known"]:
        decision["score"] = 0.7
        decision["reason"] = "insufficient_context_allow_conservative"

    # ── Outcome-calibrated feedback ──────────────────────────────────────────
    # Applicability is modulated by validation-grade signals when available
    # and by execution-yield signals as a weaker fallback. Raw "positive"
    # findings do not count as validated precision.
    _exec_scores = (state or {}).get("skill_execution_scores") or {}
    _hist_key = f"{skill_id}:{tool_l}"
    _hist = _exec_scores.get(_hist_key) or {}
    if _hist and int(_hist.get("validated_observations") or 0) >= 2:
        _hist_rate = float(_hist.get("positive_rate") or 0.0)
        # Blend: 50% static score + 50% historical signal; floor at 0.1
        _adj = round(max(0.1, float(decision["score"]) * (0.5 + 0.5 * _hist_rate)), 4)
        decision["score"] = _adj
        decision["score_history_adjusted"] = True
        decision["history_positive_rate"] = _hist_rate
        decision["history_runs"] = int(_hist.get("validated_observations") or 0)
    elif _hist and int(_hist.get("utility_observations") or 0) >= 3:
        _utility_rate = float(_hist.get("utility_rate") or 0.5)
        _adj = round(max(0.1, float(decision["score"]) * (0.7 + 0.3 * _utility_rate)), 4)
        decision["score"] = _adj
        decision["score_utility_adjusted"] = True
        decision["history_utility_rate"] = _utility_rate
        decision["history_runs"] = int(_hist.get("utility_observations") or 0)

    _learned_metrics = ((state or {}).get("pentest_outcome_learning") or {}).get("metrics") or {}
    _tool_rows = [
        row for key, row in _learned_metrics.items()
        if str(key).startswith(f"tool:{tool_l}:") and isinstance(row, dict)
    ]
    _learned_attempts = sum(int(row.get("attempts") or 0) for row in _tool_rows)
    if _tool_rows and _learned_attempts >= 3:
        _success = sum(float(row.get("ema_success") or 0.5) * int(row.get("attempts") or 0) for row in _tool_rows) / _learned_attempts
        _precision = sum(float(row.get("ema_precision") or 0.5) * int(row.get("attempts") or 0) for row in _tool_rows) / _learned_attempts
        decision["score"] = round(max(0.1, float(decision["score"]) * (0.45 + 0.30 * _success + 0.25 * _precision)), 4)
        decision["outcome_calibrated"] = True
        decision["outcome_attempts"] = _learned_attempts
        decision["outcome_success"] = round(_success, 4)
        decision["outcome_precision"] = round(_precision, 4)

    return decision


def update_skill_execution_score(
    state: dict[str, Any],
    skill_id: str,
    tool_name: str,
    result: str,  # "positive" | "negative" | "skipped"
    findings_count: int = 0,
) -> dict[str, Any]:
    """Update the within-scan EMA score for a skill+tool pair.

    Scores are stored in state["skill_execution_scores"] keyed by
    "{skill_id}:{tool_name_lower}". The caller is responsible for writing
    the mutated state dict back to the ScanJob.

    Returns the updated score record.
    """
    skill_id = str(skill_id or "")
    tool_key = str(tool_name or "").strip().lower()
    skey = f"{skill_id}:{tool_key}"

    scores: dict[str, Any] = dict(state.get("skill_execution_scores") or {})
    cur = dict(scores.get(skey) or {})

    runs = int(cur.get("runs") or 0) + 1
    used = int(cur.get("used") or 0) + (0 if result == "skipped" else 1)
    result = str(result or "").strip().lower()
    validated_positive = result in {"confirmed", "validated"}
    validated_negative = result in {"refuted", "false_positive"}
    utility_positive = result in {"productive", "useful"}
    utility_negative = result in {"unproductive", "empty", "negative"}
    positives = int(cur.get("positives") or 0) + (1 if validated_positive else 0)

    prev_rate = float(cur.get("positive_rate") or 0.5)
    prev_utility_rate = float(cur.get("utility_rate") or 0.5)
    alpha = min(0.4, 2.0 / (runs + 1))
    if validated_positive or validated_negative:
        obs = 1.0 if validated_positive else 0.0
        positive_rate = round(prev_rate * (1 - alpha) + obs * alpha, 4)
    else:
        positive_rate = prev_rate
    if utility_positive or utility_negative:
        utility_obs = 1.0 if utility_positive else 0.0
        utility_rate = round(prev_utility_rate * (1 - alpha) + utility_obs * alpha, 4)
    else:
        utility_rate = prev_utility_rate

    record: dict[str, Any] = {
        "skill_id": skill_id,
        "tool_name": tool_key,
        "runs": runs,
        "used": used,
        "positives": positives,
        "validated_observations": int(cur.get("validated_observations") or 0) + (1 if validated_positive or validated_negative else 0),
        "utility_observations": int(cur.get("utility_observations") or 0) + (1 if utility_positive or utility_negative else 0),
        "raw_findings": int(cur.get("raw_findings") or 0) + max(0, int(findings_count or 0)),
        "positive_rate": positive_rate,
        "utility_rate": utility_rate,
        "applicability_score": round(max(0.1, positive_rate if (validated_positive or validated_negative) else utility_rate), 4),
        "last_result": result,
    }
    scores[skey] = record
    state["skill_execution_scores"] = scores
    return record


def _tool_applicability_decision(
    phase_id: str,
    tool_name: str,
    target: str,
    state: dict[str, Any],
    *,
    at: str,
) -> dict[str, Any]:
    skill_ids = _skill_ids_for_phase_tool(phase_id, tool_name)
    if not skill_ids:
        skill_ids = [""]
    decisions = [
        validate_skill_applicability(phase_id, skill_id, tool_name, target, state, at=at)
        for skill_id in skill_ids
    ]
    applicable = [d for d in decisions if d.get("applicable")]
    chosen = applicable[0] if applicable else decisions[0]
    return {
        **chosen,
        "applicable": bool(applicable),
        "skill_decisions": decisions,
        "skill_ids": [sid for sid in skill_ids if sid],
    }


def work_item_applicability_decision(
    item: ScanWorkItem,
    state: dict[str, Any] | None,
    *,
    at: str = "dispatch",
) -> dict[str, Any]:
    metadata = dict(item.item_metadata or {})
    if not _is_batch_target(item.target):
        target = str(metadata.get("execution_target") or item.target or "")
        return _tool_applicability_decision(
            str(item.phase_id or ""),
            str(item.tool_name or ""),
            target,
            dict(state or {}),
            at=at,
        )

    targets = [str(t) for t in metadata.get("batch_targets") or [] if str(t)]
    if not targets:
        return {
            "applicable": False,
            "score": 0.0,
            "reason": "batch_without_targets",
            "phase_id": str(item.phase_id or ""),
            "tool_name": str(item.tool_name or ""),
            "target": "__batch__",
            "validated_at": at,
            "batch_targets": [],
            "skipped_batch_targets": [],
        }
    decisions = [
        _tool_applicability_decision(
            str(item.phase_id or ""),
            str(item.tool_name or ""),
            target,
            dict(state or {}),
            at=at,
        )
        for target in targets
    ]
    kept = [str(d.get("target")) for d in decisions if d.get("applicable")]
    skipped_targets = [
        {"target": str(d.get("target")), "reason": str(d.get("reason") or "")}
        for d in decisions
        if not d.get("applicable")
    ]
    if not kept:
        return {
            "applicable": False,
            "score": 0.0,
            "reason": "no_applicable_batch_targets",
            "phase_id": str(item.phase_id or ""),
            "tool_name": str(item.tool_name or ""),
            "target": "__batch__",
            "validated_at": at,
            "batch_targets": [],
            "skipped_batch_targets": skipped_targets,
            "target_decisions": decisions[:50],
        }
    return {
        "applicable": True,
        "score": round(len(kept) / max(1, len(targets)), 4),
        "reason": "applicable_batch_targets",
        "phase_id": str(item.phase_id or ""),
        "tool_name": str(item.tool_name or ""),
        "target": "__batch__",
        "validated_at": at,
        "batch_targets": kept,
        "skipped_batch_targets": skipped_targets[:100],
        "target_decisions": decisions[:50],
    }


def requeue_evidence_ready_work_items(db: Session, job: ScanJob) -> int:
    """Requeue tools skipped by stale applicability context once prerequisites exist."""
    job_status = str(getattr(job, "status", "") or "").lower()
    if job_status not in {"running", "completed_with_gaps", "blocked"}:
        return 0
    state = dict(job.state_data or {})
    now = datetime.now()
    candidates = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            or_(
                and_(
                    ScanWorkItem.status == "skipped",
                    or_(
                        ScanWorkItem.last_error.like("skipped:applicability:required_evidence_absent:%"),
                        ScanWorkItem.last_error.like("skipped:applicability:required_technology_absent:%"),
                        ScanWorkItem.last_error.like("skipped:applicability:no_http_surface:%"),
                    ),
                ),
                and_(
                    ScanWorkItem.status == "blocked",
                    ScanWorkItem.last_error.like("required_evidence_absent:%"),
                ),
            ),
        )
        .all()
    )
    requeued = 0
    requeued_ids: list[int] = []
    for item in candidates:
        meta = dict(item.item_metadata or {})
        wire_id = meta.get("validation_wire_id")
        if wire_id:
            from app.models.models import ValidationWire
            from app.services.validation_execution_context import resolve_validation_execution_context

            wire = db.query(ValidationWire).filter(ValidationWire.id == int(wire_id)).first()
            resolution = resolve_validation_execution_context(db, item, wire=wire)
            meta["validation_resolution"] = resolution
            item.item_metadata = meta
            if resolution.get("status") != "resolved":
                item.updated_at = now
                continue
            meta["execution_target"] = resolution["execution_target"]
            meta["target_parameter"] = resolution.get("parameter_ref") or meta.get("target_parameter")
            decision = {"applicable": True, "reason": "validation_context_resolved", "resolution": resolution}
        else:
            decision = work_item_applicability_decision(item, state, at="requeue")
        if (
            decision.get("applicable")
            and str(item.tool_name or "").lower() == "sqlmap"
            and str(item.last_error or "").endswith("required_evidence_absent:post_body")
        ):
            from app.services.sqlmap_request import resolve_sqlmap_request

            metadata = dict(item.item_metadata or {})
            request = resolve_sqlmap_request(
                db, item.scan_job_id,
                str(metadata.get("execution_target") or item.target),
                str(getattr(item, "profile", "") or ""),
                dict(metadata.get("env") or {}),
            )
            if request["reason"]:
                decision = {**decision, "applicable": False, "reason": request["reason"]}
        if not decision.get("applicable"):
            meta = dict(item.item_metadata or {})
            meta["applicability_requeue"] = decision
            item.item_metadata = meta
            item.updated_at = now
            continue
        fingerprint_payload = {
            "reason": decision.get("reason"),
            "evidence": decision.get("evidence"),
            "context": decision.get("context"),
            "resolution": decision.get("resolution"),
        }
        requeue_fingerprint = hashlib.sha256(json.dumps(fingerprint_payload, sort_keys=True, default=str).encode()).hexdigest()
        if meta.get("evidence_requeue_fingerprint") == requeue_fingerprint:
            item.updated_at = now
            continue
        meta["applicability_requeue"] = decision
        meta["requeued_after_evidence"] = True
        meta["requeued_after_evidence_at"] = now.isoformat()
        meta["evidence_requeue_fingerprint"] = requeue_fingerprint
        item.status = "queued"
        item.attempts = 0
        item.lease_until = None
        item.finished_at = None
        item.last_error = None
        item.result = {
            "status": "requeued",
            "reason": "applicability_prerequisite_now_present",
            "applicability": decision,
            "requeued_at": now.isoformat(),
        }
        item.item_metadata = meta
        item.updated_at = now
        requeued += 1
        requeued_ids.append(int(item.id))
    if requeued:
        clear_work_item_execute_locks(requeued_ids)
        evidence_requeues = list(state.get("evidence_requeues") or [])
        evidence_requeues.append({
            "count": requeued,
            "at": now.isoformat(),
        })
        state["evidence_requeues"] = evidence_requeues[-20:]
        if str(getattr(job, "status", "") or "").lower() in EVIDENCE_REQUEUE_REOPEN_STATUSES:
            job.status = "running"
            job.current_step = "P21 Quality Gate - retomando validacoes por nova evidencia"
            if int(getattr(job, "mission_progress", 0) or 0) >= 100:
                job.mission_progress = 99
            state["quality_gate_active"] = True
            state["quality_gate_reopened_after_evidence_at"] = now.isoformat()
            state["quality_gate_reopened_after_evidence_items"] = requeued
            broken_glass = dict(state.get("broken_glass") or {})
            if broken_glass.get("status") == "required":
                broken_glass.update({"status": "recovered", "recovered_at": now.isoformat(), "reason": "evidence_context_resolved"})
                state["broken_glass"] = broken_glass
        job.state_data = state
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="INFO",
            message=f"evidence_ready_requeue scan={job.id} requeued={requeued}",
        ))
    return requeued


def finalize_superseded_work_items(db: Session, scan_id: int) -> int:
    rows = db.query(ScanWorkItem).filter(
        ScanWorkItem.scan_job_id == scan_id,
        ScanWorkItem.status == "blocked",
        ScanWorkItem.last_error.like("superseded_by_replan:%"),
    ).all()
    now = datetime.now()
    for item in rows:
        item.status = "skipped"
        item.lease_until = None
        item.finished_at = item.finished_at or now
        item.updated_at = now
        item.result = {**dict(item.result or {}), "status": "superseded"}
    return len(rows)


# Crawler/spider AND content-discovery tools whose kali-runner profiles inject
# auth headers (see kali-runner/runner.py:_inject_auth_headers H_SYNTAX /
# HAKRAWLER_SYNTAX) — the tools where re-running with a newly captured
# identity can surface endpoints/content that were unreachable pre-auth.
# Deliberately excludes gau/waybackurls: those query external archives
# (web.archive.org, CommonCrawl), not the live target, so a captured session
# has nothing to add for them.
_AUTHENTICATED_DISCOVERY_TOOLS = {
    # Live crawlers / spiders.
    "katana", "katana-js", "gospider", "hakrawler", "chromium-capture",
    # Content, file and API-route fuzzing.
    "dirsearch", "dirsearch-api", "dirsearch-api-post",
    "ffuf", "ffuf-content", "ffuf-files", "feroxbuster",
    # Parameter / value / observed-form fuzzing. Applicability is still checked
    # by the dispatcher, so ffuf-values/ffuf-post only run with real evidence.
    "arjun", "ffuf-params", "ffuf-values", "ffuf-post", "wfuzz",
    # Protected bundle analysis is part of internal endpoint discovery.
    "linkfinder", "nuclei-js-secrets", "nuclei-js-analysis",
}

_AUTHENTICATED_DEEP_TEST_TOOLS = {
    # Broad authenticated dynamic analysis.  These do not require a prior
    # positive Nuclei signal; dispatch-time evidence/applicability still decides
    # whether each target is safe and useful.
    "wapiti", "nikto", "nuclei", "bl-test", "curl",
    # Evidence-gated active checks.  They are selected only when crawler/spider
    # state has already produced concrete parameters/endpoints for the target.
    "sqlmap", "dalfox", "nuclei-sqli", "nuclei-xss", "nuclei-ssrf",
    "nuclei-idor", "nuclei-redirect", "nuclei-auth-bypass", "nuclei-jwt",
    "nuclei-csrf", "nuclei-cors", "nuclei-race", "nuclei-lfi",
    "nuclei-ssti", "nuclei-rce", "nuclei-exposure", "nuclei-file-upload",
    "nuclei-swagger", "nuclei-graphql", "jwt_tool",
    # Parameter/fuzzer tools that are also useful after authentication.
    "arjun", "ffuf", "ffuf-params", "wfuzz",
}


def _authenticated_tools_for_phase(phase_id: str, target: str, state: dict[str, Any]) -> list[str]:
    tools = [
        tool
        for tool in _phase_tools(phase_id)
        if tool in _AUTHENTICATED_DISCOVERY_TOOLS or tool in _AUTHENTICATED_DEEP_TEST_TOOLS
    ]
    if phase_id == "P08":
        tools = list(dict.fromkeys(tools + ["linkfinder", "nuclei-js-analysis", "nuclei-js-secrets"]))
    if phase_id == "P13":
        tools = list(dict.fromkeys(["bl-test"] + tools))
    if phase_id in {"P17", "P19", "P20"}:
        tools = list(dict.fromkeys(["nuclei"] + tools))

    selected: list[str] = []
    for tool in tools:
        decision = _tool_applicability_decision(phase_id, tool, target, state, at="enqueue")
        if decision.get("applicable"):
            selected.append(tool)
    return list(dict.fromkeys(selected))


def requeue_authenticated_crawl_items(db: Session, job: ScanJob, identity_key: str) -> int:
    """Create independent G1 crawler/spider/fuzzing items.

    Despite the legacy function name, G0 rows are never requeued or overwritten.
    G1 is seeded from every planned G0 discovery item regardless of its current
    status, removing the capture-time race between queued/running/completed rows.
    """
    from app.services.execution_context_service import get_context

    now = datetime.now()
    internal = get_context(db, job.id, "internal")
    if internal is None or str(internal.status or "") not in {"running", "pending"}:
        return 0
    candidates = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.execution_context == "external",
            ScanWorkItem.tool_name.in_(_AUTHENTICATED_DISCOVERY_TOOLS),
        )
        .order_by(ScanWorkItem.id.asc())
        .all()
    )
    created = 0
    for source_item in candidates:
        existing = (
            db.query(ScanWorkItem)
            .filter(
                ScanWorkItem.scan_job_id == job.id,
                ScanWorkItem.execution_context == "internal",
                ScanWorkItem.phase_id == source_item.phase_id,
                ScanWorkItem.tool_name == source_item.tool_name,
                ScanWorkItem.target == source_item.target,
            )
            .first()
        )
        if existing:
            # A recaptured G1 session re-runs the discovery matrix under the new
            # session revision while retaining the previous result in metadata.
            if int(existing.auth_session_revision or 0) < int(internal.session_revision or 0):
                meta = dict(existing.item_metadata or {})
                history = list(meta.get("session_revision_results") or [])
                if existing.result:
                    history.append({
                        "session_revision": int(existing.auth_session_revision or 0),
                        "result": existing.result,
                        "finished_at": existing.finished_at.isoformat() if existing.finished_at else None,
                    })
                meta["session_revision_results"] = history[-5:]
                meta["identity_key"] = identity_key
                meta["execution_context"] = "internal"
                existing.item_metadata = meta
                existing.auth_session_revision = int(internal.session_revision or 1)
                existing.status = "queued"
                existing.attempts = 0
                existing.lease_until = None
                existing.started_at = None
                existing.finished_at = None
                existing.last_error = None
                existing.result = {}
                existing.updated_at = now
                created += 1
            continue
        meta = dict(source_item.item_metadata or {})
        meta.update({
            "source": "authenticated_internal_context",
            "execution_context": "internal",
            "identity_key": identity_key,
            "g0_source_item_id": source_item.id,
            "session_revision": int(internal.session_revision or 1),
            "queue_ready_at": now.isoformat(),
        })
        db.add(build_scan_work_item(
            scan_job_id=job.id,
            execution_context="internal",
            auth_session_revision=int(internal.session_revision or 1),
            phase_id=source_item.phase_id,
            target=source_item.target,
            tool_name=source_item.tool_name,
            profile=source_item.profile,
            resource_class=source_item.resource_class,
            priority=max(1, int(source_item.priority or 100) - 5),
            status="queued",
            attempts=0,
            max_attempts=source_item.max_attempts,
            item_metadata=meta,
            created_at=now,
            updated_at=now,
        ))
        db.flush()
        created += 1
    if created:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="INFO",
            message=(
                f"internal_discovery_seed scan={job.id} identity={identity_key} "
                f"session_revision={internal.session_revision} created_or_requeued={created}"
            ),
        ))
    return created


def seed_internal_first_work_items(db: Session, job: ScanJob, identity_key: str) -> int:
    """Seed the first G1 wave without requiring pre-existing G0 rows.

    The normal authenticated path clones planned G0 crawler/fuzzer items.  In
    the "internal_then_external" execution plan G0 is deliberately held until
    G1 drains, so there are no external rows to clone yet.  This function seeds
    a conservative authenticated discovery/analysis matrix directly from the
    scan's initial target set.
    """
    from app.services.execution_context_service import get_context

    internal = get_context(db, job.id, "internal")
    if internal is None or str(internal.status or "") not in {"running", "pending"}:
        return 0

    state = dict(job.state_data or {})
    targets = [
        str(t).strip()
        for t in (state.get("provided_targets") or [])
        if str(t or "").strip()
    ]
    if not targets:
        raw = str(job.target_query or "").replace(",", ";").replace("\n", ";")
        targets = [t.strip() for t in raw.split(";") if t.strip()]
    clean_targets, skipped_targets = filter_targets_to_authorized_scope(targets, authorized_scope_for_scan(db, job.id))
    now = datetime.now()
    created = 0
    phases = [
        "P03", "P04", "P05", "P08", "P09",
        "P10", "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P19", "P20",
    ]
    for target in clean_targets:
        for phase_id in phases:
            tools = _authenticated_tools_for_phase(phase_id, target, state)
            for tool in tools:
                exists = db.query(ScanWorkItem.id).filter(
                    ScanWorkItem.scan_job_id == job.id,
                    ScanWorkItem.execution_context == "internal",
                    ScanWorkItem.phase_id == phase_id,
                    ScanWorkItem.tool_name == tool[:120],
                    ScanWorkItem.target == target[:500],
                ).first()
                if exists:
                    continue
                rc = resource_class_for_tool(tool)
                metadata = apply_phase_tool_metadata({
                    "source": "internal_first_plan",
                    "execution_context": "internal",
                    "identity_key": identity_key,
                    "session_revision": int(internal.session_revision or 1),
                    "queue_ready_at": now.isoformat(),
                    "internal_first": True,
                }, phase_id, tool, source="internal_first_plan")
                db.add(build_scan_work_item(
                    scan_job_id=job.id,
                    execution_context="internal",
                    auth_session_revision=int(internal.session_revision or 1),
                    phase_id=phase_id,
                    target=target[:500],
                    tool_name=tool[:120],
                    profile=_tool_profile(tool)[:120],
                    resource_class=rc,
                    priority=max(1, PHASE_PRIORITY.get(phase_id, 100) - 8),
                    status="queued",
                    max_attempts=2,
                    item_metadata=metadata,
                    created_at=now,
                    updated_at=now,
                ))
                db.flush()
                created += 1
    if created or skipped_targets:
        event = {
            "identity_key": identity_key,
            "session_revision": int(internal.session_revision or 1),
            "targets": clean_targets[:50],
            "skipped_targets": skipped_targets[:50],
            "created": created,
            "at": now.isoformat(),
        }
        state["internal_first_seed"] = event
        state["execution_plan_stage"] = "internal_running" if created else "internal_seed_empty"
        job.state_data = state
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="INFO",
            message=(
                f"internal_first_seed scan={job.id} identity={identity_key} "
                f"session_revision={internal.session_revision} created={created} skipped={len(skipped_targets)}"
            ),
        ))
    return created


def _candidate_internal_deep_targets(db: Session, job: ScanJob, *, limit: int = 40) -> list[str]:
    state = dict(job.state_data or {})
    raw: list[str] = []

    def _add(value: Any) -> None:
        if value in (None, "", [], {}, ()):
            return
        if isinstance(value, dict):
            for key in ("url", "endpoint", "target", "base_url", "page", "action"):
                if value.get(key):
                    _add(value.get(key))
                    return
            return
        if isinstance(value, (list, tuple, set)):
            for item in value:
                _add(item)
            return
        text_value = str(value).strip()
        if text_value:
            raw.append(text_value)

    for key in (
        "endpoint_test_targets",
        "internal_discovered_endpoints",
        "discovered_endpoints",
        "crawled_endpoints",
        "discovered_parameterized_urls",
    ):
        _add(state.get(key))
    _add(state.get("provided_targets"))
    _add(getattr(job, "target_query", "") or state.get("target_query"))

    try:
        from app.models.models import OffensiveEndpoint

        rows = (
            db.query(OffensiveEndpoint)
            .filter(OffensiveEndpoint.scan_job_id == job.id)
            .order_by(OffensiveEndpoint.last_seen.desc().nullslast())
            .limit(500)
            .all()
        )
        for row in rows:
            _add(getattr(row, "normalized_url", None) or getattr(row, "url", None))
    except Exception:
        pass

    clean, _ = filter_targets_to_authorized_scope(raw, authorized_scope_for_scan(db, job.id))
    seen: set[str] = set()
    out: list[str] = []
    for target in clean:
        normalized = str(target or "").strip()
        if not normalized or normalized in seen:
            continue
        parsed_type = _target_type(normalized)
        if parsed_type not in {"url", "api_endpoint", "parameterized_endpoint", "domain", "subdomain"}:
            continue
        if not _looks_like_actionable_deep_endpoint(normalized):
            continue
        seen.add(normalized)
        out.append(normalized)
        if len(out) >= limit:
            break
    return out


def _looks_like_actionable_deep_endpoint(target: str) -> bool:
    """Reject JS/CSS/MIME/font artifacts before seeding active deep tests."""
    try:
        from app.services.offensive_inventory_service import is_actionable_endpoint_url

        return is_actionable_endpoint_url(target)
    except Exception:
        return bool(str(target or "").strip())


def repair_authenticated_deep_test_work_items(db: Session, job: ScanJob, identity_key: str | None = None) -> dict[str, int]:
    """Idempotently seed missing G1 deep-test rows after authenticated discovery.

    This is the safety net for scans already past P08/P09: crawlers may have
    discovered internal endpoints after the original internal-first seed, so
    P10/P11/P12/P13 must be materialized from the observed G1 surface, not only
    from the initial root target.
    """
    from app.services.execution_context_service import get_context

    internal = get_context(db, job.id, "internal")
    if internal is None or str(internal.status or "") not in {"running", "pending"}:
        return {"created": 0, "targets": 0, "phases": 0}

    state = dict(job.state_data or {})
    now = datetime.now()
    revision = int(getattr(internal, "session_revision", 0) or 1)
    identity = str(identity_key or getattr(internal, "identity_key", "") or "")
    targets = _candidate_internal_deep_targets(db, job)
    phases = ["P10", "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P19", "P20"]
    created = 0
    for target in targets:
        for phase_id in phases:
            for tool in _authenticated_tools_for_phase(phase_id, target, state):
                exists = db.query(ScanWorkItem.id).filter(
                    ScanWorkItem.scan_job_id == job.id,
                    ScanWorkItem.execution_context == "internal",
                    ScanWorkItem.phase_id == phase_id,
                    ScanWorkItem.tool_name == tool[:120],
                    ScanWorkItem.target == target[:500],
                ).first()
                if exists:
                    continue
                rc = resource_class_for_tool(tool)
                metadata = apply_phase_tool_metadata({
                    "source": "authenticated_deep_repair",
                    "execution_context": "internal",
                    "identity_key": identity,
                    "session_revision": revision,
                    "queue_ready_at": now.isoformat(),
                    "repair_reason": "p09_completed_with_authenticated_surface",
                    "applicability": _tool_applicability_decision(phase_id, tool, target, state, at="enqueue"),
                }, phase_id, tool, source="authenticated_deep_repair")
                db.add(build_scan_work_item(
                    scan_job_id=job.id,
                    execution_context="internal",
                    auth_session_revision=revision,
                    phase_id=phase_id,
                    target=target[:500],
                    tool_name=tool[:120],
                    profile=_tool_profile(tool)[:120],
                    resource_class=rc,
                    priority=max(1, PHASE_PRIORITY.get(phase_id, 100) - 6),
                    status="queued",
                    max_attempts=2,
                    item_metadata=metadata,
                    created_at=now,
                    updated_at=now,
                ))
                db.flush()
                created += 1
    if created:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="INFO",
            message=(
                f"authenticated_deep_repair scan={job.id} identity={identity} "
                f"session_revision={revision} targets={len(targets)} created={created}"
            ),
        ))
        state["authenticated_deep_repair"] = {
            "identity_key": identity,
            "session_revision": revision,
            "targets": targets[:50],
            "created": created,
            "at": now.isoformat(),
        }
        job.state_data = state
    return {"created": created, "targets": len(targets), "phases": len(phases)}


def _eligible_phases_for_target(target: str, state: dict[str, Any]) -> list[str]:
    preflight = ((state.get("preflight") or {}).get("targets") or {}).get(target) or {}
    has_http = bool(preflight.get("http"))
    status = str(preflight.get("status") or "").lower()
    if status in {"invalid", "dns_dead", "dead", "unresolved", "no_tcp"}:
        return []
    if status in {"no_http_response", "runner_connectivity_blocked"}:
        # DNS/P02/P06 finished and the authoritative HTTP probe found no web
        # response (or the runner could not reach the target). Preserve passive
        # credential/OSINT only for the original scan target; do not seed
        # per-subdomain P18 or web testing without HTTP-live evidence.
        phases = ["P18"] if _is_primary_scan_target(target, state) else []
        # P06 is an HTTP observation, not a substitute for P02. Preserve the
        # port qualification task when the batch scanner was partial.
        if not preflight.get("p02_complete"):
            phases.insert(0, "P02")
        if not preflight.get("p06_complete"):
            phases.insert(1 if "P02" in phases else 0, "P06")
        return phases
    # When preflight is not yet computed (empty dict), the target came through P01
    # live-target refinement — assume HTTP is available. The "no http" branch must
    # only fire when preflight was explicitly computed and HTTP was not found.
    # Without this guard, batch phases (P02/P06) run but don't write preflight,
    # so enqueue_scan_work_items seeds only P02/P06/P07/P18 and all web phases
    # (P03 ffuf, P04 arjun, P08 katana, P09-P20 vuln) are silently skipped.
    preflight_known = bool(status)
    if preflight_known and not has_http:
        phases = ["P02", "P06"]
        if _is_primary_scan_target(target, state):
            phases.append("P18")
        if preflight.get("p02_complete"):
            phases.remove("P02")
        if preflight.get("p06_complete"):
            phases.remove("P06")
        return phases
    # Full web pentest phases — P08 (katana JS analysis) included alongside
    # the existing web phases so JS endpoints are always crawled.
    phases = [
        "P02", "P06", "P07", "P08",
        "P03", "P04", "P05", "P16",
        "P09", "P15", "P18",
        "P10", "P11", "P12", "P13",
        "P14", "P17", "P19", "P20",
    ]
    if preflight.get("p02_complete"):
        phases.remove("P02")
    if preflight.get("p06_complete"):
        phases.remove("P06")
    return phases


# ── T4: Batch-capable tools — run once for ALL targets instead of N serial jobs ─
# Tools that support -l / --input-file / stdin list mode get ONE work item with
# target="__batch__" and item_metadata["batch_targets"]=[...].
# The MCP server writes a targets file and passes it to the tool natively.
#
# Nuclei: -l targets.txt  → 1 item replaces 50; runs templates against ALL targets in one process
# naabu:  -iL targets.txt → 1 port-scan job for all hosts
# httpx:  -l targets.txt  → 1 probe for all hosts
# whatweb: --input-file   → 1 fingerprint job for all hosts
# All nuclei-* variants share the same nuclei binary → all batch equally well
# ── Phase dependency gates — fases que devem aguardar prerequisito ────────────
# Fases criadas como status='blocked'; são desbloqueadas (→ 'queued') quando o
# prerequisito completa para aquele target via unblock_phase_items().
#
# Diagrama de dependência:
#   P02 (port scan)       → criada como queued — ponto de partida
#   P18 (credencial/segredo passivo) → blocked; desbloqueada após P02 cobrir o alvo
#                            (não depende de HTTP, mas não compete com o gate P02)
#   P06                   → blocked; desbloqueada quando P02 cobre o alvo
#   P03-P05/P07-P09/P15/P16 → blocked; desbloqueadas quando P06 confirma HTTP
#   P10-P14, P17, P19-P20 → blocked; desbloqueadas pós-triage de P09
#
PHASE_GATE: dict[str, str | None] = {
    "P02": None,   # queued imediatamente
    "P18": "P02",  # OSINT/segredo passivo; aguarda DNS/porta mínimo, não HTTP
    "P06": "P02",  # fingerprint depende de port scan
    "P15": "P06",  # file/nuclei web checks require HTTP-live evidence
    "P03": "P06",  # testes web dependem de HTTP confirmado por alvo
    "P04": "P06",
    "P05": "P06",
    "P07": "P06",
    "P08": "P06",  # JS crawl depende de fingerprint HTTP
    "P09": "P06",  # nuclei depende de saber o serviço
    "P16": "P06",
    "P10": "P09",  # injeção ativa só após nuclei
    "P11": "P09",
    "P12": "P09",
    "P13": "P09",
    "P14": "P09",
    "P17": "P09",
    "P19": "P09",
    "P20": "P09",
}

# Fases-GATE: as fases das quais OUTRAS dependem (valores do PHASE_GATE).
# Enquanto uma fase-gate tem itens pendentes, todas as fases que esperam por ela
# ficam 'blocked'. Por isso o dispatcher prioriza drenar fases-gate primeiro
# (ver claim_work_items) — senão uma fase-gate pode ser estarvada por uma fase
# não-gate de prioridade melhor que compete pela mesma capacidade, deixando a
# exploração bloqueada para sempre (vira "scan de vuln", não pentest).
_GATE_TARGET_PHASES: frozenset[str] = frozenset(g for g in PHASE_GATE.values() if g)

# Fases que RECEBEM items como 'blocked' (aguardam gate)
_BLOCKED_AT_CREATE: frozenset[str] = frozenset(
    ph for ph, gate in PHASE_GATE.items() if gate is not None
)
# Invariant: phases with gate=None must NOT be in _BLOCKED_AT_CREATE.
# P02 starts immediately — never created as 'blocked'.
# Violation would cause items to stall indefinitely (no gate fires to unblock them).
assert "P02" not in _BLOCKED_AT_CREATE, "P02 has gate=None but is in _BLOCKED_AT_CREATE"
assert "P18" in _BLOCKED_AT_CREATE, "P18 must wait for P02 qualification before dispatch"

# Mapa inverso: qual fase ao completar deve desbloquear quais fases?
_GATE_UNLOCKS: dict[str, list[str]] = {}
for _ph, _gate in PHASE_GATE.items():
    if _gate:
        _GATE_UNLOCKS.setdefault(_gate, []).append(_ph)


def _target_variants_for_match(target: str) -> list[str]:
    """Variantes equivalentes do alvo para casamento de work items.

    Produtores diferentes semeiam o mesmo alvo com e sem scheme
    ('juiceshop.easm.local:3000' vs 'http://juiceshop.easm.local:3000'); o
    match exato do gate perdia o desbloqueio (scan #24: 25 itens P10-P20
    presos com o alvo já qualificado pelo gate P09).
    """
    t = str(target or "").strip()
    if not t or t.startswith("__batch__"):
        return [t] if t else []
    variants = {t, t.rstrip("/")}
    if "://" in t:
        scheme, rest = t.split("://", 1)
        rest = rest.rstrip("/")
        other = "https" if scheme.lower() == "http" else "http"
        variants.update({rest, f"{other}://{rest}", f"{scheme}://{rest}"})
    else:
        variants.update({f"http://{t}", f"https://{t}"})
    return sorted(v for v in variants if v)


def unblock_phase_items(
    db: Session,
    scan_id: int,
    targets: list[str],
    gate_phase: str,
    *,
    phases: list[str] | None = None,
) -> int:
    """
    Desbloqueia items de fases que dependem de gate_phase para os targets dados.
    Ex: gate_phase='P02' → desbloqueia P06 para esses targets.
    Ex: gate_phase='P06' → desbloqueia P03/P04/P05/P07/P08/P09/P15/P16 para targets HTTP-live.
    Retorna quantos items foram desbloqueados.

    `phases`: subset override of the phases that depend on gate_phase — lets a
    caller unblock only some dependents (e.g. gate_reconciler narrowing P10/
    P12/P13 by triage while unblocking P11/P14/P17/P19/P20 unconditionally for
    the same gate) instead of always unlocking every _GATE_UNLOCKS entry.
    """
    phases_to_unlock = phases if phases is not None else _GATE_UNLOCKS.get(gate_phase, [])
    if not phases_to_unlock or not targets:
        return 0

    now = datetime.now()
    match_targets = sorted({v for t in targets for v in _target_variants_for_match(t)})
    # Inclui batch items cujos batch_targets intersectam com os targets dados
    # Para batch: target='__batch__', batch_targets em item_metadata
    rows = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.phase_id.in_(phases_to_unlock),
            ScanWorkItem.status == "blocked",
            or_(
                ScanWorkItem.target.in_(match_targets),
                ScanWorkItem.target.like("__batch__%"),
            ),
        )
        .all()
    )
    for item in rows:
        metadata = dict(item.item_metadata or {})
        metadata["queue_ready_at"] = now.isoformat()
        metadata["unblocked_by_gate"] = gate_phase
        item.item_metadata = metadata
        item.status = "queued"
        item.last_error = None
        item.updated_at = now
        db.add(item)
    if rows:
        db.flush()
    return len(rows)


# Every entry here MUST have a real kali-runner profile with
# `target_type: targets_file` (cmd uses {target_file}, not {host}/{url}/
# {host_ip}) — verified against kali-runner/profiles/*.yaml on 2026-07-13.
# The previous version of this set assumed "nuclei -l" batch support for
# every nuclei-* variant and every crawler/fingerprint tool by comment
# ("all use nuclei -l under the hood") without checking the actual profile
# YAML. None of those had a _batch profile: the default profile's {host}/
# {url} placeholder got resolved from the literal string "__batch__" (the
# batch-item sentinel target), so every one of those tools silently scanned
# the hostname "__batch__" instead of the real targets — often "succeeding"
# with zero evidence rather than failing loudly. Only add a tool here after
# confirming a matching `<profile>_batch` (or equivalent) profile exists.
BATCH_CAPABLE_TOOLS: frozenset[str] = frozenset({
    "naabu", "nmap", "nmap-vulscan", "httpx", "dnsx", "subjack", "nuclei", "nuclei-cves",
    "katana", "nikto",
})

# tool_name -> the batch-capable profile id to use instead of _tool_profile()'s
# single-target default when building a "__batch__" work item.
BATCH_PROFILE_OVERRIDE: dict[str, str] = {
    "naabu": "naabu_top1000_batch",
    "nmap": "nmap_service_detect_batch",
    "nmap-vulscan": "nmap_vuln_scripts_batch",
    "httpx": "httpx_probe_batch",
    "dnsx": "dnsx_resolve_batch",
    "subjack": "domain_takeover_batch",
    "nuclei": "nuclei_cves_batch",
    "nuclei-cves": "nuclei_cves_batch",
    "katana": "katana_crawl_batch",
    "nikto": "nikto_basic_batch",
}


def _batch_tool_profile(tool_name: str) -> str:
    tool = str(tool_name or "").strip().lower()
    if tool.startswith("nuclei-cve-"):
        return "nuclei_cves_batch"
    return BATCH_PROFILE_OVERRIDE.get(tool_name) or _tool_profile(tool_name)


def enqueue_httpx_scope_candidates(
    db: Session,
    job: ScanJob,
    candidates: list[str],
    *,
    source: str,
    max_hosts: int = 100,
) -> dict[str, Any]:
    """Send newly observed hosts through HTTPX before test-list promotion.

    Discovery output is only a candidate. HTTPX confirms the reachable host;
    its post-filtered result is the sole input allowed to promote that host to
    the broader test matrix. External hosts fail closed here as well.
    """
    authorized_scope = authorized_scope_for_scan(db, job.id)
    allowed_hosts: set[str] = set()
    rejected_hosts: set[str] = set()
    for candidate in candidates:
        host = _scope_host_from_target(candidate)
        if not host:
            continue
        if not is_host_in_scope(host, authorized_scope):
            rejected_hosts.add(host)
            continue
        allowed_hosts.add(host)

    created = 0
    existing = 0
    for host in sorted(allowed_hosts)[:max_hosts]:
        duplicate = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.tool_name == "httpx",
            ScanWorkItem.target == host,
        ).first()
        if duplicate:
            existing += 1
            continue
        db.add(build_scan_work_item(
            scan_job_id=job.id,
            phase_id="P05",
            target=host,
            tool_name="httpx",
            profile="httpx_probe",
            resource_class="light",
            priority=20,
            status="queued",
            max_attempts=2,
            item_metadata={
                "source": source,
                "promotion_pending": True,
                "authorized_scope": authorized_scope,
            },
            created_at=datetime.now(),
            updated_at=datetime.now(),
        ))
        db.flush()
        created += 1
    return {
        "created": created,
        "existing": existing,
        "rejected": len(rejected_hosts),
        "rejected_hosts": sorted(rejected_hosts),
        "candidate_hosts": sorted(allowed_hosts)[:max_hosts],
    }


def enqueue_p06_discovered_port_origins(
    db: Session,
    job: ScanJob,
    targets: list[str],
) -> dict[str, Any]:
    """Probe HTTP on every P02-observed TCP port, not only implicit 80/443.

    The batch host probe remains the cheap baseline.  This follow-up materializes
    explicit origins for non-standard services so admin consoles and APIs on
    3000/8000/8080/8443/etc. enter the same P06 qualification path.
    """
    profiles = dict(((job.state_data or {}).get("preflight") or {}).get("targets") or {})
    state = dict(job.state_data or {})
    preflight = dict(state.get("preflight") or {})
    tls_ports = {443, 4443, 7443, 8443, 9443, 10443}
    default_ports = {80, 443}
    created = 0
    existing = 0
    origins: list[str] = []
    now = datetime.now()
    for target in targets:
        host = _target_host(target)
        if not host:
            continue
        profile = dict(profiles.get(target) or profiles.get(host) or {})
        for port in _extract_ports(profile.get("open_ports")):
            if port in default_ports:
                continue
            scheme = "https" if port in tls_ports else "http"
            origin = f"{scheme}://{host}:{port}"
            duplicate = db.query(ScanWorkItem.id).filter(
                ScanWorkItem.scan_job_id == job.id,
                ScanWorkItem.phase_id == "P06",
                ScanWorkItem.tool_name == "httpx",
                ScanWorkItem.target == origin,
            ).first()
            if duplicate:
                existing += 1
                continue
            metadata = apply_phase_tool_metadata(
                {
                    "source": "p02_open_port_origin",
                    "parent_target": target,
                    "observed_port": port,
                    "observed_scheme": scheme,
                    "queue_ready_at": now.isoformat(),
                },
                "P06",
                "httpx",
                source="p02_open_port_origin",
            )
            db.add(build_scan_work_item(
                scan_job_id=job.id,
                phase_id="P06",
                target=origin,
                tool_name="httpx",
                profile="httpx_probe",
                resource_class="light",
                priority=PHASE_PRIORITY["P06"],
                status="queued",
                max_attempts=2,
                item_metadata=metadata,
                created_at=now,
                updated_at=now,
            ))
            parent_profile = dict(profile)
            parent_profile.update({
                "target": origin,
                "host": host,
                "parent_target": target,
                "open_ports": [port],
                "p02_complete": True,
                "p02_input_covered": True,
                "status": "tcp_live",
                "reason": f"P02 observou serviço TCP em {port}; aguardando qualificação HTTP da origem",
            })
            profiles[origin] = parent_profile
            origins.append(origin)
            created += 1
    if created:
        preflight["targets"] = profiles
        state["preflight"] = preflight
        job.state_data = state
        db.flush()
    return {
        "created": created,
        "existing": existing,
        "origins": origins[:100],
    }


def enqueue_scope_safe_redirect_probes(
    db: Session,
    job: ScanJob,
    source_item: ScanWorkItem,
    redirects: list[dict[str, str]],
    *,
    max_redirects: int = 20,
    max_depth: int = 3,
) -> dict[str, int]:
    """Schedule one-hop httpx probes only for redirect destinations in scope.

    Raw tools never follow redirects.  Each response's Location is evaluated
    here and an allowed destination becomes a new, independently scope-checked
    work item.  This preserves useful redirect-chain analysis without allowing
    a redirect to smuggle a third-party request into an authorized scan.
    """
    authorized_scope = authorized_scope_for_scan(db, job.id)
    source_meta = dict(source_item.item_metadata or {})
    depth = int(source_meta.get("redirect_depth") or 0) + 1
    if depth > max_depth:
        return {"created": 0, "existing": 0, "blocked": len(redirects), "depth_limited": len(redirects)}

    created = 0
    existing = 0
    blocked = 0
    seen: set[str] = set()
    for redirect in redirects[:max_redirects]:
        destination = str((redirect or {}).get("destination") or "").strip()
        source = str((redirect or {}).get("source") or "").strip()
        if not destination or destination in seen:
            continue
        seen.add(destination)
        if not is_target_in_authorized_scope(destination, authorized_scope):
            blocked += 1
            continue
        duplicate = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.tool_name == "httpx",
            ScanWorkItem.target == destination[:500],
        ).first()
        if duplicate:
            existing += 1
            continue
        item = build_scan_work_item(
            scan_job_id=job.id,
            phase_id=str(source_item.phase_id or "P07"),
            target=destination[:500],
            tool_name="httpx",
            profile="httpx_probe",
            resource_class="light",
            priority=max(1, int(source_item.priority or 100)),
            status="queued",
            last_error=None,
            max_attempts=2,
            item_metadata={
                "source": "scope_safe_redirect",
                "redirect_source": source,
                "redirect_depth": depth,
                "parent_work_item_id": source_item.id,
                "authorized_scope": authorized_scope,
            },
            created_at=datetime.now(),
            updated_at=datetime.now(),
        )
        db.add(item)
        db.flush()
        created += 1
    return {"created": created, "existing": existing, "blocked": blocked, "depth_limited": 0}


def work_queue_profile_policy(
    state: dict[str, Any] | None,
    *,
    max_optional_per_phase: int | None = None,
) -> dict[str, Any]:
    from app.services.scan_profiles import phases_for_scan_level, scan_profile

    current = dict(state or {})
    scan_level = str(current.get("scan_level") or "full")
    profile = scan_profile(scan_level)
    allowed = phases_for_scan_level(scan_level)
    return {
        "scan_level": profile.get("id"),
        "depth": profile.get("depth"),
        "allowed_phases": set(allowed) if allowed is not None else None,
        "complete_phase_tool_coverage": bool(profile.get("complete_phase_tool_coverage")),
        "optional_override": None,
    }


def enqueue_scan_work_items(
    db: Session,
    job: ScanJob,
    targets: list[str],
    *,
    source: str = "p01",
    max_optional_per_phase: int | None = None,
) -> dict[str, int]:
    state = dict(job.state_data or {})
    try:
        from app.services.execution_context_service import ensure_external_context

        ensure_external_context(db, job)
    except Exception:
        pass
    created = 0
    existing = 0
    skipped = 0
    queue_policy = work_queue_profile_policy(
        state,
        max_optional_per_phase=max_optional_per_phase,
    )
    allowed_phases = queue_policy["allowed_phases"]
    state["execution_plan_contract"] = {
        "version": 2,
        "scan_level": queue_policy.get("scan_level"),
        "depth": queue_policy.get("depth"),
        "complete_phase_tool_coverage": bool(queue_policy.get("complete_phase_tool_coverage")),
        "allowed_phases": sorted(allowed_phases) if allowed_phases else "P01-P22",
        "selection_policy": "required_plus_all_applicable_optional",
        "updated_at": datetime.now().isoformat(),
    }
    state["target_query"] = str(getattr(job, "target_query", "") or state.get("target_query") or "")
    job.state_data = state

    terminal_statuses = {
        "completed",
        "completed_with_gaps",
        "failed",
        "cancelled",
        "canceled",
        "stopped",
    }
    if str(job.status or "").lower() in terminal_statuses:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="ERROR",
            message=(
                f"work_queue_seed_rejected source={source} status={job.status} "
                f"targets={len(targets)} reason=terminal_scan"
            ),
        ))
        db.commit()
        return {
            "created": 0,
            "existing": 0,
            "skipped": len(targets),
            "requeued": 0,
            "rejected_terminal": 1,
        }

    # ── Pass 1: collect per-(phase, tool) target sets for batch collapsing ──────
    # batch_accumulator[(phase_id, tool)] → set of targets eligible for batching
    # single_items: (phase_id, tool, target) for non-batchable tools
    from collections import defaultdict
    batch_accumulator: dict[tuple[str, str], set[str]] = defaultdict(set)
    single_items: list[tuple[str, str, str]] = []
    consultation_by_phase_target: dict[tuple[str, str], list[dict[str, Any]]] = {}
    learning_playbook_cache: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
    module_status = _installed_kali_modules()
    missing_module_tools: dict[str, set[str]] = {}

    authorized_scope = authorized_scope_for_scan(db, job.id)
    clean_targets, out_of_scope_targets = filter_targets_to_authorized_scope(
        [str(t).strip() for t in targets if str(t or "").strip()],
        authorized_scope,
    )
    if out_of_scope_targets:
        skipped += len(out_of_scope_targets)
        scope_events = list(state.get("out_of_scope_targets_skipped") or [])
        scope_events.append({
            "source": source,
            "authorized_scope": authorized_scope,
            "targets": sorted(out_of_scope_targets)[:100],
            "skipped_count": len(out_of_scope_targets),
            "at": datetime.now().isoformat(),
        })
        state["out_of_scope_targets_skipped"] = scope_events[-20:]
        job.state_data = state
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="WARNING",
            message=(
                f"work_queue_scope_filtered source={source} "
                f"authorized_scope={authorized_scope} skipped={len(out_of_scope_targets)}"
            ),
        ))

    for target in clean_targets:
        eligible_phases = _eligible_phases_for_target(target, state)
        if allowed_phases is not None:
            eligible_phases = [
                phase_id for phase_id in eligible_phases
                if phase_id in allowed_phases
            ]
        for phase_id in eligible_phases:
            tools = _phase_tools(phase_id)
            if not tools:
                continue
            required = list((PHASE_CONTRACTS.get(phase_id) or {}).get("required_tools") or [])
            optional = [tool for tool in tools if tool not in set(required)]
            selected = list(dict.fromkeys(required + optional))
            selected, missing_for_modules = _filter_tools_by_kali_modules(selected, module_status)
            for missing_tool in missing_for_modules:
                module_id = _tool_module_id(missing_tool) or "unknown"
                missing_module_tools.setdefault(module_id, set()).add(missing_tool)
            skipped += len(missing_for_modules)
            if not selected:
                continue
            applicability_by_tool = {
                tool: _tool_applicability_decision(phase_id, tool, target, state, at="enqueue")
                for tool in selected
            }
            selected = [
                tool for tool in selected
                if applicability_by_tool.get(tool, {}).get("applicable")
            ]
            skipped += len([d for d in applicability_by_tool.values() if not d.get("applicable")])
            if not selected:
                continue
            learning_key = (phase_id, tuple(selected))
            if learning_key not in learning_playbook_cache:
                try:
                    from app.services.vulnerability_learning_service import build_runtime_learning_playbook
                    learning_playbook_cache[learning_key] = build_runtime_learning_playbook(
                        candidate_tools=selected,
                        phase=phase_id,
                        limit=8,
                        tech_stack=list(state.get("detected_tech_stack") or state.get("technologies") or []),
                    ) or {}
                except Exception:
                    learning_playbook_cache[learning_key] = {}
            consultations = _skill_consultations_for_phase(
                phase_id,
                target,
                selected,
                state=state,
                source=source,
                learning_playbook=learning_playbook_cache.get(learning_key) or {},
            )
            consultation_by_phase_target[(phase_id, target)] = consultations
            for tool in selected:
                if tool in BATCH_CAPABLE_TOOLS:
                    batch_accumulator[(phase_id, tool)].add(target)
                else:
                    single_items.append((phase_id, tool, target))

    _append_skill_consultations_to_state(
        db,
        job,
        [c for items in consultation_by_phase_target.values() for c in items],
    )

    api_created, api_existing, api_skipped = _seed_api_scan_work_item(
        db,
        job,
        state,
        clean_targets,
        authorized_scope,
        source=source,
    )
    created += api_created
    existing += api_existing
    skipped += api_skipped

    api_skill_created, api_skill_existing, api_skill_skipped = _seed_api_top20_skill_work_items(
        db,
        job,
        state,
        clean_targets,
        authorized_scope,
        source=source,
    )
    created += api_skill_created
    existing += api_skill_existing
    skipped += api_skill_skipped

    # ── Pass 2: create / update batch work items ─────────────────────────────
    for (phase_id, tool), tset in batch_accumulator.items():
        if not tset:
            continue
        if len(tset) == 1:
            # execute_scan_work_item only treats an item as batch when
            # len(batch_targets) > 1 (tasks.py) — a "__batch__" item backed
            # by a single target would get the batch profile (needs
            # {target_file}) but no targets list to populate it, producing
            # an empty target file (`-list ''`) that either no-ops silently
            # or errors depending on the tool. Route single-target
            # accumulator entries through the normal per-target path
            # instead, matching what execution actually does.
            single_items.append((phase_id, tool, next(iter(tset))))
            continue
        sorted_targets = sorted(tset)

        # Check for existing batch item
        batch_target_key = _batch_target_key_for_source(source)
        existing_batch = db.query(ScanWorkItem).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.execution_context == "external",
            ScanWorkItem.phase_id == phase_id,
            ScanWorkItem.tool_name == tool[:120],
            ScanWorkItem.target == batch_target_key,
        ).first()

        if existing_batch:
            # If still queued/retry/blocked, merge in any new targets
            if existing_batch.status in ("queued", "retry", "blocked"):
                old_meta = dict(existing_batch.item_metadata or {})
                existing_tgts = set(old_meta.get("batch_targets") or [])
                merged = sorted(existing_tgts | tset)
                skill_ids = _skill_ids_for_phase_tool(phase_id, tool)
                old_meta = apply_phase_tool_metadata(old_meta, phase_id, tool, source=source)
                existing_consultation_ids = {
                    str(x) for x in old_meta.get("skill_consultation_ids") or [] if str(x)
                }
                new_consultation_ids = {
                    str(c.get("consultation_id"))
                    for target in merged
                    for c in consultation_by_phase_target.get((phase_id, target), [])
                    if c.get("skill_id") in skill_ids and c.get("consultation_id")
                }
                old_meta["skill_consultation_ids"] = sorted(existing_consultation_ids | new_consultation_ids)
                old_meta["skill_decision_source"] = "supervisor_skill_contract+accepted_learning"
                old_meta["applicability"] = _tool_applicability_decision(phase_id, tool, "__batch__", state, at="enqueue")
                old_learning_sources = {str(x) for x in old_meta.get("learning_sources") or [] if str(x)}
                new_learning_sources = {
                    str(src.get("id") or src.get("title") or "")
                    for target in merged
                    for c in consultation_by_phase_target.get((phase_id, target), [])
                    if c.get("skill_id") in skill_ids
                    for src in c.get("learning_sources") or []
                    if isinstance(src, dict) and str(src.get("id") or src.get("title") or "")
                }
                old_meta["learning_sources"] = sorted(old_learning_sources | new_learning_sources)[:20]
                merged, skipped_batch_targets = filter_targets_to_authorized_scope(merged, authorized_scope)
                if skipped_batch_targets:
                    old_meta["out_of_scope_targets_skipped"] = sorted(
                        set((old_meta.get("out_of_scope_targets_skipped") or []) + skipped_batch_targets)
                    )
                    skipped += len(skipped_batch_targets)
                if merged != list(existing_tgts):
                    old_meta["batch_targets"] = merged
                    old_meta["batch_count"] = len(merged)
                existing_batch.item_metadata = old_meta
                if existing_batch.status == "blocked" and not existing_batch.last_error:
                    existing_batch.last_error = initial_last_error_for_phase(phase_id)
                existing_batch.updated_at = datetime.now()
                db.flush()
            existing += 1
            continue

        rc = resource_class_for_tool(tool)
        base_priority = PHASE_PRIORITY.get(phase_id, 100) + {"light": 0, "medium": 5, "heavy": 15, "oob": 20}.get(rc, 0)
        # Batch item gets best priority of all targets in the set
        best_boost = min(_high_risk_priority_boost(t) for t in sorted_targets) if sorted_targets else 0

        _batch_status = initial_status_for_target_phase(phase_id, sorted_targets, state)
        _batch_skill_ids = _skill_ids_for_phase_tool(phase_id, tool)
        _batch_consultations = [
            c
            for target in sorted_targets
            for c in consultation_by_phase_target.get((phase_id, target), [])
            if c.get("skill_id") in _batch_skill_ids
        ]
        _batch_consultation_ids = sorted({str(c.get("consultation_id")) for c in _batch_consultations if c.get("consultation_id")})
        _batch_activity_plan = [
            activity
            for consultation in _batch_consultations
            for activity in list(consultation.get("activity_plan") or [])
            if isinstance(activity, dict)
        ]
        _batch_learning_sources = list({
            str(src.get("id") or src.get("title") or "")
            for c in _batch_consultations
            for src in c.get("learning_sources") or []
            if isinstance(src, dict) and str(src.get("id") or src.get("title") or "")
        })[:20]
        _batch_metadata = apply_phase_tool_metadata({
                "source": source,
                "engine": "capacity_work_queue",
                "api_scan_config": dict(state.get("api_scan_config") or {}),
                "skill_ids": _batch_skill_ids,
                "skill_id": (_batch_skill_ids or [""])[0],
                "skill_attribution": "phase_contract_tool_binding",
                "skill_decision_source": "supervisor_skill_contract+accepted_learning",
                "skill_consultation_ids": _batch_consultation_ids,
                "learning_sources": _batch_learning_sources,
                "skill_activity_plan": _batch_activity_plan,
                "skill_activity_execution": {
                    "consulted": bool(_batch_consultations),
                    "selected": bool(_batch_activity_plan),
                    "materialized": bool(_batch_activity_plan),
                    "activity_count": len(_batch_activity_plan),
                    "executed_count": 0,
                    "evidence_complete_count": 0,
                    "validated_count": 0,
                    "blocked_count": 0,
                    "activities": _batch_activity_plan,
                },
                "batch_targets": sorted_targets,
                "batch_count": len(sorted_targets),
                "high_risk": best_boost < 0,
                "applicability": _tool_applicability_decision(phase_id, tool, "__batch__", state, at="enqueue"),
            }, phase_id, tool, source=source)
        if _batch_status == "queued":
            _batch_metadata["queue_ready_at"] = datetime.now().isoformat()
        item = build_scan_work_item(
            scan_job_id=job.id,
            execution_context="external",
            phase_id=phase_id,
            target=batch_target_key,
            tool_name=tool[:120],
            profile=_batch_tool_profile(tool)[:120],
            resource_class=rc,
            priority=max(1, base_priority + best_boost),
            status=_batch_status,
            last_error=None if _batch_status == "queued" else initial_last_error_for_phase(phase_id),
            max_attempts=2,
            item_metadata=_batch_metadata,
            created_at=datetime.now(),
            updated_at=datetime.now(),
        )
        db.add(item)
        try:
            db.flush()
            created += 1
        except Exception:
            db.rollback()
            skipped += 1

    # Timeout is no longer set from the backend — the Kali runner's profile
    # timeout is the authoritative limit for every tool. This avoids the pattern
    # where a low backend-side value (e.g. 300s) kills tools before their own
    # internal completion (nikto, sqlmap, wapiti can run for 30+ minutes).
    def _adaptive_timeout(tool: str, target: str) -> int | None:
        return None  # always defer to kali profile timeout

    # ── Pass 3: create individual items for non-batch tools ───────────────────
    for (phase_id, tool, target) in single_items:
        already = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.execution_context == "external",
            ScanWorkItem.phase_id == phase_id,
            ScanWorkItem.tool_name == tool[:120],
            ScanWorkItem.target == target[:500],
        ).first()
        if already:
            existing += 1
            continue
        rc = resource_class_for_tool(tool)
        base_priority = PHASE_PRIORITY.get(phase_id, 100) + {"light": 0, "medium": 5, "heavy": 15, "oob": 20}.get(rc, 0)
        risk_boost = _high_risk_priority_boost(target)
        _skill_ids = _skill_ids_for_phase_tool(phase_id, tool)
        _consultations = [c for c in consultation_by_phase_target.get((phase_id, target), []) if c.get("skill_id") in _skill_ids]
        _consultation_ids = [str(c.get("consultation_id")) for c in _consultations if c.get("consultation_id")]
        _learning_sources = list({
            str(src.get("id") or src.get("title") or "")
            for c in _consultations
            for src in c.get("learning_sources") or []
            if isinstance(src, dict) and str(src.get("id") or src.get("title") or "")
        })[:20]
        _activity_plan = [
            activity
            for consultation in _consultations
            for activity in list(consultation.get("activity_plan") or [])
            if isinstance(activity, dict)
        ]
        _item_meta: dict[str, Any] = {
            "source": source,
            "engine": "capacity_work_queue",
            "api_scan_config": dict(state.get("api_scan_config") or {}),
            "high_risk": risk_boost < 0,
            "skill_ids": _skill_ids,
            "skill_id": _skill_ids[0] if _skill_ids else "",
            "skill_attribution": "phase_contract_tool_binding",
            "skill_decision_source": "supervisor_skill_contract+accepted_learning",
            "skill_consultation_ids": _consultation_ids,
            "learning_sources": _learning_sources,
            "skill_activity_plan": _activity_plan,
            "skill_activity_execution": {
                "consulted": bool(_consultations),
                "selected": bool(_activity_plan),
                "materialized": bool(_activity_plan),
                "activity_count": len(_activity_plan),
                "executed_count": 0,
                "evidence_complete_count": 0,
                "validated_count": 0,
                "blocked_count": 0,
                "activities": _activity_plan,
            },
            "applicability": _tool_applicability_decision(phase_id, tool, target, state, at="enqueue"),
        }
        _to = _adaptive_timeout(tool, target)
        if _to is not None:
            _item_meta["timeout_override"] = _to
        _single_status = initial_status_for_target_phase(phase_id, [target], state)
        if _single_status == "queued":
            _item_meta["queue_ready_at"] = datetime.now().isoformat()
        item = build_scan_work_item(
            scan_job_id=job.id,
            execution_context="external",
            phase_id=phase_id,
            target=target[:500],
            tool_name=tool[:120],
            profile=_tool_profile(tool)[:120],
            resource_class=rc,
            priority=max(1, base_priority + risk_boost),
            status=_single_status,
            last_error=None if _single_status == "queued" else initial_last_error_for_phase(phase_id),
            max_attempts=2,
            item_metadata=apply_phase_tool_metadata(_item_meta, phase_id, tool, source=source),
            created_at=datetime.now(),
            updated_at=datetime.now(),
        )
        db.add(item)
        try:
            db.flush()
            created += 1
        except Exception:
            db.rollback()
            skipped += 1

    requeued = requeue_evidence_ready_work_items(db, job)

    db.add(ScanLog(
        scan_job_id=job.id,
        source="work-queue",
        level="INFO",
        message=(
            f"work_queue_seed source={source} targets={len(targets)} "
            f"created={created} existing={existing} skipped={skipped} "
            f"requeued_after_evidence={requeued} batch_groups={len(batch_accumulator)}"
        ),
    ))
    if missing_module_tools:
        db.add(ScanLog(
            scan_job_id=job.id,
            source="work-queue",
            level="WARNING",
            message=(
                "work_queue_skipped_uninstalled_modules "
                + json.dumps(
                    {module: sorted(tools) for module, tools in sorted(missing_module_tools.items())},
                    sort_keys=True,
                )
            ),
        ))
    db.commit()
    return {"created": created, "existing": existing, "skipped": skipped, "requeued": requeued}


def work_queue_counts(db: Session, scan_id: int) -> dict[str, int]:
    rows = (
        db.query(ScanWorkItem.status, func.count(ScanWorkItem.id))
        .filter(ScanWorkItem.scan_job_id == scan_id)
        .group_by(ScanWorkItem.status)
        .all()
    )
    return {str(status): int(count) for status, count in rows}


def work_queue_skill_snapshot(db: Session, scan_id: int) -> dict[str, Any]:
    """Aggregate work-item skill/tool coverage without changing execution.

    This is the authoritative runtime view while a scan is running. Phase
    ledgers can be sparse because direct operator phases and queued work items
    are produced by different paths; this snapshot bridges them for supervisor
    and UI reporting.
    """
    items = (
        db.query(ScanWorkItem)
        .filter(ScanWorkItem.scan_job_id == scan_id)
        .all()
    )
    by_phase: dict[str, dict[str, Any]] = {}
    terminal_ok = {"completed", "done", "success"}
    terminal_bad = {"failed", "timeout", "skipped"}
    active = {"queued", "retry", "dispatched", "running", "submitted"}

    for item in items:
        phase_id = str(item.phase_id or "")
        if not phase_id:
            continue
        phase = by_phase.setdefault(phase_id, {
            "phase_id": phase_id,
            "targets": set(),
            "selected_skills": set(),
            "tools_attempted": set(),
            "tools_success": set(),
            "tools_failed": set(),
            "tools_blocked": set(),
            "status_counts": {},
            "skill_coverage": {},
            "gate_reasons": set(),
            "blocked_reasons": set(),
        })
        target = str(item.target or "")
        if target:
            phase["targets"].add(target)
        status = str(item.status or "")
        phase["status_counts"][status] = int(phase["status_counts"].get(status, 0)) + 1
        tool_name = str(item.tool_name or "")
        if tool_name:
            phase["tools_attempted"].add(tool_name)
            if status in terminal_ok:
                phase["tools_success"].add(tool_name)
            elif status in terminal_bad:
                phase["tools_failed"].add(tool_name)
            elif status == "blocked":
                phase["tools_blocked"].add(tool_name)

        meta = dict(item.item_metadata or {})
        skill_ids = [str(s) for s in meta.get("skill_ids") or [] if str(s)]
        if not skill_ids and meta.get("skill_id"):
            skill_ids = [str(meta.get("skill_id"))]
        if not skill_ids:
            skill_ids = _skill_ids_for_phase_tool(phase_id, tool_name)
        gate_reason = str(meta.get("gate_reason") or "")
        blocked_reason = str(item.last_error or meta.get("blocked_reason") or "")
        if gate_reason:
            phase["gate_reasons"].add(gate_reason)
        if blocked_reason:
            phase["blocked_reasons"].add(blocked_reason)
        for skill_id in skill_ids:
            phase["selected_skills"].add(skill_id)
            cov = phase["skill_coverage"].setdefault(skill_id, {
                "status": "queued",
                "tools_required": set(),
                "tools_attempted": set(),
                "tools_success": set(),
                "tools_failed": set(),
                "evidence_ids": [],
                "blocking_reason": None,
            })
            if tool_name:
                cov["tools_attempted"].add(tool_name)
                if status in terminal_ok:
                    cov["tools_success"].add(tool_name)
                elif status in terminal_bad:
                    cov["tools_failed"].add(tool_name)
                elif status == "blocked":
                    cov["blocking_reason"] = blocked_reason or gate_reason or "waiting_for_gate"
            if status in terminal_ok:
                cov["status"] = "completed"
            elif cov["status"] != "completed" and status in terminal_bad:
                cov["status"] = "partial"
            elif cov["status"] not in {"completed", "partial"} and status == "blocked":
                cov["status"] = "gate_blocked" if gate_reason or "waiting_for:" in blocked_reason else "blocked"
            elif cov["status"] not in {"completed", "partial"} and status in active:
                cov["status"] = "executing" if status in {"dispatched", "running", "submitted"} else "queued"

    serialised: dict[str, Any] = {}
    for phase_id, phase in by_phase.items():
        skill_coverage: dict[str, Any] = {}
        for skill_id, cov in phase["skill_coverage"].items():
            skill_coverage[skill_id] = {
                **cov,
                "tools_required": sorted(cov["tools_required"]),
                "tools_attempted": sorted(cov["tools_attempted"]),
                "tools_success": sorted(cov["tools_success"]),
                "tools_failed": sorted(cov["tools_failed"]),
            }
        serialised[phase_id] = {
            "phase_id": phase_id,
            "targets": sorted(phase["targets"]),
            "selected_skills": sorted(phase["selected_skills"]),
            "tools_attempted": sorted(phase["tools_attempted"]),
            "tools_success": sorted(phase["tools_success"]),
            "tools_failed": sorted(phase["tools_failed"]),
            "tools_blocked": sorted(phase["tools_blocked"]),
            "status_counts": dict(sorted(phase["status_counts"].items())),
            "skill_coverage": skill_coverage,
            "gate_reasons": sorted(phase["gate_reasons"]),
            "blocked_reasons": sorted(phase["blocked_reasons"]),
        }
    return serialised


def enrich_phase_ledgers_from_work_items(db: Session, job: ScanJob) -> dict[str, Any]:
    """Persist work-queue-derived skill coverage into ScanJob.state_data."""
    snapshot = work_queue_skill_snapshot(db, int(job.id))
    state = dict(job.state_data or {})
    state["work_queue_skill_coverage"] = snapshot
    ledgers = list(state.get("phase_ledger_v2") or state.get("phase_ledger") or [])
    changed = False
    enriched_ledgers: list[dict[str, Any]] = []
    for ledger in ledgers:
        if not isinstance(ledger, dict):
            enriched_ledgers.append(ledger)
            continue
        phase_id = str(ledger.get("phase_id") or "")
        snap = snapshot.get(phase_id)
        if not snap:
            enriched_ledgers.append(ledger)
            continue
        merged = dict(ledger)
        for key in ("selected_skills", "tools_attempted", "tools_success", "tools_failed"):
            existing = [str(x) for x in merged.get(key) or [] if str(x)]
            incoming = [str(x) for x in snap.get(key) or [] if str(x)]
            union = list(dict.fromkeys(existing + incoming))
            if union != existing:
                merged[key] = union
                changed = True
        existing_cov = dict(merged.get("skill_coverage") or {})
        for skill_id, cov in (snap.get("skill_coverage") or {}).items():
            if skill_id not in existing_cov:
                existing_cov[skill_id] = cov
                changed = True
        if existing_cov != (merged.get("skill_coverage") or {}):
            merged["skill_coverage"] = existing_cov
        merged["work_queue_status_counts"] = snap.get("status_counts") or {}
        merged["work_queue_gate_reasons"] = snap.get("gate_reasons") or []
        enriched_ledgers.append(merged)
    if ledgers:
        state["phase_ledger_v2"] = enriched_ledgers
    state["selected_skills"] = list(dict.fromkeys(
        [str(s) for s in state.get("selected_skills") or [] if str(s)]
        + [s for snap in snapshot.values() for s in (snap.get("selected_skills") or [])]
    ))
    job.state_data = state
    db.flush()
    return {"updated_ledgers": int(changed), "phases": len(snapshot)}


def claim_work_items(db: Session, scan_id: int, *, limit: int | None = None) -> list[int]:
    now = datetime.now()
    lease_until = now + timedelta(seconds=max(60, int(settings.scan_work_queue_lease_seconds)))
    dispatch_limit = max(1, int(limit or settings.scan_work_queue_dispatch_limit))
    caps = capacity_limits()
    claimed: list[int] = []
    lock_key = 917000 + int(scan_id)
    lock_acquired = bool(db.execute(text("select pg_try_advisory_xact_lock(:key)"), {"key": lock_key}).scalar())
    if not lock_acquired:
        return []

    try:
        # ── Semaphore reconciliation ──────────────────────────────────────────
        # Lease expiry (bulk UPDATE below) changes dispatched/running/submitted →
        # retry/failed WITHOUT calling kali_inflight_release. Over time this
        # causes the Redis counter to drift above the real DB in-flight count.
        # Fix: compare DB reality vs Redis and correct the overshoot atomically.
        try:
            _r = _redis_client()
            for _rc in caps:
                _db_inflight = (
                    db.query(func.count(ScanWorkItem.id))
                    .filter(
                        ScanWorkItem.status.in_(["dispatched", "running", "submitted"]),
                        ScanWorkItem.resource_class == _rc,
                    )
                    .scalar() or 0
                )
                _redis_key = f"kali:inflight:{_rc}"
                _redis_val = max(0, int(_r.get(_redis_key) or 0))
                if _redis_val > _db_inflight:
                    _r.set(_redis_key, _db_inflight)
        except Exception:
            pass  # fail-open — reconciliation is best-effort

        expired_item_ids = [
            int(row[0])
            for row in (
                db.query(ScanWorkItem.id)
                .filter(
                    ScanWorkItem.scan_job_id == scan_id,
                    # `submitted` is authoritative runner state. Its volatile
                    # poll task is rehydrated below; expiring it from a local DB
                    # lease can mark a still-running Kali job failed.
                    ScanWorkItem.status.in_(["running", "dispatched"]),
                    ScanWorkItem.lease_until.isnot(None),
                    ScanWorkItem.lease_until <= now,
                )
                .all()
            )
        ]
        expired_items = db.query(ScanWorkItem).filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status.in_(["running", "dispatched"]),
            ScanWorkItem.lease_until.isnot(None),
            ScanWorkItem.lease_until <= now,
        ).all()
        from app.services.work_item_attempts import reconcile_expired_item

        for expired_item in expired_items:
            reconcile_expired_item(db, expired_item, now)
        db.flush()
        clear_work_item_execute_locks(expired_item_ids)

        exhausted_queued = db.query(ScanWorkItem).filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status.in_(["queued", "retry"]),
            ScanWorkItem.attempts >= ScanWorkItem.max_attempts,
        ).all()
        _reaped = 0
        for exhausted_item in exhausted_queued:
            outcome = reconcile_expired_item(db, exhausted_item, now)
            if outcome != "requeued_unconfirmed":
                exhausted_item.status = "blocked"
                exhausted_item.last_error = "supervisor_review_required:confirmed_attempts_exhausted"
            _reaped += 1
        if _reaped:
            db.flush()

        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if job:
            from app.services.runtime_supervisor import apply_recovery_decision, evaluate_runtime_outcome, materialize_replan

            for exhausted_item in exhausted_queued:
                if exhausted_item.status != "blocked":
                    continue
                decision = evaluate_runtime_outcome(db, job, exhausted_item)
                apply_recovery_decision(exhausted_item, decision)
                materialize_replan(db, exhausted_item, decision, job=job)
            db.flush()
        hold_external_for_internal = False
        if job:
            _evidence_requeued = requeue_evidence_ready_work_items(db, job)
            if _evidence_requeued:
                db.flush()
            _state = dict(job.state_data or {})
            if (
                str(_state.get("execution_plan") or "") == "internal_then_external"
                and not bool(_state.get("external_released_after_internal"))
            ):
                _internal_active = (
                    db.query(func.count(ScanWorkItem.id))
                    .filter(
                        ScanWorkItem.scan_job_id == scan_id,
                        ScanWorkItem.execution_context == "internal",
                        ScanWorkItem.status.in_(["queued", "retry", "dispatched", "running", "submitted", "blocked"]),
                    )
                    .scalar() or 0
                )
                hold_external_for_internal = int(_internal_active or 0) > 0
                if hold_external_for_internal:
                    _held_external = db.query(ScanWorkItem).filter(
                        ScanWorkItem.scan_job_id == scan_id,
                        ScanWorkItem.execution_context == "external",
                        ScanWorkItem.status.in_(["dispatched", "running"]),
                    ).update(
                        {
                            "status": "queued",
                            "lease_until": None,
                            "updated_at": now,
                            "last_error": "waiting_for_internal_g1_completion",
                        },
                        synchronize_session=False,
                    )
                    if _held_external:
                        db.add(ScanLog(
                            scan_job_id=scan_id,
                            source="execution-plan",
                            level="INFO",
                            message=f"external_work_held_until_internal_complete requeued={int(_held_external)}",
                        ))
                        db.flush()

        _scope_skipped = skip_out_of_scope_queued_work_items(db, scan_id)
        if _scope_skipped:
            db.add(ScanLog(
                scan_job_id=scan_id,
                source="work-queue",
                level="WARNING",
                message=f"work_queue_scope_reaped skipped_or_filtered={_scope_skipped}",
            ))
            db.flush()

        # ── Fair-share: count how many active scans are competing for capacity ──
        # Prevent one scan from monopolizing all slots of a resource class when
        # other scans are also running. Each scan gets at most 75% of capacity.
        # With 2 active scans: each gets max 50%. With 1 scan: full capacity.
        try:
            _active_scan_count = (
                db.query(func.count(ScanJob.id))
                .filter(ScanJob.status.in_(["running", "queued", "retrying"]))
                .scalar() or 1
            )
        except Exception:
            _active_scan_count = 1

        for rc, cap in caps.items():
            # ── Global cap via Redis semaphore ────────────────────────────────
            # kali_inflight_get retorna quantas tarefas estão em voo globalmente
            # (todos os scans simultâneos), não só o scan atual.
            # Se Redis estiver down, fail-open (retorna 0).
            global_inflight = kali_inflight_get(rc)
            available = max(0, cap - global_inflight)
            if available <= 0:
                continue

            # ── Fair-share per scan ───────────────────────────────────────────
            # When multiple scans compete, limit this scan's share.
            # 1 scan  → can use up to 100% of remaining capacity
            # 2 scans → can use up to 60% each (ensures neither starves)
            # 3+ scans → can use up to 40% each
            if _active_scan_count >= 3:
                _share_pct = 0.40
            elif _active_scan_count == 2:
                _share_pct = 0.60
            else:
                _share_pct = 1.0
            _this_scan_inflight = (
                db.query(func.count(ScanWorkItem.id))
                .filter(
                    ScanWorkItem.scan_job_id == scan_id,
                    ScanWorkItem.resource_class == rc,
                    ScanWorkItem.status.in_(["dispatched", "running", "submitted"]),
                )
                .scalar() or 0
            )
            _fair_share_limit = max(1, int(cap * _share_pct))
            _this_scan_available = max(0, _fair_share_limit - _this_scan_inflight)
            available = min(available, _this_scan_available)
            if available <= 0:
                continue
            room = max(0, dispatch_limit - len(claimed))
            if room <= 0:
                break
            to_claim = min(available, room)
            eligible_filters = (
                ScanWorkItem.scan_job_id == scan_id,
                ScanWorkItem.resource_class == rc,
                ScanWorkItem.status.in_(["queued", "retry"]),
                ScanWorkItem.attempts < ScanWorkItem.max_attempts,
                or_(ScanWorkItem.lease_until.is_(None), ScanWorkItem.lease_until <= now),
            )
            if hold_external_for_internal:
                eligible_filters = (
                    *eligible_filters,
                    or_(
                        ScanWorkItem.execution_context.is_(None),
                        ScanWorkItem.execution_context != "external",
                    ),
                )

            # Gates retain strict precedence because they create eligibility for
            # the rest of the graph.
            rows = (
                db.query(ScanWorkItem)
                .filter(*eligible_filters, ScanWorkItem.phase_id.in_(_GATE_TARGET_PHASES))
                .order_by(
                    ScanWorkItem.priority.asc(),
                    ScanWorkItem.created_at.asc(),
                    ScanWorkItem.id.asc(),
                )
                .limit(to_claim)
                .with_for_update(skip_locked=True)
                .all()
            )
            remaining_room = to_claim - len(rows)
            if remaining_room > 0:
                # Discover phases independently of the priority-limited item
                # slice.  The old implementation fetched only the first 60
                # rows, so a large P16 backlog could keep P08/P14/P19/P20 out of
                # the candidate set forever.  Claim at least one row from every
                # eligible phase before filling spare capacity by priority.
                phase_rows = (
                    db.query(
                        ScanWorkItem.phase_id,
                        func.min(ScanWorkItem.priority).label("min_priority"),
                    )
                    .filter(
                        *eligible_filters,
                        ScanWorkItem.phase_id.notin_(_GATE_TARGET_PHASES),
                    )
                    .group_by(ScanWorkItem.phase_id)
                    .order_by(
                        func.min(ScanWorkItem.priority).asc(),
                        ScanWorkItem.phase_id.asc(),
                    )
                    .all()
                )
                phase_ids = [str(phase_id) for phase_id, _ in phase_rows]
                per_phase_cap = max(
                    1,
                    remaining_room // max(1, len(phase_ids)),
                )
                for phase_id in phase_ids:
                    if len(rows) >= to_claim:
                        break
                    phase_room = min(per_phase_cap, to_claim - len(rows))
                    phase_picks = (
                        db.query(ScanWorkItem)
                        .filter(*eligible_filters, ScanWorkItem.phase_id == phase_id)
                        .order_by(
                            ScanWorkItem.priority.asc(),
                            ScanWorkItem.created_at.asc(),
                            ScanWorkItem.id.asc(),
                        )
                        .limit(phase_room)
                        .with_for_update(skip_locked=True)
                        .all()
                    )
                    rows.extend(phase_picks)

                if len(rows) < to_claim:
                    picked_ids = [item.id for item in rows]
                    extras_query = db.query(ScanWorkItem).filter(
                        *eligible_filters,
                        ScanWorkItem.phase_id.notin_(_GATE_TARGET_PHASES),
                    )
                    if picked_ids:
                        extras_query = extras_query.filter(ScanWorkItem.id.notin_(picked_ids))
                    rows.extend(
                        extras_query
                        .order_by(
                            ScanWorkItem.priority.asc(),
                            ScanWorkItem.created_at.asc(),
                            ScanWorkItem.id.asc(),
                        )
                        .limit(to_claim - len(rows))
                        .with_for_update(skip_locked=True)
                        .all()
                    )
            if not rows:
                continue
            # Reserva os slots no semáforo Redis atomicamente.
            # Se a reserva falhar (outro scan chegou primeiro), não despacha.
            if not kali_inflight_claim(rc, len(rows), cap):
                continue
            for item in rows:
                item.status = "dispatched"
                item.lease_until = lease_until
                item.updated_at = now
                claimed.append(item.id)
        db.commit()
        return claimed
    except Exception:
        db.rollback()
        raise
    # pg_try_advisory_xact_lock auto-libera no commit/rollback — nenhum unlock explícito necessário.


def triage_dead_target(db: Session, scan_id: int, target: str, reason: str = "no_http") -> int:
    """
    Chamada quando httpx/naabu confirma que um target está morto (sem HTTP, sem TCP).
    Cancela todos os work items queued/retry desse target, exceto P01 (inventário).
    Retorna quantidade de itens cancelados.
    """
    # P18 é passivo para a raiz do scan, mas não deve ser preservado como
    # bypass por subdomínio comprovadamente morto.
    KEEP_PHASES = {"P01"}
    cancelled = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.target == target,
            ScanWorkItem.status.in_(["queued", "retry", "blocked"]),
            ~ScanWorkItem.phase_id.in_(list(KEEP_PHASES)),
        )
        .with_for_update(skip_locked=True)
        .all()
    )
    count = 0
    for item in cancelled:
        item.status = "skipped"
        item.result = {"skipped_reason": f"target_triage:{reason}", "triage_at": datetime.now().isoformat()}
        item.last_error = f"skipped:target_triage:{reason}"
        item.updated_at = datetime.now()
        count += 1
    if count:
        db.commit()
    return count


def prepare_scan_for_requalification(db: Session, job: ScanJob) -> dict[str, int]:
    """Recover a legacy scan whose global batch status opened every web gate.

    Completed evidence is preserved. Only pending web work is returned to a
    dependency-blocked state while the authoritative P02/P06 items are reset.
    The caller must pause the scan before invoking this operation.
    """
    state = dict(job.state_data or {})
    targets = [
        str(target)
        for target in state.get("target_set") or []
        if str(target or "")
    ]
    if not targets:
        return {"targets": 0, "blocked": 0, "p02_reset": 0, "p06_reset": 0}

    now = datetime.now()
    pending_statuses = ("queued", "retry", "dispatched", "running", "submitted")
    web_dependency_phases = tuple(
        phase_id
        for phase_id, gate in PHASE_GATE.items()
        if gate in {"P06", "P09"}
    )
    active_by_resource = dict(
        db.query(ScanWorkItem.resource_class, func.count(ScanWorkItem.id))
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id.in_(web_dependency_phases),
            ScanWorkItem.status.in_(["dispatched", "running", "submitted"]),
        )
        .group_by(ScanWorkItem.resource_class)
        .all()
    )

    blocked = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id.in_(web_dependency_phases),
            ScanWorkItem.status.in_(pending_statuses),
        )
        .update(
            {
                "status": "blocked",
                "lease_until": None,
                "finished_at": None,
                "last_error": "waiting_for:P06:legacy_requalification",
                "updated_at": now,
            },
            synchronize_session=False,
        )
    )
    p02_reset = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id == "P02",
            ScanWorkItem.tool_name.in_(["naabu", "nmap"]),
        )
        .update(
            {
                "status": "queued",
                "attempts": 0,
                "lease_until": None,
                "started_at": None,
                "finished_at": None,
                "last_error": None,
                "result": {
                    "status": "queued",
                    "reason": "legacy_requalification_p02",
                    "reset_at": now.isoformat(),
                },
                "updated_at": now,
            },
            synchronize_session=False,
        )
    )
    p06_reset = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id == "P06",
            ScanWorkItem.tool_name == "httpx",
        )
        .update(
            {
                "status": "blocked",
                "attempts": 0,
                "lease_until": None,
                "started_at": None,
                "finished_at": None,
                "last_error": "waiting_for:P02:legacy_requalification",
                "result": {
                    "status": "blocked",
                    "reason": "legacy_requalification_p06",
                    "reset_at": now.isoformat(),
                },
                "updated_at": now,
            },
            synchronize_session=False,
        )
    )

    preflight = dict(state.get("preflight") or {})
    profiles = dict(preflight.get("targets") or {})
    host_ip_map = dict(state.get("host_ip_map") or {})
    for target in targets:
        profile = dict(profiles.get(target) or {})
        ip_value = host_ip_map.get(target)
        profile.update(
            {
                "target": target,
                "host": _target_host(target),
                "ip": ip_value,
                "dns_resolves": bool(ip_value),
                "status": "dns_live" if ip_value else "dns_inconclusive",
                "reason": (
                    "DNS resolvido antes da requalificação"
                    if ip_value
                    else "DNS sem evidência conclusiva; P02 pendente"
                ),
            }
        )
        for key in (
            "open_ports",
            "p02_complete",
            "p02_success_tools",
            "p02_terminal_tools",
            "p02_input_covered",
            "p06_complete",
            "p06_http_live",
            "p06_input_covered",
            "http",
        ):
            profile.pop(key, None)
        profiles[target] = profile

    preflight.update({
        "enabled": True,
        "version": 3,
        "mode": "p01_dns+p02_ports+p06_http",
        "targets": profiles,
    })
    recoveries = list(state.get("legacy_requalification") or [])
    recoveries.append({
        "at": now.isoformat(),
        "targets": len(targets),
        "blocked_pending_web": int(blocked),
        "p02_reset": int(p02_reset),
        "p06_reset": int(p06_reset),
    })
    state.update({
        "preflight": preflight,
        "qualification_contract_version": 3,
        "work_producers_sealed": True,
        "work_producer_stage": "legacy_requalification",
        "legacy_requalification": recoveries[-10:],
    })
    job.state_data = state
    job.mission_progress = min(99, int(job.mission_progress or 0))
    job.current_step = "P02 · requalificação determinística dos alvos"

    for resource_class, count in active_by_resource.items():
        kali_inflight_release(str(resource_class or "light"), int(count or 0))

    db.add(ScanLog(
        scan_job_id=job.id,
        source="work-queue",
        level="WARNING",
        message=(
            "legacy_scan_requalification "
            f"targets={len(targets)} blocked={int(blocked)} "
            f"p02_reset={int(p02_reset)} p06_reset={int(p06_reset)}"
        ),
    ))
    db.flush()
    return {
        "targets": len(targets),
        "blocked": int(blocked),
        "p02_reset": int(p02_reset),
        "p06_reset": int(p06_reset),
    }


def triage_post_p09_injection(db: Session, scan_id: int) -> dict[str, Any]:
    """Prioritize deep tests after P09 without treating a negative template scan as proof.

    Nuclei is a useful positive signal, but it cannot rule out contextual
    injection, stored/DOM XSS, IDOR/BOLA or business-logic flaws.  Earlier
    versions skipped P10/P12/P13 when P09 had no medium+ finding, which turned
    template recall into a hidden gate for unrelated testing methodologies.

    Applicability contracts still prevent tools such as sqlmap/dalfox from
    running without target-specific parameters. This function now records the
    P09 signal and priority decision only; it never skips a deep test solely
    because P09 was negative.
    """
    from app.models.models import Finding

    _P09_TOOLS = {
        "nuclei", "nuclei-cves", "nuclei-sqli", "nuclei-ssrf", "nuclei-lfi",
        "nuclei-ssti", "nuclei-rce", "nuclei-exposure", "nuclei-idor", "nuclei-takeover",
        "nuclei-headers", "nuclei-cors", "nuclei-auth",
    }
    _HIGH_SEV = {"critical", "high", "medium"}
    _INJECTION_PHASES = {"P10", "P12", "P13"}
    _HIGH_COST_TOOLS = {"wapiti", "sqlmap", "dalfox", "nikto", "wpscan", "zap-active", "zap-api"}

    def _finding_targets(finding: Finding) -> set[str]:
        values: set[str] = set()
        for raw in (
            getattr(finding, "domain", None),
            getattr(finding, "url", None),
            (getattr(finding, "details", None) or {}).get("target"),
            (getattr(finding, "details", None) or {}).get("host"),
            (getattr(finding, "details", None) or {}).get("asset"),
            (getattr(finding, "details", None) or {}).get("matched_at"),
        ):
            text = str(raw or "").strip()
            if not text:
                continue
            try:
                from urllib.parse import urlparse

                parsed = urlparse(text if "://" in text else f"http://{text}")
                host = parsed.hostname or text.split("/")[0].split(":")[0]
            except Exception:
                host = text.split("/")[0].split(":")[0]
            host = host.strip().lower().rstrip(".")
            if host:
                values.add(host)
        return values

    # 1. Subdomínios com achados medium/high/critical de ferramentas P09
    finding_rows = (
        db.query(Finding)
        .filter(
            Finding.scan_job_id == scan_id,
            Finding.severity.in_(list(_HIGH_SEV)),
            Finding.tool.in_(list(_P09_TOOLS)),
        )
        .all()
    )
    targets_with_findings: set[str] = set()
    for finding in finding_rows:
        targets_with_findings.update(_finding_targets(finding))

    # 2. Crown Jewels sempre mantidos — alto valor independe de findings
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if job:
        _cj_list = (dict(job.state_data or {})).get("crown_jewels") or []
        for cj in _cj_list:
            t = cj.get("target") or cj.get("subdomain") or ""
            if t:
                targets_with_findings.add(str(t))

    # 3. Review low-signal items, but preserve them. Applicability is evaluated
    # again at dispatch against concrete endpoint/parameter evidence.
    items_to_review = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.phase_id.in_(list(_INJECTION_PHASES)),
            ScanWorkItem.tool_name.in_(list(_HIGH_COST_TOOLS)),
            ScanWorkItem.status.in_(["queued", "retry", "blocked"]),
            ~ScanWorkItem.target.like("__batch__%"),
            ~ScanWorkItem.target.in_(list(targets_with_findings)) if targets_with_findings else text("true"),
        )
        .all()
    )

    state = dict((job.state_data if job else {}) or {})
    cancelled = 0
    kept_by_evidence = 0
    kept_by_policy = 0
    now = datetime.now()
    for wi in items_to_review:
        evidence_decision = _tool_evidence_decision(str(wi.tool_name or ""), str(wi.target or ""), state)
        meta = dict(wi.item_metadata or {})
        if evidence_decision.get("required") and evidence_decision.get("present"):
            decision = "kept_by_direct_evidence"
            kept_by_evidence += 1
        else:
            decision = "kept_for_independent_methodology"
            kept_by_policy += 1
        meta["triage_post_p09"] = {
            "decision": decision,
            "p09_positive_signal": False,
            "evidence": evidence_decision,
            "policy": "p09_is_priority_signal_not_negative_gate_v2",
            "at": now.isoformat(),
        }
        wi.item_metadata = meta
        wi.updated_at = now

    if items_to_review:
        db.add(ScanLog(
            scan_job_id=scan_id,
            source="work-queue",
            level="INFO",
            message=(
                f"triage_post_p09 scan={scan_id} "
                f"targets_with_findings={len(targets_with_findings)} "
                f"cancelled=0 kept_by_direct_evidence={kept_by_evidence} "
                f"kept_by_policy={kept_by_policy} "
                "policy=p09_is_priority_signal_not_negative_gate_v2"
            ),
        ))
        db.commit()

    kept = (
        db.query(func.count(ScanWorkItem.id))
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.phase_id.in_(list(_INJECTION_PHASES)),
            ScanWorkItem.status.in_(["queued", "retry", "submitted", "running", "dispatched"]),
        )
        .scalar() or 0
    )

    return {
        "cancelled": cancelled,
        "kept": int(kept),
        "kept_by_direct_evidence": kept_by_evidence,
        "kept_by_policy": kept_by_policy,
        "targets_with_findings": sorted(targets_with_findings),
    }


def has_pending_work(db: Session, scan_id: int) -> bool:
    """Return True if there is any work left to do — active OR blocked.

    'blocked' items are waiting for their gate phase to complete.
    They are NOT terminal — they will become 'queued' once their gate
    fires. Including them prevents premature scan completion when the
    active queue temporarily drains while blocked items wait.
    """
    now = datetime.now()
    return db.query(ScanWorkItem.id).filter(
        ScanWorkItem.scan_job_id == scan_id,
        or_(
            ScanWorkItem.status.in_(["queued", "retry", "dispatched", "running", "submitted", "blocked"]),
            and_(ScanWorkItem.status.in_(["dispatched", "running", "submitted"]), ScanWorkItem.lease_until <= now),
        ),
    ).first() is not None


def finalize_orphaned_blocked_work_items(db: Session, scan_id: int) -> int:
    """Terminalize dependency-blocked items once the executable queue is drained.

    Blocked items are legitimate while their gate phase is still running. They
    become orphaned when no queued/retry/in-flight work remains: there is no
    future gate event that can unblock them, so keeping them as ``blocked``
    causes scans to loop forever at 98-99%.
    """
    active_statuses = ("queued", "retry", "dispatched", "running", "submitted")
    active_left = (
        db.query(func.count(ScanWorkItem.id))
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status.in_(active_statuses),
        )
        .scalar() or 0
    )
    if int(active_left) > 0:
        return 0

    blocked_count = (
        db.query(func.count(ScanWorkItem.id))
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status == "blocked",
            ScanWorkItem.last_error.like("waiting_for:%"),
        )
        .scalar() or 0
    )
    if int(blocked_count) <= 0:
        return 0

    now = datetime.now()
    updated = (
        db.query(ScanWorkItem)
        .filter(
            ScanWorkItem.scan_job_id == scan_id,
            ScanWorkItem.status == "blocked",
            ScanWorkItem.last_error.like("waiting_for:%"),
        )
        .update(
            {
                "status": "skipped",
                "last_error": "skipped:dependency_gate_drained_at_finalization",
                "finished_at": now,
                "updated_at": now,
                "result": {
                    "skip_reason": "dependency_gate_drained_at_finalization",
                    "finalized_at": now.isoformat(),
                },
            },
            synchronize_session=False,
        )
    )
    if updated:
        db.add(ScanLog(
            scan_job_id=scan_id,
            source="work-queue",
            level="WARNING",
            message=(
                "work_queue_orphaned_blocked_finalized "
                f"skipped={int(updated)} reason=dependency_gate_drained_at_finalization"
            ),
        ))
        db.flush()
    return int(updated)
