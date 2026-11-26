"""Kali runner — HTTP API that executes vulnerability analysis tools inside the Kali container.

Architecture:
  POST /jobs           → enqueue {profile, target, scan_id, tool} → returns job_id
  GET  /jobs/{id}      → status (queued | running | done | failed | timeout)
  GET  /jobs/{id}/result → final stdout/stderr/parsed JSON + evidence path
  GET  /profiles       → list of available tool profiles
  GET  /healthz        → liveness

All jobs run in a ThreadPoolExecutor with per-tool timeouts. Evidence is
written to /workspace/{scan_id}/{tool}/{job_id}/ for forensic auditability.
"""
from __future__ import annotations

import json
import hashlib
import os
import ipaddress
import re
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse, urlunparse

import yaml
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


# ── Configuration ────────────────────────────────────────────────────────────
WORKSPACE = Path(os.getenv("KALI_WORKSPACE", "/workspace"))
JOBS_DIR = WORKSPACE / ".runner_jobs"
PROFILES_DIR = Path(__file__).parent / "profiles"
MAX_PARALLEL = int(os.getenv("KALI_MAX_PARALLEL", "8"))
# Fase 4 (LANGGRAPH_BRAIN_PLAN): lanes de concorrência por classe de recurso.
# Ferramentas lentas (sqlmap/nuclei/nmap, timeout >240s) esgotavam os 16 slots
# e travavam as rápidas (httpx/dnsx) em fila — head-of-line blocking. Dois
# pools físicos: a lane rápida NUNCA espera pela lenta. O total respeita
# MAX_PARALLEL (fast+slow <= MAX_PARALLEL).
_SLOW_LANE_THRESHOLD_SECONDS = int(os.getenv("KALI_SLOW_LANE_THRESHOLD", "240"))
LANE_FAST_MAX = int(os.getenv("KALI_LANE_FAST", str(max(2, round(MAX_PARALLEL * 0.6)))))
LANE_SLOW_MAX = int(os.getenv("KALI_LANE_SLOW", str(max(1, MAX_PARALLEL - LANE_FAST_MAX))))
if LANE_FAST_MAX + LANE_SLOW_MAX > MAX_PARALLEL:
    LANE_SLOW_MAX = max(1, MAX_PARALLEL - LANE_FAST_MAX)
DEFAULT_TIMEOUT = int(os.getenv("KALI_DEFAULT_TIMEOUT", "300"))
DEFAULT_HEARTBEAT_INTERVAL = int(os.getenv("KALI_HEARTBEAT_INTERVAL", "15"))
WORKSPACE_TTL_HOURS = int(os.getenv("KALI_WORKSPACE_TTL_HOURS", "24"))
VOLATILE_JOB_STATES = {"queued", "running"}
TERMINAL_STATES = {"done", "failed", "timeout", "skipped"}
STALE_JOB_GRACE_SECONDS = int(os.getenv("KALI_STALE_JOB_GRACE_SECONDS", "30"))

WORKSPACE.mkdir(parents=True, exist_ok=True)
JOBS_DIR.mkdir(parents=True, exist_ok=True)


def _utc_now_iso() -> str:
    """Timezone-aware UTC timestamp.

    The container runs with TZ=America/Sao_Paulo, but job timestamps represent
    UTC. Naive ``datetime.utcnow().isoformat()`` was later parsed as local time,
    making stale jobs look ~3h younger and preventing timeout recovery.
    """
    return datetime.now(timezone.utc).isoformat()


# ── Profile loading ──────────────────────────────────────────────────────────
def _redirect_safety_violation(name: str, spec: dict[str, Any]) -> str:
    """Reject profiles capable of following a response to an unvetted host.

    Redirect destinations are evaluated by the backend and, when still in
    scope, scheduled as a separate one-hop job. A tool profile must therefore
    never follow redirects internally where the runner cannot re-check scope.
    """
    command = [str(token) for token in (spec.get("cmd") or [])]
    tool = str(spec.get("tool") or (command[0] if command else name)).lower()
    tokens = set(command)

    if tool == "httpx" and tokens.intersection({"-fr", "-follow-redirects", "-fhr", "-follow-host-redirects"}):
        return "httpx redirect following must be handled by the scope-safe one-hop queue"
    if tool == "nuclei" and "-dr" not in tokens:
        return "nuclei profiles must include -dr"
    if tool == "whatweb" and "--follow-redirect=never" not in tokens:
        return "whatweb profiles must include --follow-redirect=never"
    if tool == "katana" and not {"-dr", "-fs"}.issubset(tokens):
        return "katana profiles must disable redirects and enforce a host scope field"
    if tool == "hakrawler" and "-dr" not in tokens:
        return "hakrawler profiles must include -dr"
    if tool == "gospider" and not {"--no-redirect", "--whitelist-domain"}.issubset(tokens):
        return "gospider profiles must disable redirects and include a domain whitelist"
    if tool == "curl" and tokens.intersection({"-L", "--location"}):
        return "curl profiles may not follow redirects"
    if tool == "nikto" and "-followredirects" in tokens:
        return "nikto profiles may not follow redirects"
    if tool == "ffuf" and tokens.intersection({"-r", "-recursion"}):
        # ffuf -recursion follows discovered paths on the same supplied host,
        # while -r follows HTTP redirects. Do not confuse the two.
        if "-r" in tokens:
            return "ffuf profiles may not follow redirects"
    if tool == "feroxbuster" and tokens.intersection({"-r", "--redirects"}):
        return "feroxbuster profiles may not follow redirects"
    return ""


def _load_profiles() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not PROFILES_DIR.exists():
        return out
    for path in sorted(PROFILES_DIR.glob("*.yaml")) + sorted(PROFILES_DIR.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            for name, spec in data.items():
                if not isinstance(spec, dict):
                    continue
                redirect_violation = _redirect_safety_violation(str(name), spec)
                if redirect_violation:
                    print(f"[profiles] rejected unsafe redirect profile {name}: {redirect_violation}")
                    continue
                spec.setdefault("source_file", path.name)
                out[name] = spec
        except Exception as exc:  # noqa: BLE001
            print(f"[profiles] failed to load {path}: {exc}")
    return out


PROFILES: dict[str, dict[str, Any]] = _load_profiles()
print(f"[profiles] loaded {len(PROFILES)} profiles")


# ── Target safety guardrails ─────────────────────────────────────────────────
# Hard block on loopback (127.0.0.1) and link-local. The 10/172.16-31/192.168
# nets used to be blocked too, but the runner shares the docker bridge with
# in-scope test targets (juice-shop, internal staging hosts), so we trust the
# upstream ScanAuthorization gate instead. Operators who need stricter rules
# can set ALLOWED_TARGETS regex via env.
PRIVATE_NET_RE = re.compile(
    r"^(?:127\.|0\.0\.0\.0|169\.254\.|::1$|fe80:)"
)


def _is_unsafe_target(target: str) -> tuple[bool, str]:
    t = (target or "").strip()
    if not t:
        return True, "empty target"
    # Parse the authority instead of splitting on '/' and ':'.  A URL fragment
    # is not sent to the server, but it is used by the API report to annotate
    # synthetic verification targets (for example ``#spec-audit/...``).  If
    # the fragment is kept in the host string, an in-scope target is rejected
    # by the runner's scope gate and loopback targets can bypass PRIVATE_NET_RE.
    host = _target_host(t)
    if PRIVATE_NET_RE.match(host):
        return True, f"loopback/link-local blocked: {host}"
    if any(ch in t for ch in [";", "&&", "||", "`", "$(", "\n", "\r", "|", ">", "<", "'"]):
        return True, f"shell metacharacter in target: {t!r}"
    return False, ""


def _target_host(target: str) -> str:
    raw = str(target or "").strip()
    if not raw:
        return ""
    # urlparse needs an explicit scheme or a //-prefixed authority to parse
    # ports/IPv6/paths correctly.  It also removes query and fragment parts,
    # which are never part of the network authority.
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or "").strip().lower().strip(".")
    if host:
        return host
    # Keep a conservative fallback for malformed legacy targets.  This path
    # is intentionally only used when urlparse could not recover a hostname.
    for prefix in ("http://", "https://"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):]
            break
    return raw.split("/", 1)[0].split(":", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower().strip(".")


def _is_target_in_scope(target: str, authorized_scope: list[str] | None) -> tuple[bool, str]:
    """Defense-in-depth scope check: is `target` covered by `authorized_scope`?

    `authorized_scope` is resolved backend-side (ScanJob.target_query) and
    passed down through mcp-server. This does NOT replace the upstream
    ScanAuthorization gate — it's a second, independent check so a
    compromised or hallucinating caller can't redirect an allowed tool at an
    out-of-scope host. Missing scope fails closed: no network tool is allowed
    to run without an explicit authorization boundary.
    """
    scope = [str(s).strip().lower() for s in (authorized_scope or []) if str(s).strip()]
    if not scope:
        return False, "no_authorized_scope_provided"

    host = _target_host(target)
    if not host:
        return False, "empty target host"

    for root in scope:
        if _is_ip_or_cidr(root):
            try:
                import ipaddress

                if ipaddress.ip_address(host) in ipaddress.ip_network(root, strict=False):
                    return True, ""
            except ValueError:
                continue
        elif host == root or host.endswith(f".{root}"):
            return True, ""
    return False, f"target {host!r} outside authorized scope {scope}"


def _resolve_all_host_ips(host: str) -> list[str]:
    """All resolved IPs for `host` (A + AAAA) — used by the DNS-rebinding
    re-check (SEC-004). Unlike _resolve_host_ip (which returns only the
    first address, for template materialization), this must see every
    record to catch a rebinding attempt where only some of a host's
    addresses point at a private/loopback range."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    ips: list[str] = []
    socket.setdefaulttimeout(5)
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            candidate = str(info[4][0])
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate not in ips:
                ips.append(candidate)
    except OSError:
        pass
    return ips


def _disallowed_dns_rebind(host: str, authorized_scope: list[str] | None) -> tuple[bool, str]:
    """SEC-004: a hostname's own literal string can pass _is_target_in_scope
    while its DNS record resolves to a loopback/link-local/unspecified
    address -- classic DNS rebinding against the runner itself or a cloud
    metadata endpoint (169.254.169.254). Reject unless that specific
    resolved address is itself an explicit, authorized IP/CIDR scope entry.

    RFC1918 private addresses are deliberately NOT in this block list --
    _is_unsafe_target above already dropped that restriction (see its
    PRIVATE_NET_RE comment: "the runner shares the docker bridge with
    in-scope test targets ... we trust the upstream ScanAuthorization gate
    instead"). Blocking them here too silently re-broke that exact case:
    every lab target resolved by hostname (juice-shop, dvwa, ...) rather
    than by literal IP resolves to a private container address on the
    shared compose network, so 100% of hostname-scoped kali_runner jobs
    were rejected with 400 the moment SEC-004 landed -- confirmed live on
    scan #40 (aggressive Juice Shop run): all 211 mcp tool dispatches
    across every phase failed with return_code=None, the entire scan ran
    on ZAP-baseline leftovers alone. Keeping this function's block list in
    sync with PRIVATE_NET_RE's is the fix, not an allowlist grown per-host.
    A no-op for literal IP targets; those are covered by the scope check
    itself, not DNS.
    """
    try:
        ipaddress.ip_address(host)
        return False, ""
    except ValueError:
        pass

    scope = [str(s).strip().lower() for s in (authorized_scope or []) if str(s).strip()]
    cidr_roots = [root for root in scope if _is_ip_or_cidr(root)]

    for ip in _resolve_all_host_ips(host):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (addr.is_loopback or addr.is_link_local or addr.is_unspecified):
            continue
        explicitly_authorized = False
        for root in cidr_roots:
            try:
                if addr in ipaddress.ip_network(root, strict=False):
                    explicitly_authorized = True
                    break
            except ValueError:
                continue
        if not explicitly_authorized:
            return True, f"host {host!r} resolves to loopback/link-local address {ip} not explicitly authorized (possible DNS rebinding)"
    return False, ""


def _is_ip_or_cidr(value: str) -> bool:
    try:
        import ipaddress

        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


# ── Job model ────────────────────────────────────────────────────────────────
class JobRequest(BaseModel):
    profile: str = Field(..., description="Profile id (see GET /profiles)")
    target: str
    targets: list[str] = Field(default_factory=list, description="Optional batch target list materialized as {target_file}")
    scan_id: Optional[int] = None
    tool: Optional[str] = Field(None, description="Override profile tool name (legacy bridge)")
    extra_args: list[str] = Field(default_factory=list)
    timeout: Optional[int] = None
    auth_headers: dict[str, str] = Field(default_factory=dict, description="Authentication headers injected into tool command")
    env_vars: dict[str, str] = Field(default_factory=dict, description="Per-job env vars injected into the subprocess (e.g. SHODAN_API_KEY)")
    authorized_scope: list[str] = Field(default_factory=list, description="Roots (domains/IPs/CIDRs) the scan is authorized to touch; validated in addition to the upstream ScanAuthorization gate")
    callback_url: Optional[str] = Field(None, description="Fase 4 push: URL que recebe o status terminal ao final do job (wake-up; sem payload pesado)")
    callback_token: Optional[str] = Field(None, description="Token compartilhado p/ autenticar o callback no backend")


class JobStatus(BaseModel):
    job_id: str
    profile: str
    tool: str
    target: str
    status: str
    timeout: Optional[int] = None
    command: Optional[str] = None
    enqueued_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    return_code: Optional[int] = None
    error: Optional[str] = None
    workdir: Optional[str] = None
    batch_targets: list[str] = Field(default_factory=list)
    batch_target_count: int = 0
    batch_target_file_sha256: Optional[str] = None
    egress_context: dict[str, Any] = Field(default_factory=dict)
    egress_observation: dict[str, Any] = Field(default_factory=dict)
    heartbeat_at: Optional[str] = None
    heartbeat_sequence: int = 0
    output_activity_at: Optional[str] = None
    output_bytes: int = 0
    elapsed_seconds: Optional[float] = None
    timeout_policy: dict[str, Any] = Field(default_factory=dict)


class JobResult(JobStatus):
    stdout: Optional[str] = None
    stderr: Optional[str] = None
    parsed: Optional[Any] = None


_JOBS_LOCK = threading.Lock()
# Lanes fast/slow (Fase 4): ver comentário em MAX_PARALLEL acima.
_EXECUTOR = ThreadPoolExecutor(max_workers=MAX_PARALLEL, thread_name_prefix="kali-job")
_FAST_EXECUTOR = ThreadPoolExecutor(max_workers=LANE_FAST_MAX, thread_name_prefix="kali-fast")
_SLOW_EXECUTOR = ThreadPoolExecutor(max_workers=LANE_SLOW_MAX, thread_name_prefix="kali-slow")
_FUTURES: dict[str, Future] = {}


def lane_for_profile(profile: dict[str, Any]) -> str:
    """Classifica o job na lane 'fast' ou 'slow' pelo timeout do profile.

    Perfis sem timeout herdam DEFAULT_TIMEOUT (300s) → slow, a classe certa
    para a maioria das ferramentas de análise; os perfis rápidos definem
    timeout explícito baixo (httpx 60s, dnsx 120s etc).
    """
    timeout = int((profile or {}).get("timeout") or DEFAULT_TIMEOUT)
    return "slow" if timeout > _SLOW_LANE_THRESHOLD_SECONDS else "fast"


def executor_for_lane(lane: str) -> ThreadPoolExecutor:
    return _SLOW_EXECUTOR if lane == "slow" else _FAST_EXECUTOR


def _job_path(job_id: str) -> Path:
    safe_job_id = re.sub(r"[^A-Za-z0-9_.-]", "_", str(job_id or ""))
    return JOBS_DIR / f"{safe_job_id}.json"


def _json_safe_job(job: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in job.items():
        try:
            json.dumps(value)
            safe[key] = value
        except TypeError:
            safe[key] = str(value)
    return safe


def _persist_job_record(job: dict[str, Any]) -> None:
    job_id = str(job.get("job_id") or "").strip()
    if not job_id:
        return
    try:
        path = _job_path(job_id)
        tmp_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        tmp_path.write_text(
            json.dumps(_json_safe_job(job), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        tmp_path.replace(path)
    except Exception as exc:  # noqa: BLE001
        print(f"[jobs] failed to persist {job_id}: {exc}")


def _load_job_from_disk(job_id: str) -> dict[str, Any] | None:
    path = _job_path(job_id)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"[jobs] failed to load {job_id}: {exc}")
        return None
    if not isinstance(data, dict):
        return None
    data["job_id"] = str(data.get("job_id") or job_id)
    return data


def _kill_orphaned_process(pid: int, pgid: int | None = None) -> bool:
    """
    Kill a process (and its process group) left over from a previous runner session.
    Returns True if something was killed.
    """
    killed = False
    try:
        # Try to kill the whole process group first (catches sublist3r threads, etc.)
        if pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGKILL)
                killed = True
                print(f"[cleanup] killed orphaned process group pgid={pgid}")
            except (ProcessLookupError, PermissionError):
                pass
        # Also kill the direct PID as fallback
        if pid and pid > 1:
            try:
                os.kill(pid, signal.SIGKILL)
                killed = True
                print(f"[cleanup] killed orphaned process pid={pid}")
            except (ProcessLookupError, PermissionError):
                pass
    except Exception as exc:
        print(f"[cleanup] error killing pid={pid}: {exc}")
    return killed


def _load_persisted_jobs() -> dict[str, dict[str, Any]]:
    jobs: dict[str, dict[str, Any]] = {}
    orphans_killed = 0
    for path in sorted(JOBS_DIR.glob("*.json")):
        job = _load_job_from_disk(path.stem)
        if not job:
            continue
        if job.get("status") in VOLATILE_JOB_STATES:
            # ── Cleanup orphaned processes from previous runner session ────────
            pid = job.get("subprocess_pid")
            pgid = job.get("subprocess_pgid")
            if pid:
                try:
                    pid = int(pid)
                except (TypeError, ValueError):
                    pid = None
            if pgid:
                try:
                    pgid = int(pgid)
                except (TypeError, ValueError):
                    pgid = None
            if pid or pgid:
                if _kill_orphaned_process(pid or 0, pgid):
                    orphans_killed += 1
            job["status"] = "failed"
            job["error"] = job.get("error") or "runner_restarted_before_job_finished"
            job["finished_at"] = job.get("finished_at") or _utc_now_iso()
            _persist_job_record(job)
        jobs[str(job["job_id"])] = job
    if orphans_killed:
        print(f"[cleanup] killed {orphans_killed} orphaned processes from previous session")
    return jobs


_JOBS: dict[str, dict[str, Any]] = _load_persisted_jobs()
print(f"[jobs] loaded {len(_JOBS)} persisted jobs")


def _shutdown_handler(signum: int, frame: Any) -> None:
    """
    SIGTERM handler — kill all active child process groups before exiting.
    This prevents the 'orphaned process' problem where runner restarts leave
    zombie sublist3r/nmap/nuclei processes behind.
    """
    print(f"[runner] received signal {signum}, killing active child processes...")
    with _JOBS_LOCK:
        for job in list(_JOBS.values()):
            if job.get("status") not in VOLATILE_JOB_STATES:
                continue
            pid = job.get("subprocess_pid")
            pgid = job.get("subprocess_pgid")
            if pgid:
                try:
                    os.killpg(int(pgid), signal.SIGKILL)
                    print(f"[runner] killed pgid={pgid} (job {job.get('job_id')})")
                except Exception:
                    pass
            elif pid:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                    print(f"[runner] killed pid={pid} (job {job.get('job_id')})")
                except Exception:
                    pass
    print("[runner] cleanup complete, exiting")
    os._exit(0)


# Register SIGTERM handler so Docker's graceful shutdown kills child processes
signal.signal(signal.SIGTERM, _shutdown_handler)


def _parse_iso_ts(value: Any) -> float | None:
    if not value:
        return None
    try:
        raw = str(value).strip()
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            # Backward compatibility: persisted runner records created before
            # the timezone fix used naive UTC strings.
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _job_timeout_seconds(job: dict[str, Any]) -> int:
    try:
        if job.get("timeout"):
            return int(job.get("timeout") or DEFAULT_TIMEOUT)
    except Exception:
        pass
    profile = PROFILES.get(str(job.get("profile") or "")) or {}
    try:
        return int(profile.get("timeout") or DEFAULT_TIMEOUT)
    except Exception:
        return DEFAULT_TIMEOUT


def _mark_stale_job_if_needed(job: dict[str, Any]) -> dict[str, Any]:
    status = str(job.get("status") or "")
    if status not in VOLATILE_JOB_STATES:
        return job
    started_or_enqueued = _parse_iso_ts(job.get("started_at") or job.get("enqueued_at"))
    if started_or_enqueued is None:
        return job
    timeout = _job_timeout_seconds(job)
    if time.time() - started_or_enqueued <= timeout + STALE_JOB_GRACE_SECONDS:
        return job
    job_id = str(job.get("job_id") or "")
    if not job_id:
        return job
    pid = job.get("subprocess_pid")
    pgid = job.get("subprocess_pgid")
    try:
        pid_i = int(pid) if pid else 0
    except (TypeError, ValueError):
        pid_i = 0
    try:
        pgid_i = int(pgid) if pgid else None
    except (TypeError, ValueError):
        pgid_i = None
    killed = False
    if pid_i or pgid_i:
        killed = _kill_orphaned_process(pid_i, pgid_i)
    return _set_job_fields(
        job_id,
        status="timeout",
        finished_at=_utc_now_iso(),
        duration_seconds=round(time.time() - started_or_enqueued, 3),
        error=f"runner watchdog marked stale {status} job after {timeout}s timeout (killed_process={killed})",
        stdout=job.get("stdout") or "",
        stderr=job.get("stderr") or "",
        subprocess_pid=None,
        subprocess_pgid=None,
    )


def _set_job_fields(job_id: str, **fields: Any) -> dict[str, Any]:
    with _JOBS_LOCK:
        job = _JOBS[job_id]
        job.update(fields)
        snapshot = dict(job)
    # Heartbeats are deliberately durable. A long blind/time-based probe may
    # produce no stdout for minutes; after a control-plane restart operators
    # must still be able to distinguish "process was alive" from "job hung".
    if (
        fields.get("status") in TERMINAL_STATES
        or "stdout" in fields
        or "finished_at" in fields
        or "subprocess_pid" in fields
        or "heartbeat_at" in fields
    ):
        _persist_job_record(snapshot)
    return snapshot


def _job_cancel_requested(job_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id) or {}
        return bool(job.get("cancel_requested"))


def _job_cancel_reason(job_id: str) -> str:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id) or {}
        return str(job.get("cancel_reason") or "cancelled_by_scan_control")


def _job_is_terminal(job_id: str) -> bool:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id) or {}
        return str(job.get("status") or "") in TERMINAL_STATES


def _get_job_record(job_id: str) -> dict[str, Any] | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if job:
        return _mark_stale_job_if_needed(job)

    job = _load_job_from_disk(job_id)
    if not job:
        return None
    with _JOBS_LOCK:
        _JOBS[str(job["job_id"])] = job
    return _mark_stale_job_if_needed(job)


def _attach_operational_context(job_id: str, tool: str, target: str) -> None:
    """Retrieve-and-operate (Fase 3): consulta o sidecar kali_rag e grava o
    contexto operacional no job. Best-effort por design: sidecar fora do ar =
    job segue sem contexto (mesma filosofia do proxy do httpx)."""
    rag_url = str(os.getenv("KALI_RAG_URL", "http://kali_rag:8099")).rstrip("/")
    timeout = float(os.getenv("KALI_RAG_RETRIEVE_TIMEOUT", "2.5"))
    try:
        import urllib.request

        payload = json.dumps({"tool": tool, "target": target, "limit": 5}).encode()
        request = urllib.request.Request(
            f"{rag_url}/retrieve",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode())
        context = dict(data.get("operational_context") or {})
        context["_meta"] = {
            "latency_ms": data.get("latency_ms"),
            "mode": data.get("mode"),
            "within_budget": data.get("within_budget"),
        }
        _set_job_fields(job_id, operational_context=context)
    except Exception:
        # Indisponível/timeout: executar sem contexto é o comportamento padrão.
        pass


def _new_job_record(req: JobRequest, profile: dict[str, Any]) -> dict[str, Any]:
    timeout = int(req.timeout or profile.get("timeout") or DEFAULT_TIMEOUT)
    heartbeat_interval = max(1, int(profile.get("heartbeat_interval") or DEFAULT_HEARTBEAT_INTERVAL))
    silence_timeout = max(0, int(profile.get("silence_timeout") or 0))
    return {
        "job_id": str(uuid.uuid4()),
        "profile": req.profile,
        "tool": profile.get("tool") or req.tool or req.profile,
        "target": req.target or (f"{len(req.targets)} targets" if req.targets else ""),
        "scan_id": req.scan_id,
        "status": "queued",
        "enqueued_at": _utc_now_iso(),
        "started_at": None,
        "finished_at": None,
        "duration_seconds": None,
        "return_code": None,
        "command": None,
        "stdout": None,
        "stderr": None,
        "parsed": None,
        "error": None,
        "workdir": None,
        "timeout": timeout,
        "heartbeat_at": None,
        "heartbeat_sequence": 0,
        "output_activity_at": None,
        "output_bytes": 0,
        "elapsed_seconds": None,
        "timeout_policy": {
            "hard_timeout_seconds": timeout,
            "silence_timeout_seconds": silence_timeout,
            "heartbeat_interval_seconds": heartbeat_interval,
            "silence_timeout_enabled": silence_timeout > 0,
        },
        # Durable input-coverage manifest.  Empty scanner output means "no
        # observation", not "input list unknown"; consumers need the exact
        # materialized set to qualify every target deterministically.
        "batch_targets": [],
        "batch_target_count": 0,
        "batch_target_file_sha256": None,
        "egress_context": {},
        "egress_observation": {},
    }


def _render_template(value: str, context: dict[str, str]) -> str:
    # Profiles may use either Python format placeholders ({host}) or the
    # operator-facing contract placeholders ({{domain}}, {{url}}, {{out}}).
    template = re.sub(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", r"{\1}", str(value))
    return template.format(**context)


def _inject_auth_headers(argv: list[str], auth_headers: dict[str, str], tool: str) -> list[str]:
    """Inject authentication headers into supported tool commands.

    Different tools use different flags for headers:
      ffuf, gobuster, nuclei, httpx, feroxbuster, wfuzz, dirsearch, curl,
      katana, gospider: -H "Key: Value" (repeatable)
      hakrawler: single -h flag, pairs joined by ";;" (verified against the
      installed binary's own -h usage text, not "-H" nor repeatable)
      sqlmap: --header="Key: Value"  OR  --cookie="..." for cookies
      dalfox: --header "Key: Value"
      wpscan: --headers "Key: Value"
    """
    if not auth_headers:
        return argv
    tool_lower = tool.lower().strip()
    headers_pairs = [f"{k}: {v}" for k, v in auth_headers.items() if v]
    if not headers_pairs:
        return argv

    new_argv = list(argv)

    # Tools that use -H "Key: Value" syntax
    H_SYNTAX = {
        "ffuf", "gobuster", "nuclei", "httpx", "feroxbuster", "wfuzz", "dirsearch", "curl",
        "katana", "gospider",
    }
    # Tools that use --header
    LONG_HEADER_SYNTAX = {"sqlmap", "dalfox"}
    # Tools that use --headers (plural, with all in one)
    HEADERS_SYNTAX = {"wpscan"}
    # hakrawler: single "-h" flag, all pairs joined by ";;"
    HAKRAWLER_SYNTAX = {"hakrawler"}

    if tool_lower in HAKRAWLER_SYNTAX:
        new_argv.extend(["-h", ";;".join(headers_pairs)])
    elif tool_lower in H_SYNTAX or any(tool_lower.startswith(t) for t in H_SYNTAX):
        for pair in headers_pairs:
            new_argv.extend(["-H", pair])
    elif tool_lower in LONG_HEADER_SYNTAX:
        if tool_lower == "sqlmap":
            # sqlmap special-cases Cookie via --cookie
            cookie_val = auth_headers.get("Cookie") or auth_headers.get("cookie")
            other = {k: v for k, v in auth_headers.items() if k.lower() != "cookie" and v}
            if cookie_val:
                new_argv.append(f"--cookie={cookie_val}")
            if other:
                # --headers="Header1: v1\nHeader2: v2"
                joined = "\\n".join(f"{k}: {v}" for k, v in other.items())
                new_argv.append(f'--headers={joined}')
        else:  # dalfox
            for pair in headers_pairs:
                new_argv.extend(["--header", pair])
    elif tool_lower in HEADERS_SYNTAX:
        joined = ",".join(headers_pairs)
        new_argv.extend(["--headers", joined])
    # For unsupported tools, leave argv unchanged.
    return new_argv


def _outbound_proxy_value(env_vars: dict[str, str]) -> str:
    proxy = (
        env_vars.get("KALI_OUTBOUND_PROXY")
        or env_vars.get("HTTPS_PROXY")
        or env_vars.get("HTTP_PROXY")
        or env_vars.get("https_proxy")
        or env_vars.get("http_proxy")
        or ""
    ).strip()
    if proxy.lower() in {"0", "false", "none", "off", "direct", "disabled"}:
        return ""
    return proxy


def _proxy_connectable(proxy: str) -> bool:
    parsed = urlparse(proxy)
    host = parsed.hostname
    if not host:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 1080 if parsed.scheme.startswith("socks") else 80)
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _inject_outbound_proxy(argv: list[str], env_vars: dict[str, str], tool: str) -> list[str]:
    tool_lower = tool.lower().strip()
    if tool_lower not in {"wafw00f"}:
        return argv
    if _argv_proxy_value(argv):
        return argv
    if _argv_targets_internal(argv):
        return argv
    proxy = _outbound_proxy_value(env_vars)
    if not proxy or not _proxy_connectable(proxy):
        return argv
    return [*argv, "--proxy", proxy]


def _argv_targets_internal(argv: list[str]) -> bool:
    """Alvo interno/lab (IP privado/loopback ou nome docker-only): proxy de
    egress externo nunca o alcança — injetá-lo derruba probes válidos
    (scan #21: wafw00f/httpx via proxy contra juiceshop.easm.local)."""
    import ipaddress

    hosts: list[str] = []
    for part in argv:
        text = str(part or "")
        if "://" not in text:
            continue
        host = urlparse(text).hostname or ""
        if host:
            hosts.append(host)
    if not hosts:
        return False
    for host in hosts:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
            if not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
                return False
        except (OSError, ValueError):
            continue  # nome docker-only -> interno
    return True


def _redact_secrets_from_command(command: str, auth_headers: dict[str, str] | None) -> str:
    """The rendered command string is written to command.txt and surfaced via
    job-status observability -- it must never carry the raw session
    credential _inject_auth_headers baked into argv for the subprocess
    itself. Redacts only the concrete header VALUES that were actually
    injected; the real argv used to launch the subprocess is untouched."""
    if not auth_headers:
        return command
    redacted = command
    for value in auth_headers.values():
        if value and len(value) >= 4:
            redacted = redacted.replace(value, "***REDACTED***")
    return redacted


def _ensure_bas_proxychains_conf(env_vars: dict[str, str]) -> str | None:
    """BAS profiles route through a per-job SOCKS5 tunnel whose address
    varies by which BasAgent was selected (bas_agent_stub, or a real agent
    installed elsewhere) -- bas_dispatcher.py passes the target as
    env_vars["BAS_TUNNEL_HOST"]/["BAS_TUNNEL_PORT"]. proxychains-ng only
    accepts a literal IP for a proxy that's first/only in the chain
    (confirmed live: a bare hostname is rejected even with dynamic_chain +
    proxy_dns), so this resolves it once here in Python -- avoiding both a
    second DNS hop inside the profile's own shell command AND the
    {{name}}->{name} template pre-pass's brace collision that a shell-embedded
    getent/awk one-liner would hit if it were written into the YAML cmd
    instead. Returns None (profile falls back to whatever static path it
    hardcodes, if any) when no tunnel env vars were supplied for this job."""
    host = env_vars.get("BAS_TUNNEL_HOST")
    port = env_vars.get("BAS_TUNNEL_PORT")
    if not host or not port:
        return None
    try:
        resolved_ip = socket.gethostbyname(host)
    except OSError:
        resolved_ip = host  # already a literal IP, or unresolvable -- let proxychains report the failure
    conf_path = f"/tmp/bas_dynamic_proxychains_{os.getpid()}_{uuid.uuid4().hex[:8]}.conf"
    with open(conf_path, "w", encoding="utf-8") as fh:
        fh.write(
            "dynamic_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n"
            f"[ProxyList]\nsocks5 {resolved_ip} {port}\n"
        )
    return conf_path


def _build_command(
    profile: dict[str, Any],
    target: str,
    extra_args: list[str],
    workdir: Path | None = None,
    target_file: Path | None = None,
    env_vars: dict[str, str] | None = None,
) -> list[str]:
    """Materialize the argv for a profile. Profile spec:
        tool: subfinder
        cmd:  ["subfinder", "-d", "{host}", "-silent"]
        timeout: 300
    """
    raw_cmd = profile.get("cmd") or []
    raw = shlex.split(raw_cmd) if isinstance(raw_cmd, str) else list(raw_cmd)
    if not raw:
        raise ValueError(f"profile {profile.get('source_file')} missing 'cmd'")
    needs_host_ip = any(_template_needs_host_ip(str(part)) for part in raw)
    context = _target_context(
        target,
        workdir=workdir,
        target_file=target_file,
        resolve_ip=needs_host_ip,
    )
    for key, value in (env_vars or {}).items():
        context[f"env_{key}"] = str(value)
    materialized = [_render_template(str(part), context) for part in raw]
    materialized.extend(str(a) for a in (extra_args or []))
    return materialized


def _target_context(
    target: str,
    workdir: Path | None = None,
    target_file: Path | None = None,
    resolve_ip: bool = False,
) -> dict[str, str]:
    raw = str(target or "").strip()
    has_scheme = "://" in raw
    parsed = urlparse(raw if has_scheme else f"http://{raw}")
    host = parsed.hostname or raw.replace("http://", "").replace("https://", "").split("/")[0]
    port = str(parsed.port or "")
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    scheme = parsed.scheme if has_scheme else _probe_live_scheme(host)
    path = parsed.path or ""
    query = parsed.query or ""
    url = urlunparse((scheme, netloc, path, "", query, ""))
    https_url = urlunparse(("https", netloc, path, "", query, ""))
    host_ip = _resolve_host_ip(host) if resolve_ip else host
    context = {
        "target": raw,
        "url": url,
        "https_url": https_url,
        "host": host,
        "host_ip": host_ip,
        "domain": host,
        "subdomain": host,
        "netloc": netloc,
        "port": port,
        "scheme": scheme,
        "path": raw,
        "out": str(workdir or WORKSPACE),
        "target_file": str(target_file or ""),
        **{f"env_{key}": value for key, value in os.environ.items()},
    }
    for env_name in (
        "SHODAN_API_KEY",
        "SCAN_AUTH_USERNAME",
        "SCAN_AUTH_PASSWORD",
        "SCAN_AUTH_USERLIST",
        "SCAN_AUTH_PASSLIST",
        "SCAN_AUTH_PROTOCOL",
        "SCAN_JWT_TOKEN",
        "SCAN_FUZZ_PARAM",
        "SCAN_FUZZ_POST_DATA",
        "SCAN_FUZZ_CONTENT_TYPE",
        "SCAN_HTTP_METHOD",
    ):
        context.setdefault(f"env_{env_name}", "")
    if not context.get("env_SCAN_FUZZ_CONTENT_TYPE", "").strip():
        context["env_SCAN_FUZZ_CONTENT_TYPE"] = "application/x-www-form-urlencoded"
    if not context.get("env_SCAN_HTTP_METHOD", "").strip():
        context["env_SCAN_HTTP_METHOD"] = "POST"
    return context


_SCHEME_PROBE_CACHE: dict[str, tuple[str, float]] = {}
_SCHEME_PROBE_CACHE_TTL = 300.0
_SCHEME_PROBE_LOCK = threading.Lock()


def _probe_live_scheme(host: str, timeout: float = 2.0) -> str:
    """TCP-connect probe to pick a scheme when the caller passed a bare host.

    Previously `_target_context` always defaulted to "http" when no scheme was
    given, regardless of whether the host was HTTPS-only. This was the direct
    cause of curl-headers (and other {{url}}-based tools) failing on ~77% of
    targets on a live scan: `curl --max-time 60 http://host` hangs the full
    60s (curl exit 28) on a host that only answers on 443, since nothing is
    listening on 80. A plain TCP connect (no TLS handshake needed) to 443 is
    enough to tell "port open" from "port closed/filtered" cheaply. Falls back
    to "http" (the old default) if the probe itself errors, so behavior for a
    genuinely http-only or unreachable host is unchanged. Cached briefly per
    host since a single job can resolve the same target's context more than
    once (command build, stdin template, scheme-promotion check).
    """
    now = time.monotonic()
    with _SCHEME_PROBE_LOCK:
        cached = _SCHEME_PROBE_CACHE.get(host)
        if cached and now - cached[1] < _SCHEME_PROBE_CACHE_TTL:
            return cached[0]
    scheme = "http"
    for port, candidate in ((443, "https"), (80, "http")):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                scheme = candidate
                break
        except Exception:
            continue
    with _SCHEME_PROBE_LOCK:
        _SCHEME_PROBE_CACHE[host] = (scheme, now)
    return scheme


def _resolve_host_ip(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        result = subprocess.run(
            ["getent", "ahosts", host],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in (result.stdout or "").splitlines():
            candidate = line.split()[0] if line.split() else ""
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
    except Exception:
        pass
    socket.setdefaulttimeout(5)
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            candidate = str(info[4][0])
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
    except OSError:
        return host
    return host


def _template_needs_host_ip(template: str) -> bool:
    return "{host_ip}" in template or "{{host_ip}}" in template


def _materialize_template(
    template: str | None,
    target: str,
    workdir: Path | None = None,
) -> str | None:
    if template is None:
        return None
    raw_template = str(template)
    return _render_template(
        raw_template,
        _target_context(
            target,
            workdir=workdir,
            resolve_ip=_template_needs_host_ip(raw_template),
        ),
    )


def _target_validation_error(profile: dict[str, Any], target: str) -> str:
    target_type = str(profile.get("target_type") or "").strip().lower()
    if target_type in {"resolved_ip", "ip"}:
        context = _target_context(target, resolve_ip=True)
        host = context.get("host", "")
        host_ip = context.get("host_ip", "")
        try:
            ipaddress.ip_address(host_ip)
        except ValueError:
            return f"target_type {target_type} requires a resolvable IP for host: {host}"
        return ""
    if target_type in {"target_list", "targets_file"}:
        return ""
    if target_type != "local_path":
        return ""
    raw = str(target or "").strip()
    if not raw:
        return "target_type local_path requires a non-empty directory path"
    candidate = Path(raw).expanduser()
    if not candidate.exists():
        return f"target_type local_path requires an existing directory: {candidate}"
    if not candidate.is_dir():
        return f"target_type local_path requires a directory, got file: {candidate}"
    # KALI-003: without this, an operator-supplied source_path pointing
    # anywhere on the container filesystem (/etc, /app, /opt/tools, ...) gets
    # fed straight into gitleaks/trufflehog/semgrep/bandit/trivy, which then
    # exfiltrate whatever they find there into Finding/Evidence rows. The
    # container has no bind mount for external source code other than
    # WORKSPACE (see docker-compose.yml's kali_runner volumes), so any real
    # "mounted source or extracted repository artifact" (per these profiles'
    # own descriptions) already lives under WORKSPACE — confining to it
    # formalizes what should already be true rather than restricting a real
    # use case.
    resolved = candidate.resolve()
    workspace_resolved = WORKSPACE.resolve()
    if resolved != workspace_resolved and not resolved.is_relative_to(workspace_resolved):
        return f"target_type local_path must be confined under {workspace_resolved}: got {resolved}"
    return ""


def _parse_output(profile: dict[str, Any], stdout: str) -> Any:
    """Best-effort parse based on profile.parser (json|lines|raw)."""
    parser = (profile.get("parser") or "raw").lower()
    if parser == "json":
        try:
            return json.loads(stdout) if stdout.strip() else None
        except json.JSONDecodeError:
            return None
    if parser == "jsonl":
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out
    if parser == "lines":
        return [l for l in stdout.splitlines() if l.strip()]
    if parser == "zap_json":
        # Extract the JSON block between [ZAP-REPORT-START] and [ZAP-REPORT-END]
        try:
            start_marker = "[ZAP-REPORT-START]"
            end_marker = "[ZAP-REPORT-END]"
            start_idx = stdout.find(start_marker)
            end_idx = stdout.find(end_marker)
            if start_idx != -1 and end_idx != -1:
                json_block = stdout[start_idx + len(start_marker):end_idx].strip()
                return json.loads(json_block)
            # Fallback: try to find raw JSON in the output
            for line in stdout.splitlines():
                line = line.strip()
                if line.startswith("{") and "alerts" in line:
                    try:
                        return json.loads(line)
                    except json.JSONDecodeError:
                        continue
        except Exception:
            pass
        # Return raw lines if JSON extraction fails
        return {"alerts": [], "raw_output": stdout[:5000], "error": "zap_json parse failed"}
    return None


def _run_job(job_id: str, profile: dict[str, Any], req: JobRequest) -> None:
    """Worker thread — executes the tool, streams stdout/stderr to disk."""
    started = time.perf_counter()
    # Batch the two initial field writes (status=running + workdir) into one
    # lock acquisition instead of two.
    tool_name = str(profile.get("tool") or req.tool or req.profile)
    workdir = WORKSPACE / str(req.scan_id or "ad-hoc") / tool_name / job_id
    workdir.mkdir(parents=True, exist_ok=True)
    job = _set_job_fields(
        job_id,
        status="running",
        started_at=_utc_now_iso(),
        workdir=str(workdir),
    )
    if _job_cancel_requested(job_id):
        _set_job_fields(
            job_id,
            status="skipped",
            error=_job_cancel_reason(job_id),
            stdout="",
            stderr="",
            return_code=None,
        )
        return
    # Refresh tool_name from stored job record in case it differs from profile
    tool_name = str(job.get("tool") or tool_name)
    # Retrieve-and-operate (Fase 3): se o kali_rag respondeu antes do job
    # iniciar, materializa o contexto operacional no workdir para os wrappers
    # da ferramenta consumirem.
    op_context = job.get("operational_context")
    if isinstance(op_context, dict) and op_context:
        try:
            (workdir / "context.json").write_text(
                json.dumps(op_context, ensure_ascii=False)[:8192], encoding="utf-8"
            )
        except Exception:
            pass

    try:
        _set_job_fields(job_id, stage="checking_env")
        # Per-job env vars override process env for requires_env check and subprocess
        _job_env = {str(k): str(v) for k, v in (req.env_vars or {}).items() if str(v).strip()}
        missing_env = [
            str(name)
            for name in (profile.get("requires_env") or [])
            if not str(_job_env.get(str(name)) or os.getenv(str(name), "")).strip()
        ]
        if missing_env:
            _set_job_fields(
                job_id,
                status="skipped",
                return_code=0,
                command=f"{profile.get('tool') or req.profile} <requires_env:{','.join(missing_env)}>",
                stdout="",
                stderr=f"missing required environment: {', '.join(missing_env)}",
            )
            return

        _set_job_fields(job_id, stage="checking_required_scheme")
        required_schemes = {
            str(item).strip().lower()
            for item in (profile.get("requires_scheme") or [])
            if str(item).strip()
        }
        # Scheme promotion for TLS tools. The backend may send a bare hostname
        # OR an http:// URL, but TLS auditors (sslscan/testssl/nmap-ssl) need
        # https. Most HTTP sites also serve HTTPS on 443, so rewrite the scheme
        # to https instead of skipping — let the tool itself decide if TLS is up.
        if required_schemes:
            preferred = "https" if "https" in required_schemes else next(iter(required_schemes))
            _cur_scheme = _target_context(req.target).get("scheme", "").lower()
            if _cur_scheme not in required_schemes:
                if "://" in str(req.target):
                    # Rewrite the scheme: http://host/path → https://host/path
                    from urllib.parse import urlparse as _up, urlunparse as _uup
                    _p = _up(str(req.target))
                    req.target = _uup((preferred, _p.netloc, _p.path, _p.params, _p.query, _p.fragment))
                else:
                    req.target = f"{preferred}://{req.target}"
        _set_job_fields(job_id, stage="materializing_target_scheme")

        _set_job_fields(job_id, stage="validating_target")
        target_error = _target_validation_error(profile, req.target)
        if target_error:
            _set_job_fields(
                job_id,
                status="skipped",
                return_code=0,
                command=f"{profile.get('tool') or req.profile} <target_validation>",
                stdout="",
                stderr=target_error,
            )
            return

        # Tier 3: if a batch target list was provided, write it to disk so
        # profiles can reference it as {target_file}.  Only meaningful when the
        # profile's cmd actually contains {target_file}; otherwise it's ignored.
        batch_target_file: Path | None = None
        if req.targets:
            _set_job_fields(job_id, stage="writing_targets_file")
            batch_target_file = workdir / "targets.txt"
            materialized_targets = list(dict.fromkeys(
                str(t).strip() for t in req.targets if str(t).strip()
            ))
            target_file_text = "\n".join(materialized_targets)
            if target_file_text:
                target_file_text += "\n"
            batch_target_file.write_text(target_file_text, encoding="utf-8")
            _set_job_fields(
                job_id,
                batch_targets=materialized_targets,
                batch_target_count=len(materialized_targets),
                batch_target_file_sha256=hashlib.sha256(
                    target_file_text.encode("utf-8")
                ).hexdigest(),
            )

        _bas_conf_path = _ensure_bas_proxychains_conf(_job_env)
        if _bas_conf_path:
            _job_env["BAS_PROXYCHAINS_CONF"] = _bas_conf_path

        _set_job_fields(job_id, stage="building_command")
        argv = _build_command(
            profile,
            req.target,
            req.extra_args,
            workdir=workdir,
            target_file=batch_target_file,
            env_vars=_job_env,
        )
        # Inject authentication headers into supported tools (ffuf, curl, gobuster,
        # nuclei, httpx, wfuzz, sqlmap, dalfox, wpscan, feroxbuster, dirsearch).
        if req.auth_headers:
            _set_job_fields(job_id, stage="injecting_auth_headers")
            argv = _inject_auth_headers(argv, req.auth_headers, str(profile.get("tool") or ""))
        timeout = int(req.timeout or profile.get("timeout") or DEFAULT_TIMEOUT)
        _set_job_fields(job_id, stage="materializing_stdin")
        stdin_text = _materialize_template(profile.get("stdin_template"), req.target, workdir=workdir)
        _proc_env = _runtime_tool_env(_job_env)
        proxy_for_command = _outbound_proxy_value(_proc_env)
        argv = _inject_outbound_proxy(argv, _proc_env, str(profile.get("tool") or ""))
        command = " ".join(shlex.quote(a) for a in argv)
        command = _redact_secrets_from_command(command, req.auth_headers)
        if proxy_for_command:
            safe_proxy = _safe_proxy_value(proxy_for_command)
            command = command.replace(shlex.quote(proxy_for_command), shlex.quote(safe_proxy)).replace(proxy_for_command, safe_proxy)
        egress_context = _egress_context(argv, _proc_env, profile)
        _set_job_fields(job_id, stage="executing", command=command, egress_context=egress_context)

        executable = str(argv[0] or "")
        executable_exists = (
            bool(shutil.which(executable, path=_proc_env.get("PATH")))
            if os.sep not in executable
            else Path(executable).exists()
        )
        if not executable_exists:
            stderr = f"missing_tool_binary executable={executable} path={_proc_env.get('PATH', '')}"
            observation = {"mode": "not_executed", "source": "runner_preflight", "reason": "missing_tool_binary"}
            _set_job_fields(
                job_id,
                status="failed",
                command=command,
                return_code=127,
                stdout="",
                stderr=stderr,
                error=stderr,
                egress_context=egress_context,
                egress_observation=observation,
            )
            try:
                (workdir / "stderr.txt").write_text(stderr, encoding="utf-8")
                (workdir / "exit_code.txt").write_text("127", encoding="utf-8")
                (workdir / "command.txt").write_text(command, encoding="utf-8")
                (workdir / "egress_context.json").write_text(
                    json.dumps({"context": egress_context, "observation": observation}, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except Exception:
                pass
            return

        # ── Launch with Popen to capture PID for orphan-cleanup tracking ────────
        # start_new_session=True puts each tool in its own process group so we
        # can kill the whole group (incl. grandchildren) on cleanup/timeout.
        stdin_bytes = stdin_text.encode("utf-8") if stdin_text else None
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if stdin_bytes else None,
            start_new_session=True,   # own process group → pgid == pid at spawn
            cwd=str(workdir),
            env=_proc_env,
        )
        # Store PID and PGID in job record immediately so cleanup works on crash
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = proc.pid
        _set_job_fields(job_id, subprocess_pid=proc.pid, subprocess_pgid=pgid)

        # ── Process heartbeat + independent output activity ─────────────────
        # A live process is not the same thing as a chatty process. Blind SQLi,
        # OOB checks and scanners in quiet mode can legitimately emit nothing
        # for minutes. Persist a process heartbeat on a fixed cadence and treat
        # stdout/stderr activity as a separate signal. Silence termination is
        # opt-in per profile; the hard timeout is always profile-specific.
        if stdin_bytes and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_bytes)
            except Exception:
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

        _activity = [time.monotonic()]
        _activity_lock = threading.Lock()
        _stdout_chunks: list[bytes] = []
        _stderr_chunks: list[bytes] = []
        _output_bytes = [0]
        _output_activity_at = [None]

        def _pump(stream, sink: list[bytes], evidence_path: Path) -> None:
            try:
                # Unbuffered append makes partial evidence durable while the
                # process is running. A hard timeout or runner restart must not
                # erase the useful prefix of a long blind/time-based analysis.
                with evidence_path.open("ab", buffering=0) as evidence_stream:
                    while True:
                        # BufferedReader.read(4096) can wait for the whole
                        # buffer, hiding small progress messages. os.read
                        # returns as soon as any bytes are available.
                        chunk = os.read(stream.fileno(), 4096)
                        if not chunk:
                            break
                        evidence_stream.write(chunk)
                        with _activity_lock:
                            sink.append(chunk)
                            _activity[0] = time.monotonic()
                            _output_bytes[0] += len(chunk)
                            _output_activity_at[0] = _utc_now_iso()
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        stdout_evidence_path = workdir / "stdout.txt"
        stderr_evidence_path = workdir / "stderr.txt"
        _t_out = threading.Thread(
            target=_pump,
            args=(proc.stdout, _stdout_chunks, stdout_evidence_path),
            daemon=True,
        )
        _t_err = threading.Thread(
            target=_pump,
            args=(proc.stderr, _stderr_chunks, stderr_evidence_path),
            daemon=True,
        )
        _t_out.start()
        _t_err.start()

        heartbeat_interval = max(1, int(profile.get("heartbeat_interval") or DEFAULT_HEARTBEAT_INTERVAL))
        silence_limit = max(0, int(profile.get("silence_timeout") or 0))
        hard_ceiling = timeout
        wait_started = time.monotonic()
        next_heartbeat = wait_started
        heartbeat_sequence = 0
        timeout_policy = {
            "hard_timeout_seconds": hard_ceiling,
            "silence_timeout_seconds": silence_limit,
            "heartbeat_interval_seconds": heartbeat_interval,
            "silence_timeout_enabled": silence_limit > 0,
        }
        _set_job_fields(job_id, timeout_policy=timeout_policy)
        kill_reason: str | None = None
        cancelled_requested = False
        while True:
            if proc.poll() is not None:
                break
            if _job_cancel_requested(job_id):
                cancelled_requested = True
                kill_reason = _job_cancel_reason(job_id)
                break
            now = time.monotonic()
            with _activity_lock:
                idle_for = now - _activity[0]
                output_bytes = _output_bytes[0]
                output_activity_at = _output_activity_at[0]
            if now >= next_heartbeat:
                heartbeat_sequence += 1
                _set_job_fields(
                    job_id,
                    stage="running_tool",
                    heartbeat_at=_utc_now_iso(),
                    heartbeat_sequence=heartbeat_sequence,
                    output_activity_at=output_activity_at,
                    output_bytes=output_bytes,
                    elapsed_seconds=round(now - wait_started, 3),
                    timeout_policy=timeout_policy,
                )
                next_heartbeat = now + heartbeat_interval
            if silence_limit > 0 and idle_for > silence_limit:
                kill_reason = f"no_output_for_{int(idle_for)}s_silence_limit_{silence_limit}s"
                break
            if now - wait_started > hard_ceiling:
                kill_reason = f"hard_ceiling_{hard_ceiling}s_exceeded_despite_activity"
                break
            time.sleep(1.0)

        if kill_reason:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except Exception:
                proc.kill()
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
            _t_out.join(timeout=2)
            _t_err.join(timeout=2)
            _set_job_fields(job_id, subprocess_pid=None, subprocess_pgid=None)
            with _activity_lock:
                partial_stdout = b"".join(_stdout_chunks).decode("utf-8", errors="replace")
                partial_stderr = b"".join(_stderr_chunks).decode("utf-8", errors="replace")
            if cancelled_requested:
                _set_job_fields(
                    job_id,
                    status="skipped",
                    return_code=None,
                    error=kill_reason,
                    stdout=partial_stdout[-500_000:] if partial_stdout else "",
                    stderr=partial_stderr[-20_000:] if partial_stderr else "",
                )
                return
            raise subprocess.TimeoutExpired(
                cmd=argv,
                timeout=int(time.monotonic() - wait_started),
                output=partial_stdout,
                stderr=f"{kill_reason}\n{partial_stderr}",
            )

        _t_out.join(timeout=5)
        _t_err.join(timeout=5)
        _set_job_fields(job_id, subprocess_pid=None, subprocess_pgid=None)
        with _activity_lock:
            raw_stdout = b"".join(_stdout_chunks)
            raw_stderr = b"".join(_stderr_chunks)
            final_output_activity_at = _output_activity_at[0]
        if _job_is_terminal(job_id):
            return

        stdout = raw_stdout.decode("utf-8", errors="replace") if raw_stdout else ""
        stderr = raw_stderr.decode("utf-8", errors="replace") if raw_stderr else ""
        egress_observation = _egress_observation(stderr, egress_context)
        return_code = proc.returncode

        (workdir / "stdout.txt").write_text(stdout, encoding="utf-8", errors="replace")
        (workdir / "stderr.txt").write_text(stderr, encoding="utf-8", errors="replace")
        (workdir / "exit_code.txt").write_text(str(return_code), encoding="utf-8")
        (workdir / "command.txt").write_text(command, encoding="utf-8")
        (workdir / "egress_context.json").write_text(
            json.dumps({"context": egress_context, "observation": egress_observation}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        if _job_cancel_requested(job_id):
            _set_job_fields(
                job_id,
                command=command,
                status="skipped",
                return_code=None,
                stdout=stdout[-500_000:] if stdout else "",
                stderr=stderr[-20_000:] if stderr else "",
                error=_job_cancel_reason(job_id),
                egress_context=egress_context,
                egress_observation=egress_observation,
            )
            return

        parse_source = stdout
        output_file_template = profile.get("output_file")
        if output_file_template:
            output_file = Path(str(_materialize_template(str(output_file_template), req.target, workdir=workdir)))
            if output_file.exists() and output_file.is_file():
                try:
                    parse_source = output_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    parse_source = stdout

        parsed = _parse_output(profile, parse_source)
        if parsed is not None:
            try:
                (workdir / "parsed.json").write_text(
                    json.dumps(parsed, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            except Exception:  # noqa: BLE001
                pass

        allowed_return_codes = {int(c) for c in (profile.get("allowed_return_codes") or [0])}
        skipped_markers = [str(m).lower() for m in (profile.get("skip_if_output_contains") or [])]
        combined_lower = f"{stdout}\n{stderr}".lower()
        status = "done" if return_code in allowed_return_codes else "failed"
        if skipped_markers and any(marker in combined_lower for marker in skipped_markers):
            status = "skipped"

        # Cap raised to 500K for stdout (was 100K) because verbose scanners
        # like nikto/nuclei can emit >150K of useful output where the
        # critical `+` finding lines are at the *start*, not the end.
        # Truncating the head silently dropped 12+ findings/scan. The
        # parsers read all lines and only retain matches, so larger buffers
        # are safe; stderr stays at 20K (mostly progress/errors).
        _set_job_fields(
            job_id,
            command=command,
            status=status,
            return_code=return_code,
            stdout=stdout[-500_000:] if stdout else "",
            stderr=stderr[-20_000:] if stderr else "",
            parsed=parsed,
            egress_context=egress_context,
            egress_observation=egress_observation,
            output_activity_at=final_output_activity_at,
            output_bytes=len(raw_stdout) + len(raw_stderr),
            elapsed_seconds=round(time.monotonic() - wait_started, 3),
        )
    except subprocess.TimeoutExpired as exc:
        timeout_stdout = str(exc.stdout or "")
        timeout_stderr = str(exc.stderr or "")
        try:
            (workdir / "stdout.txt").write_text(timeout_stdout, encoding="utf-8", errors="replace")
            (workdir / "stderr.txt").write_text(timeout_stderr, encoding="utf-8", errors="replace")
            (workdir / "command.txt").write_text(command, encoding="utf-8")
            (workdir / "timeout.txt").write_text(
                f"timeout after {exc.timeout}s\n",
                encoding="utf-8",
            )
        except OSError:
            pass
        _set_job_fields(
            job_id,
            command=command,
            status="timeout",
            error=f"timeout after {exc.timeout}s",
            stdout=timeout_stdout,
            stderr=timeout_stderr,
            output_activity_at=_utc_now_iso() if timeout_stdout or timeout_stderr else None,
            output_bytes=len(timeout_stdout.encode("utf-8")) + len(timeout_stderr.encode("utf-8")),
            elapsed_seconds=float(exc.timeout),
        )
    except Exception as exc:  # noqa: BLE001
        _set_job_fields(job_id, status="failed", error=f"{type(exc).__name__}: {exc}")
    finally:
        # Batch finished_at + duration into one call; persist because finished_at
        # should survive a restart even if status was already written.
        _set_job_fields(
            job_id,
            finished_at=_utc_now_iso(),
            duration_seconds=round(time.perf_counter() - started, 3),
        )


def _run_job_safely(job_id: str, profile: dict[str, Any], req: JobRequest) -> None:
    try:
        _run_job(job_id, profile, req)
    except Exception as exc:  # noqa: BLE001
        _set_job_fields(
            job_id,
            status="failed",
            error=f"uncaught runner error {type(exc).__name__}: {exc}",
            finished_at=_utc_now_iso(),
        )
    finally:
        # Fase 4 — push de resultado: empurra o status terminal para o callback
        # do backend (wake-up leve em Redis), eliminando janelas de polling.
        if req.callback_url:
            threading.Thread(
                target=_push_terminal_status,
                args=(job_id, req.callback_url, req.callback_token, req.scan_id),
                name=f"push-{job_id[:8]}",
                daemon=True,
            ).start()


def _push_terminal_status(
    job_id: str, callback_url: str, callback_token: Optional[str], scan_id: Optional[int]
) -> None:
    """POST leve com o status terminal do job. Fire-and-forget: falha no push
    só significa que o poller descobre pelo caminho antigo (polling)."""
    import urllib.request

    job = _get_job_record(job_id)
    status = str((job or {}).get("status") or "")
    if status not in TERMINAL_STATES:
        return
    try:
        payload = json.dumps({"job_id": job_id, "status": status, "scan_id": scan_id}).encode()
        request = urllib.request.Request(
            callback_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-Internal-Token": str(callback_token or ""),
            },
        )
        with urllib.request.urlopen(request, timeout=5):
            pass
    except Exception:
        pass


def _cleanup_old_workspace(ttl_hours: int = WORKSPACE_TTL_HOURS) -> dict[str, int]:
    """Delete job work-dirs and JSON records older than ttl_hours.

    Only removes entries that are not in VOLATILE_JOB_STATES (queued/running)
    so that an in-progress job's files are never touched.
    """
    cutoff = time.time() - ttl_hours * 3600
    removed_dirs = removed_jsons = 0

    # Collect job_ids that are still active so we never delete their files.
    with _JOBS_LOCK:
        active_ids = {jid for jid, j in _JOBS.items() if j.get("status") in VOLATILE_JOB_STATES}

    # Remove stale .runner_jobs JSON files.
    for json_path in list(JOBS_DIR.glob("*.json")):
        if json_path.stem in active_ids:
            continue
        try:
            if json_path.stat().st_mtime < cutoff:
                json_path.unlink(missing_ok=True)
                removed_jsons += 1
        except OSError:
            pass

    # Remove stale per-scan/tool/job_id work directories.
    for scan_dir in WORKSPACE.iterdir():
        if scan_dir.name.startswith(".") or not scan_dir.is_dir():
            continue
        for tool_dir in scan_dir.iterdir():
            if not tool_dir.is_dir():
                continue
            for job_dir in tool_dir.iterdir():
                if not job_dir.is_dir() or job_dir.name in active_ids:
                    continue
                try:
                    if job_dir.stat().st_mtime < cutoff:
                        import shutil as _shutil
                        _shutil.rmtree(job_dir, ignore_errors=True)
                        removed_dirs += 1
                except OSError:
                    pass

    # Evict cleaned-up job_ids from the in-memory cache.
    if removed_jsons:
        with _JOBS_LOCK:
            stale = [jid for jid in list(_JOBS) if jid not in active_ids
                     and not (JOBS_DIR / f"{jid}.json").exists()]
            for jid in stale:
                _JOBS.pop(jid, None)

    print(f"[cleanup] removed {removed_dirs} job dirs, {removed_jsons} JSON records (ttl={ttl_hours}h)")
    return {"removed_dirs": removed_dirs, "removed_jsons": removed_jsons}


def _schedule_periodic_cleanup(interval_hours: int = 6) -> None:
    """Run _cleanup_old_workspace every interval_hours using a daemon timer thread."""
    def _run():
        _cleanup_old_workspace()
        t = threading.Timer(interval_hours * 3600, _run)
        t.daemon = True
        t.start()
    t = threading.Timer(interval_hours * 3600, _run)
    t.daemon = True
    t.start()


# Run cleanup at startup to reclaim disk from previous container runs,
# then schedule periodic cleanup every 6 hours.
_cleanup_old_workspace()
_schedule_periodic_cleanup(interval_hours=int(os.getenv("KALI_CLEANUP_INTERVAL_HOURS", "6")))


# ── FastAPI surface ──────────────────────────────────────────────────────────
app = FastAPI(title="ScriptKidd.o Kali Runner", version="1.0.0")


@app.get("/health")
@app.get("/healthz")
def healthz() -> dict[str, Any]:
    with _JOBS_LOCK:
        jobs_snapshot = list(_JOBS.values())
    for job in jobs_snapshot:
        _mark_stale_job_if_needed(job)
    with _JOBS_LOCK:
        active_jobs = sum(1 for j in _JOBS.values() if j["status"] in VOLATILE_JOB_STATES)
        total_jobs = len(_JOBS)
    return {
        "status": "ok",
        "profiles_loaded": len(PROFILES),
        "kali_tools_detected": len(_discover_kali_tools()),
        "active_jobs": active_jobs,
        "total_jobs": total_jobs,
        "workspace": str(WORKSPACE),
    }


@app.post("/cleanup")
def trigger_cleanup(ttl_hours: int = WORKSPACE_TTL_HOURS) -> dict[str, Any]:
    """Delete job dirs and JSON records older than ttl_hours (default: KALI_WORKSPACE_TTL_HOURS)."""
    result = _cleanup_old_workspace(ttl_hours=ttl_hours)
    return {"status": "ok", **result}


@app.get("/profiles")
def list_profiles() -> dict[str, Any]:
    def _profile_payload(name: str, spec: dict[str, Any]) -> dict[str, Any]:
        command = list(spec.get("cmd") or [])
        executable = str(command[0] if command else spec.get("tool", name))
        executable_path = shutil.which(executable)
        return {
            "tool": spec.get("tool", name),
            "category": spec.get("category"),
            "phase": spec.get("phase"),
            "description": spec.get("description"),
            "timeout": spec.get("timeout", DEFAULT_TIMEOUT),
            "heartbeat_interval": spec.get("heartbeat_interval", DEFAULT_HEARTBEAT_INTERVAL),
            "silence_timeout": spec.get("silence_timeout", 0),
            "source": spec.get("source_file"),
            "command": command,
            "command_executable": executable,
            "command_executable_available": bool(executable_path),
            "command_executable_path": executable_path,
        }

    return {
        "count": len(PROFILES),
        "profiles": {
            name: _profile_payload(name, spec)
            for name, spec in PROFILES.items()
        },
    }


# ── Typed contract per profile ───────────────────────────────────────────────
# What a genuine MCP tool schema would carry — params derived from the
# {placeholder}/{{placeholder}} tokens each profile's cmd actually uses, plus
# the shape POST /jobs + GET /jobs/{id}/result always return. This is additive
# (GET /profiles above is untouched, mcp-server keeps consuming it as-is) —
# a typed contract layer on top of the existing profile catalog, not a
# rewrite of it.
_PLACEHOLDER_RE = re.compile(r"\{\{?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}?\}")

_PARAM_DESCRIPTIONS = {
    "target": "Raw target as submitted (host, URL, or IP)",
    "url": "Normalized http(s) URL for the target",
    "https_url": "Target URL forced to https",
    "host": "Hostname or IP, no scheme/path/port",
    "host_ip": "Resolved IP of host (only when the profile needs it)",
    "domain": "Alias for host",
    "subdomain": "Alias for host",
    "netloc": "host[:port]",
    "port": "Target port, if present in the URL",
    "scheme": "http or https",
    "path": "Same as target (kept for profile compatibility)",
    "out": "Job workdir — where evidence files are written",
    "target_file": "Path to the materialized batch-target list, for profiles that scan multiple targets in one run",
}


def _profile_parameters(command: list[str]) -> list[dict[str, str]]:
    seen: dict[str, None] = {}
    for token in command:
        for match in _PLACEHOLDER_RE.finditer(str(token)):
            name = match.group(1)
            if name.startswith("env_"):
                continue
            seen.setdefault(name, None)
    return [
        {"name": name, "description": _PARAM_DESCRIPTIONS.get(name, "Runner-resolved value")}
        for name in seen
    ]


@app.get("/profiles/typed")
def list_typed_profiles() -> dict[str, Any]:
    def _typed_payload(name: str, spec: dict[str, Any]) -> dict[str, Any]:
        command = list(spec.get("cmd") or [])
        return {
            "name": name,
            "tool": spec.get("tool", name),
            "category": spec.get("category"),
            "phase": spec.get("phase"),
            "description": spec.get("description"),
            "parameters": _profile_parameters(command),
            "timeout_seconds": spec.get("timeout", DEFAULT_TIMEOUT),
            "heartbeat_interval_seconds": spec.get("heartbeat_interval", DEFAULT_HEARTBEAT_INTERVAL),
            "silence_timeout_seconds": spec.get("silence_timeout", 0),
            "result_schema": {
                "status": "queued | running | done | failed | timeout | skipped",
                "exit_code": "int",
                "stdout": "str (full output, truncated at 500KB in the API response — full text always on disk)",
                "parsed": "tool-specific structured object, shape depends on the profile's parser",
            },
        }

    return {
        "count": len(PROFILES),
        "profiles": [_typed_payload(name, spec) for name, spec in sorted(PROFILES.items())],
    }


@app.get("/tools")
def list_kali_tools() -> dict[str, Any]:
    tools = _discover_kali_tools()
    profiles_by_tool: dict[str, list[str]] = {}
    for profile_name, spec in PROFILES.items():
        profiles_by_tool.setdefault(str(spec.get("tool") or profile_name), []).append(profile_name)
        cmd = list(spec.get("cmd") or [])
        if cmd:
            profiles_by_tool.setdefault(str(cmd[0]), []).append(profile_name)
    return {
        "count": len(tools),
        "tools": [
            {
                "name": name,
                "path": path,
                "profiles": sorted(profiles_by_tool.get(name, [])),
                "profiled": bool(profiles_by_tool.get(name)),
            }
            for name, path in sorted(tools.items())
        ],
    }


def _discover_kali_tools() -> dict[str, str]:
    ignored = {
        "python", "python3", "pip", "pip3", "sh", "bash", "dash", "env",
        "cat", "cp", "mv", "rm", "ls", "find", "grep", "awk", "sed",
    }
    out: dict[str, str] = {}
    for raw_dir in os.getenv("PATH", "").split(":"):
        directory = Path(raw_dir)
        if not directory.exists() or not directory.is_dir():
            continue
        for item in directory.iterdir():
            try:
                if not item.is_file() or not os.access(item, os.X_OK):
                    continue
            except OSError:
                continue
            name = item.name
            if name in ignored or name.startswith(("python", "pip")):
                continue
            out.setdefault(name, str(item))
    return out


@app.post("/profiles/reload")
def reload_profiles() -> dict[str, Any]:
    global PROFILES  # noqa: PLW0603
    PROFILES = _load_profiles()
    return {"reloaded": True, "count": len(PROFILES)}


# ── Tool modules (click-to-install) ──────────────────────────────────────────
# Heavy tools (Go/pipx/git/binary) live outside the base image and are installed
# on demand into TOOLS_PREFIX (a persistent volume on PATH). See modules.yaml.
TOOLS_PREFIX = Path(os.getenv("TOOLS_PREFIX", "/opt/tools"))
MODULES_FILE = Path(__file__).parent / "modules.yaml"
MODULES_STATE_FILE = TOOLS_PREFIX / ".modules_state.json"
MODULE_STEP_TIMEOUT = int(os.getenv("KALI_MODULE_STEP_TIMEOUT", "1800"))
MAX_MODULE_LOG_LINES = 2000

_MODULES_LOCK = threading.Lock()
# id -> {status, current_step, step_index, total_steps, log:[str], started_at, finished_at, error}
_MODULE_RUNS: dict[str, dict[str, Any]] = {}


def _load_modules() -> dict[str, dict[str, Any]]:
    if not MODULES_FILE.exists():
        return {}
    try:
        data = yaml.safe_load(MODULES_FILE.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001
        print(f"[modules] failed to load {MODULES_FILE}: {exc}")
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)}


MODULES: dict[str, dict[str, Any]] = _load_modules()


def _module_env() -> dict[str, str]:
    env = os.environ.copy()
    prefix = str(TOOLS_PREFIX)
    env["TOOLS_PREFIX"] = prefix
    env["GOBIN"] = f"{prefix}/bin"
    env.setdefault("GOPATH", "/root/go")
    env["GOFLAGS"] = "-mod=mod"
    env["PIPX_HOME"] = f"{prefix}/pipx"
    env["PIPX_BIN_DIR"] = f"{prefix}/bin"
    env["GEM_HOME"] = f"{prefix}/gems"
    env["GEM_PATH"] = f"{prefix}/gems"
    env["DEBIAN_FRONTEND"] = "noninteractive"
    extra = f"{prefix}/bin:{prefix}/gems/bin"
    env["PATH"] = f"{extra}:{env.get('PATH', '')}"
    return env


def _runtime_tool_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Environment used by tool jobs.

    Click-installed tools live in /opt/tools/bin.  Module installation already
    exported that PATH, but tool execution used the raw container environment,
    so a healthy module could still fail at runtime with "command not found".
    """
    env = _module_env()
    if extra_env:
        env.update(extra_env)
    return env


def _safe_proxy_value(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        if parsed.hostname and parsed.username:
            netloc = parsed.hostname
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))
    except Exception:
        pass
    return raw


def _argv_proxy_value(argv: list[str]) -> str:
    for index, token in enumerate(argv):
        if token in {"-proxy", "--proxy"} and index + 1 < len(argv):
            return str(argv[index + 1] or "")
        if token.startswith("-proxy=") or token.startswith("--proxy="):
            return token.split("=", 1)[1]
    return ""


def _egress_context(argv: list[str], env: dict[str, str], profile: dict[str, Any]) -> dict[str, Any]:
    command_proxy = _argv_proxy_value(argv)
    proxy_candidate = (
        env.get("KALI_OUTBOUND_PROXY")
        or env.get("HTTPS_PROXY")
        or env.get("HTTP_PROXY")
        or env.get("https_proxy")
        or env.get("http_proxy")
        or ""
    )
    wrapper_used = any("httpx_proxy_wrapper.py" in str(part) for part in argv)
    direct_only = str(proxy_candidate).strip().lower() in {"0", "false", "none", "off", "direct", "disabled"}
    return {
        "network_namespace": "kali_runner_container",
        "tool": str(profile.get("tool") or ""),
        "profile": str(profile.get("source_file") or ""),
        "wrapper": "httpx_proxy_wrapper" if wrapper_used else "",
        "wrapper_used": wrapper_used,
        "proxy_candidate": "" if direct_only else _safe_proxy_value(proxy_candidate),
        "command_proxy": _safe_proxy_value(command_proxy),
        "http_proxy_env_present": bool(str(env.get("HTTP_PROXY") or "").strip()),
        "https_proxy_env_present": bool(str(env.get("HTTPS_PROXY") or "").strip()),
        "kali_outbound_proxy_present": bool(str(env.get("KALI_OUTBOUND_PROXY") or "").strip()) and not direct_only,
        "no_proxy": str(env.get("NO_PROXY") or ""),
        "egress_mode_declared": (
            "proxy" if command_proxy else
            "proxy_candidate" if wrapper_used and proxy_candidate and not direct_only else
            "direct"
        ),
    }


def _egress_observation(stderr: str, context: dict[str, Any]) -> dict[str, Any]:
    text = str(stderr or "")
    if "httpx_proxy_wrapper proxy_enabled" in text:
        match = re.search(r"httpx_proxy_wrapper proxy_enabled proxy=([^\\s]+)", text)
        return {
            "mode": "proxy",
            "source": "httpx_proxy_wrapper",
            "proxy": _safe_proxy_value(match.group(1) if match else context.get("proxy_candidate")),
        }
    if "httpx_proxy_wrapper proxy_unreachable" in text:
        match_proxy = re.search(r"httpx_proxy_wrapper proxy_unreachable proxy=([^\\s]+)", text)
        match_reason = re.search(r"reason=(.*?)\\s+fallback=direct", text)
        return {
            "mode": "fallback_direct",
            "source": "httpx_proxy_wrapper",
            "proxy": _safe_proxy_value(match_proxy.group(1) if match_proxy else context.get("proxy_candidate")),
            "reason": match_reason.group(1) if match_reason else "proxy_unreachable",
        }
    if "httpx_proxy_wrapper proxy_response_contaminated" in text:
        match_proxy = re.search(r"httpx_proxy_wrapper proxy_response_contaminated proxy=([^\\s]+)", text)
        match_rows = re.search(r"blocked_rows=(\\d+)", text)
        return {
            "mode": "fallback_direct",
            "source": "httpx_proxy_wrapper",
            "proxy": _safe_proxy_value(match_proxy.group(1) if match_proxy else context.get("proxy_candidate")),
            "reason": "proxy_response_contaminated",
            "blocked_rows": int(match_rows.group(1)) if match_rows else None,
        }
    if context.get("command_proxy"):
        return {"mode": "proxy", "source": "command_arg", "proxy": context.get("command_proxy")}
    if context.get("wrapper_used") and context.get("proxy_candidate"):
        return {"mode": "proxy_candidate_unobserved", "source": "httpx_proxy_wrapper"}
    return {"mode": "direct", "source": "runner_env"}


def _ensure_tools_dirs() -> None:
    for sub in ("bin", "pipx", "gems", "src", "venvs"):
        (TOOLS_PREFIX / sub).mkdir(parents=True, exist_ok=True)


def _module_installed(spec: dict[str, Any]) -> bool:
    provides = spec.get("provides") or []
    if not provides:
        return False
    runtime_path = _module_env().get("PATH")
    return all(shutil.which(str(b), path=runtime_path) is not None for b in provides)


def _provides_status(spec: dict[str, Any]) -> dict[str, bool]:
    runtime_path = _module_env().get("PATH")
    return {str(b): shutil.which(str(b), path=runtime_path) is not None for b in (spec.get("provides") or [])}


def _persisted_state() -> dict[str, Any]:
    try:
        return json.loads(MODULES_STATE_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {"installed": {}}


def _persist_module_state(module_id: str, installed: bool) -> None:
    _ensure_tools_dirs()
    state = _persisted_state()
    installed_map = state.setdefault("installed", {})
    if installed:
        installed_map[module_id] = {"at": _utc_now_iso()}
    else:
        installed_map.pop(module_id, None)
    try:
        MODULES_STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        print(f"[modules] failed to persist state: {exc}")


def _module_status(module_id: str, spec: dict[str, Any]) -> str:
    with _MODULES_LOCK:
        run = _MODULE_RUNS.get(module_id)
    if run and run.get("status") == "installing":
        return "installing"
    if _module_installed(spec):
        return "installed"
    if run and run.get("status") == "failed":
        return "failed"
    # state file claims installed but binaries are gone (e.g. fresh volume)
    if module_id in _persisted_state().get("installed", {}):
        return "partial"
    return "not_installed"


def _module_payload(module_id: str, spec: dict[str, Any]) -> dict[str, Any]:
    with _MODULES_LOCK:
        run = dict(_MODULE_RUNS.get(module_id) or {})
    return {
        "id": module_id,
        "name": spec.get("name", module_id),
        "phase": spec.get("phase"),
        "description": spec.get("description"),
        "provides": list(spec.get("provides") or []),
        "provides_status": _provides_status(spec),
        "total_steps": len(spec.get("steps") or []),
        "status": _module_status(module_id, spec),
        "current_step": run.get("current_step"),
        "step_index": run.get("step_index"),
        "started_at": run.get("started_at"),
        "finished_at": run.get("finished_at"),
        "error": run.get("error"),
        "log": (run.get("log") or [])[-200:],
    }


def _append_log(module_id: str, line: str) -> None:
    with _MODULES_LOCK:
        run = _MODULE_RUNS.get(module_id)
        if run is None:
            return
        log = run.setdefault("log", [])
        log.append(line)
        if len(log) > MAX_MODULE_LOG_LINES:
            del log[: len(log) - MAX_MODULE_LOG_LINES]


def _run_module_install(module_id: str, spec: dict[str, Any]) -> None:
    _ensure_tools_dirs()
    env = _module_env()
    steps = spec.get("steps") or []
    _append_log(module_id, f"=== installing module '{module_id}' ({len(steps)} steps) ===")
    try:
        for idx, step in enumerate(steps, start=1):
            name = str(step.get("name") or f"step {idx}")
            cmd = str(step.get("run") or "").strip()
            with _MODULES_LOCK:
                run = _MODULE_RUNS.get(module_id)
                if run is not None:
                    run["current_step"] = name
                    run["step_index"] = idx
            _append_log(module_id, f"\n── [{idx}/{len(steps)}] {name} ──\n$ {cmd}")
            if not cmd:
                continue
            proc = subprocess.run(  # noqa: S602 - admin-only, predefined commands
                ["bash", "-c", cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=MODULE_STEP_TIMEOUT,
            )
            if proc.stdout:
                _append_log(module_id, proc.stdout.rstrip())
            if proc.stderr:
                _append_log(module_id, proc.stderr.rstrip())
            if proc.returncode != 0:
                raise RuntimeError(f"step '{name}' failed (exit {proc.returncode})")
        # verify provides landed on PATH
        missing = [b for b, ok in _provides_status(spec).items() if not ok]
        if missing:
            raise RuntimeError(f"installed but missing on PATH: {', '.join(missing)}")
        _persist_module_state(module_id, installed=True)
        with _MODULES_LOCK:
            run = _MODULE_RUNS.get(module_id)
            if run is not None:
                run["status"] = "installed"
                run["finished_at"] = _utc_now_iso()
        _append_log(module_id, "\n=== done ===")
    except Exception as exc:  # noqa: BLE001
        with _MODULES_LOCK:
            run = _MODULE_RUNS.get(module_id)
            if run is not None:
                run["status"] = "failed"
                run["error"] = str(exc)
                run["finished_at"] = _utc_now_iso()
        _append_log(module_id, f"\n=== FAILED: {exc} ===")


@app.get("/modules")
def list_modules() -> dict[str, Any]:
    return {
        "count": len(MODULES),
        "tools_prefix": str(TOOLS_PREFIX),
        "modules": [_module_payload(mid, spec) for mid, spec in MODULES.items()],
    }


@app.get("/modules/{module_id}")
def get_module(module_id: str) -> dict[str, Any]:
    spec = MODULES.get(module_id)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"unknown module: {module_id}")
    return _module_payload(module_id, spec)


@app.post("/modules/{module_id}/install")
def install_module(module_id: str) -> dict[str, Any]:
    spec = MODULES.get(module_id)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"unknown module: {module_id}")
    with _MODULES_LOCK:
        run = _MODULE_RUNS.get(module_id)
        if run and run.get("status") == "installing":
            raise HTTPException(status_code=409, detail="install already in progress")
        _MODULE_RUNS[module_id] = {
            "status": "installing",
            "log": [],
            "step_index": 0,
            "total_steps": len(spec.get("steps") or []),
            "current_step": None,
            "started_at": _utc_now_iso(),
            "finished_at": None,
            "error": None,
        }
    threading.Thread(
        target=_run_module_install, args=(module_id, spec), daemon=True,
        name=f"module-install-{module_id}",
    ).start()
    return {"status": "installing", "module": module_id}


@app.post("/modules/{module_id}/uninstall")
def uninstall_module(module_id: str) -> dict[str, Any]:
    spec = MODULES.get(module_id)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"unknown module: {module_id}")
    removed: list[str] = []
    for binary in spec.get("provides") or []:
        path = shutil.which(str(binary))
        if path and str(TOOLS_PREFIX) in path:
            try:
                Path(path).unlink()
                removed.append(str(binary))
            except OSError:
                pass
    _persist_module_state(module_id, installed=False)
    with _MODULES_LOCK:
        _MODULE_RUNS.pop(module_id, None)
    return {"status": "uninstalled", "module": module_id, "removed": removed}


@app.post("/jobs")
def enqueue_job(req: JobRequest) -> dict[str, Any]:
    profile = PROFILES.get(req.profile)
    if not profile:
        raise HTTPException(status_code=404, detail=f"profile not found: {req.profile}")

    unsafe, reason = _is_unsafe_target(req.target)
    if unsafe:
        raise HTTPException(status_code=400, detail=f"unsafe target: {reason}")

    if not req.authorized_scope:
        raise HTTPException(status_code=400, detail="authorized_scope is required")
    # "__batch__" is a sentinel for batch jobs — the real hosts to validate
    # live in req.targets, not req.target itself (see _is_unsafe_target's
    # own handling of the same sentinel a few lines up).
    _scope_candidates = [t for t in [req.target, *req.targets] if t != "__batch__"]
    for candidate in _scope_candidates:
        in_scope, scope_reason = _is_target_in_scope(candidate, req.authorized_scope)
        if not in_scope:
            raise HTTPException(status_code=400, detail=f"target out of authorized scope: {scope_reason}")
        candidate_host = _target_host(candidate)
        rebind_unsafe, rebind_reason = _disallowed_dns_rebind(candidate_host, req.authorized_scope)
        if rebind_unsafe:
            raise HTTPException(status_code=400, detail=f"unsafe target: {rebind_reason}")

    job = _new_job_record(req, profile)
    job_id = job["job_id"]
    with _JOBS_LOCK:
        _JOBS[job_id] = job
    _persist_job_record(job)

    # Fase 4: lane fast/slow — ferramenta rápida nunca fica atrás de sqlmap.
    future = executor_for_lane(lane_for_profile(profile)).submit(_run_job_safely, job_id, profile, req)
    with _JOBS_LOCK:
        _FUTURES[job_id] = future
    # Retrieve-and-operate (Fase 3): consulta o kali_rag em background e anexa
    # o contexto ao job. Nunca bloqueia a fila — indisponível = sem contexto.
    threading.Thread(
        target=_attach_operational_context,
        args=(job_id, job["tool"], req.target),
        name=f"rag-{job_id[:8]}",
        daemon=True,
    ).start()
    return {
        "job_id": job_id,
        "status": "queued",
        "profile": req.profile,
        "tool": job["tool"],
        "target": req.target,
        "timeout": job.get("timeout"),
    }


@app.get("/jobs/{job_id}")
def get_job(job_id: str) -> JobStatus:
    job = _get_job_record(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    return JobStatus(**{k: job.get(k) for k in JobStatus.model_fields.keys()})


@app.get("/jobs/{job_id}/result")
def get_job_result(job_id: str, stdout_cap: int = 0) -> JobResult:
    """Return job result.

    stdout_cap: if > 0, truncate stdout/stderr in the response to this many bytes.
    The full output is always available in workdir/stdout.txt.
    Default 0 = no cap (full stdout returned).
    """
    job = _get_job_record(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    data = {k: job.get(k) for k in JobResult.model_fields.keys()}
    if stdout_cap > 0:
        if data.get("stdout") and len(str(data["stdout"])) > stdout_cap:
            data["stdout"] = str(data["stdout"])[-stdout_cap:]
        if data.get("stderr") and len(str(data["stderr"])) > stdout_cap:
            data["stderr"] = str(data["stderr"])[-stdout_cap:]
    return JobResult(**data)


@app.get("/jobs")
def list_jobs(status: Optional[str] = None, scan_id: Optional[int] = None, limit: int = 50) -> dict[str, Any]:
    with _JOBS_LOCK:
        items = list(_JOBS.values())
    items = [_mark_stale_job_if_needed(job) for job in items]
    if status:
        items = [j for j in items if j["status"] == status]
    if scan_id is not None:
        items = [j for j in items if int(j.get("scan_id") or -1) == int(scan_id)]
    items.sort(key=lambda j: j.get("enqueued_at", ""), reverse=True)
    return {"count": len(items), "items": items[:limit]}


@app.post("/jobs/cancel")
def cancel_jobs(scan_id: Optional[int] = None, job_id: Optional[str] = None, reason: str = "cancelled_by_scan_control", limit: int = 1000) -> dict[str, Any]:
    """Cancel queued/running jobs and kill live subprocess groups.

    This is the scan-control counterpart to /jobs/purge.  Purge intentionally
    cleans queued backlog only; stop/delete/pause need stronger semantics:
    no Kali subprocess for a halted scan may keep running and contaminate the
    next scan of the same target.
    """
    if scan_id is None and not str(job_id or "").strip():
        raise HTTPException(status_code=400, detail="scan_id or job_id is required")
    now = _utc_now_iso()
    max_items = max(1, min(int(limit or 1000), 100_000))
    cancel_reason = str(reason or "cancelled_by_scan_control")[:240]
    with _JOBS_LOCK:
        candidates = [
            dict(job)
            for job in _JOBS.values()
            if str(job.get("status") or "") in VOLATILE_JOB_STATES
            and (scan_id is None or int(job.get("scan_id") or -1) == int(scan_id))
            and (not str(job_id or "").strip() or str(job.get("job_id") or "") == str(job_id).strip())
        ][:max_items]

    requested = 0
    cancelled_futures = 0
    killed_processes = 0
    job_ids: list[str] = []
    for job in candidates:
        jid = str(job.get("job_id") or "")
        if not jid:
            continue
        requested += 1
        job_ids.append(jid)
        _set_job_fields(jid, cancel_requested=True, cancel_reason=cancel_reason)
        future = _FUTURES.get(jid)
        if future is not None and future.cancel():
            cancelled_futures += 1

        pid = job.get("subprocess_pid")
        pgid = job.get("subprocess_pgid")
        try:
            pid_i = int(pid) if pid else 0
        except (TypeError, ValueError):
            pid_i = 0
        try:
            pgid_i = int(pgid) if pgid else None
        except (TypeError, ValueError):
            pgid_i = None
        if pid_i or pgid_i:
            if _kill_orphaned_process(pid_i, pgid_i):
                killed_processes += 1

        current = _get_job_record(jid) or job
        _set_job_fields(
            jid,
            status="skipped",
            finished_at=now,
            duration_seconds=current.get("duration_seconds") or 0,
            return_code=None,
            error=cancel_reason,
            stdout=current.get("stdout") or "",
            stderr=current.get("stderr") or "",
        )

    return {
        "requested": requested,
        "cancelled_futures": cancelled_futures,
        "killed_processes": killed_processes,
        "scan_id": scan_id,
        "job_id": job_id,
        "job_ids": job_ids[:200],
    }


@app.post("/jobs/purge")
def purge_jobs(status: Optional[str] = "queued", scan_id: Optional[int] = None, limit: int = 1000) -> dict[str, Any]:
    """Cancel queued jobs and mark them terminal.

    Running subprocesses are not killed here; this endpoint is intentionally for
    backlog cleanup after a bad fan-out.  Queued futures are cancelled when the
    executor has not started them yet.
    """
    now = _utc_now_iso()
    purged = 0
    cancelled_futures = 0
    max_items = max(1, min(int(limit or 1000), 100_000))
    with _JOBS_LOCK:
        candidates = [
            job
            for job in _JOBS.values()
            if (not status or str(job.get("status") or "") == status)
            and (scan_id is None or int(job.get("scan_id") or -1) == int(scan_id))
        ][:max_items]
    for job in candidates:
        job_id = str(job.get("job_id") or "")
        future = _FUTURES.get(job_id)
        if future is not None and future.cancel():
            cancelled_futures += 1
        updated = _set_job_fields(
            job_id,
            status="skipped",
            finished_at=now,
            duration_seconds=0,
            error="purged_from_runner_queue",
            stdout=job.get("stdout") or "",
            stderr=job.get("stderr") or "",
        )
        purged += 1 if updated else 0
    return {"purged": purged, "cancelled_futures": cancelled_futures, "status": status, "scan_id": scan_id}
