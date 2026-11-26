"""Mapa de endpoints do scan: inventário + análise + descobertas + decisões.

Responde "o que foi encontrado, onde, e o que o teste decidiu fazer com isso":
- lista de endpoints com status de análise (headers, observações, parâmetros,
  credenciais/segredos, findings) e as decisões tomadas (work items por
  fase/ferramenta com status e motivo de skip/block);
- grafo de relações para a visão macro: asset JS → endpoint descoberto →
  parâmetro/variável → segredo/credencial → finding, com as ligações
  (discovered_from, has_parameter, exposes_secret, finding_on).

Função pura de composição (compose_endpoint_map) separada do acesso ao banco
(build_endpoint_map) para ser testável sem sessão.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.models.models import (
    EndpointObservation,
    Finding,
    OffensiveEndpoint,
    OffensiveJsAsset,
    OffensiveParameter,
    ScanJob,
    ScanWorkItem,
)
from app.services.offensive_inventory_service import normalize_url
from app.services.surface_evidence_depth import _route_keys

_TERMINAL_OK = {"completed", "done"}


def _host(url: str) -> str:
    return urlparse(str(url or "")).hostname or ""


def compose_endpoint_map(
    endpoints: list[Any],
    observations: list[Any],
    parameters: list[Any],
    js_assets: list[Any],
    findings: list[Any],
    work_items: list[Any],
) -> dict[str, Any]:
    obs_by_endpoint: dict[int, list[Any]] = {}
    for obs in observations:
        obs_by_endpoint.setdefault(int(obs.endpoint_id or 0), []).append(obs)

    params_by_endpoint: dict[int, list[Any]] = {}
    for param in parameters:
        params_by_endpoint.setdefault(int(param.endpoint_id or 0), []).append(param)

    # findings por URL normalizada/rota lógica + segredos por asset JS
    finding_by_key: dict[str, list[Any]] = {}
    secret_by_asset: dict[str, list[Any]] = {}
    for finding in findings:
        details = dict(getattr(finding, "details", None) or {})
        url = str(getattr(finding, "url", "") or details.get("matched_at") or "")
        for key in {normalize_url(url), *_route_keys(url)}:
            if key:
                finding_by_key.setdefault(key, []).append(finding)
        asset = str(details.get("asset") or "")
        if str(details.get("vuln_family") or "") == "secrets" and asset:
            secret_by_asset.setdefault(asset, []).append(finding)

    # decisões: work items casados por alvo (exato/normalizado/rota lógica)
    items_by_key: dict[str, list[Any]] = {}
    for item in work_items:
        target = str(getattr(item, "target", "") or "")
        if target.startswith("__batch__"):
            continue
        meta = dict(getattr(item, "item_metadata", None) or {})
        for value in (target, str(meta.get("execution_target") or "")):
            for key in {normalize_url(value), *_route_keys(value)}:
                if key:
                    items_by_key.setdefault(key, []).append(item)

    endpoint_rows: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()

    def add_node(node_id: str, kind: str, label: str, **extra: Any) -> None:
        if node_id in node_ids:
            return
        node_ids.add(node_id)
        nodes.append({"id": node_id, "type": kind, "label": label, **extra})

    for ep in endpoints:
        ep_obs = obs_by_endpoint.get(int(ep.id), [])
        meta_rows = [dict(getattr(obs, "observation_metadata", None) or {}) for obs in ep_obs]
        has_headers = any(bool(row.get("response_headers")) for row in meta_rows)
        probe_terminal = any(bool(row.get("probe_terminal")) for row in meta_rows)
        status_codes = sorted({int(obs.status_code) for obs in ep_obs if getattr(obs, "status_code", None) is not None})

        ep_params = params_by_endpoint.get(int(ep.id), [])
        param_rows = [
            {
                "id": int(param.id),
                "name": str(param.name or ""),
                "location": str(param.location or ""),
                "risk_hint": str(param.risk_hint or ""),
                "source_js_asset_id": param.source_js_asset_id,
            }
            for param in ep_params
        ]

        ep_keys = {normalize_url(str(ep.url or "")), str(ep.normalized_url or ""), *_route_keys(str(ep.url or ""))}
        ep_findings: list[Any] = []
        seen_finding: set[int] = set()
        for key in ep_keys:
            for finding in finding_by_key.get(key or "", []):
                if int(finding.id) not in seen_finding:
                    seen_finding.add(int(finding.id))
                    ep_findings.append(finding)

        decisions: list[dict[str, Any]] = []
        seen_item: set[int] = set()
        for key in ep_keys:
            for item in items_by_key.get(key or "", []):
                if int(item.id) in seen_item:
                    continue
                seen_item.add(int(item.id))
                meta = dict(getattr(item, "item_metadata", None) or {})
                decisions.append({
                    "work_item_id": int(item.id),
                    "phase_id": str(getattr(item, "phase_id", "") or ""),
                    "tool": str(getattr(item, "tool_name", "") or ""),
                    "status": str(getattr(item, "status", "") or ""),
                    "reason": str(getattr(item, "last_error", "") or "")[:200],
                    "engine": str(meta.get("engine") or meta.get("source") or ""),
                })
        decisions.sort(key=lambda row: (row["phase_id"], row["tool"]))

        source_js = dict(getattr(ep, "endpoint_metadata", None) or {}).get("source_js_asset_id")
        tested = any(row["status"] in _TERMINAL_OK for row in decisions)
        endpoint_rows.append({
            "id": int(ep.id),
            "url": str(ep.url or ""),
            "method": str(ep.method or "GET"),
            "status_code": ep.status_code,
            "observed_status_codes": status_codes,
            "source_tool": str(getattr(ep, "source_tool", "") or ""),
            "discovered_from": str(getattr(ep, "discovered_from", "") or ""),
            "tags": list(getattr(ep, "tags", None) or []),
            "analysis": {
                "observations": len(ep_obs),
                "has_headers": has_headers,
                "probe_terminal": probe_terminal,
                "tested": tested,
                "decisions": decisions,
            },
            "parameters": param_rows,
            "findings": [
                {
                    "id": int(finding.id),
                    "title": str(getattr(finding, "title", "") or "")[:160],
                    "severity": str(getattr(finding, "severity", "") or ""),
                    "verification_status": str(getattr(finding, "verification_status", "") or ""),
                }
                for finding in ep_findings
            ],
            "source_js_asset_id": int(source_js) if source_js else None,
        })

        ep_node = f"ep:{int(ep.id)}"
        add_node(ep_node, "endpoint", str(ep.url or ""), method=str(ep.method or "GET"), tested=tested)
        if source_js:
            js_node = f"js:{int(source_js)}"
            edges.append({"from": js_node, "to": ep_node, "kind": "discovered_from"})
        for param in ep_params:
            param_node = f"param:{int(param.id)}"
            add_node(param_node, "parameter", str(param.name or ""), location=str(param.location or ""), risk_hint=str(param.risk_hint or ""))
            edges.append({"from": ep_node, "to": param_node, "kind": "has_parameter"})
            if param.source_js_asset_id:
                edges.append({"from": f"js:{int(param.source_js_asset_id)}", "to": param_node, "kind": "declared_in"})
        for finding in ep_findings:
            finding_node = f"finding:{int(finding.id)}"
            add_node(
                finding_node, "finding", str(getattr(finding, "title", "") or "")[:80],
                severity=str(getattr(finding, "severity", "") or ""),
                verification_status=str(getattr(finding, "verification_status", "") or ""),
            )
            edges.append({"from": ep_node, "to": finding_node, "kind": "finding_on"})

    for js in js_assets:
        js_node = f"js:{int(js.id)}"
        js_meta = dict(getattr(js, "js_metadata", None) or {})
        add_node(
            js_node, "js", str(js.url or ""),
            analysis_status=str(getattr(js, "analysis_status", "") or ""),
            secrets_count=int(js_meta.get("secrets_count") or 0),
            params=list(js_meta.get("params") or [])[:25],
            eval_sinks=list(js_meta.get("eval_sinks") or [])[:10],
        )
        for finding in secret_by_asset.get(str(js.url or ""), []):
            details = dict(getattr(finding, "details", None) or {})
            cred_node = f"cred:{int(finding.id)}"
            add_node(
                cred_node, "credential", str(details.get("evidence") or getattr(finding, "title", "") or "")[:80],
                severity=str(getattr(finding, "severity", "") or "high"),
                finding_id=int(finding.id),
            )
            edges.append({"from": js_node, "to": cred_node, "kind": "exposes_secret"})

    return {
        "version": "endpoint-map-v1",
        "endpoints": endpoint_rows,
        "graph": {"nodes": nodes, "edges": edges},
        "summary": {
            "endpoints": len(endpoint_rows),
            "tested": sum(1 for row in endpoint_rows if row["analysis"]["tested"]),
            "with_headers": sum(1 for row in endpoint_rows if row["analysis"]["has_headers"]),
            "parameters": len(parameters),
            "js_assets": len(js_assets),
            "credentials": sum(len(v) for v in secret_by_asset.values()),
            "findings_linked": sum(len(row["findings"]) for row in endpoint_rows),
            "decisions": sum(len(row["analysis"]["decisions"]) for row in endpoint_rows),
        },
    }


def build_endpoint_map(db: Session, job: ScanJob) -> dict[str, Any]:
    endpoints = db.query(OffensiveEndpoint).filter(OffensiveEndpoint.scan_job_id == job.id).all()
    observations = db.query(EndpointObservation).filter(EndpointObservation.scan_job_id == job.id).all()
    parameters = db.query(OffensiveParameter).filter(OffensiveParameter.scan_job_id == job.id).all()
    js_assets = db.query(OffensiveJsAsset).filter(OffensiveJsAsset.scan_job_id == job.id).all()
    findings = db.query(Finding).filter(Finding.scan_job_id == job.id).all()
    work_items = db.query(ScanWorkItem).filter(ScanWorkItem.scan_job_id == job.id).all()
    result = compose_endpoint_map(endpoints, observations, parameters, js_assets, findings, work_items)
    result["scan_id"] = int(job.id)
    result["recon"] = _build_recon_summary(job, work_items)
    return result


def _build_recon_summary(job: ScanJob, work_items: list[Any]) -> dict[str, Any]:
    """Resumo do recon P01/P02: quantos subdomínios a enumeração descobriu,
    quantos estavam vivos após validação DNS e quais ferramentas executaram.
    Dá visibilidade ao recon que historicamente rodava fora do ledger de fila."""
    sd = dict(getattr(job, "state_data", None) or {})
    coverage = dict(sd.get("subdomain_coverage") or {})
    resolved = {
        str(h or "").strip().lower().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        for h in (list(sd.get("dns_resolved_targets") or []) + list(sd.get("http_live_targets") or []))
        if str(h or "").strip()
    }
    discovered = int(coverage.get("total_discovered") or len(sd.get("lista_ativos") or []) or 0)
    alive = len(resolved) or int(coverage.get("dns_resolved") or 0)
    dead = int(coverage.get("dns_dead") or 0) or max(0, discovered - alive) if discovered else 0
    p01_tools = sorted({str(getattr(i, "tool_name", "") or "") for i in work_items if str(getattr(i, "phase_id", "")) == "P01"})
    p02_tools = sorted({str(getattr(i, "tool_name", "") or "") for i in work_items if str(getattr(i, "phase_id", "")) == "P02"})
    return {
        "subdomains_discovered": discovered,
        "subdomains_alive": alive,
        "subdomains_dead": dead,
        "alive_hosts": sorted(resolved)[:50],
        "p01_tools": p01_tools,
        "p02_tools": p02_tools,
        "p01_executions": sum(1 for i in work_items if str(getattr(i, "phase_id", "")) == "P01"),
        "p02_executions": sum(1 for i in work_items if str(getattr(i, "phase_id", "")) == "P02"),
    }
