"""attack_chain_synthesis.py — P20 de verdade: cadeia provada vira FINDING
COMPOSTO, com a evidência de cada elo e a relação entre eles.

O correlate_attack_signals já monta os caminhos (steps + edges tipadas +
status proven/candidate/blocked). O que faltava: uma cadeia "proven" ficava
só como estrutura de relatório — os achados continuavam isolados por
severidade. Aqui, cada cadeia provada (todos os elos confirmados COM
evidência, objetivo alcançado) é persistida como um único finding composto:

    segredo em JS → credencial → login → sessão → IDOR → PII de terceiro

com o texto hop a hop, as relações (enables/escalates_to/...) e os
evidence_ids de cada elo. Cadeias candidate/blocked NÃO viram finding —
aparecem só no endpoint-map/relatório como caminho em aberto.
"""
from __future__ import annotations

from typing import Any

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def synthesize_chain_findings(paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Puro: paths de build_attack_paths → raw finding dicts das cadeias proven."""
    raw: list[dict[str, Any]] = []
    for path in paths:
        if str(path.get("status") or "") != "proven":
            continue
        steps = [s for s in list(path.get("steps") or []) if isinstance(s, dict)]
        if len(steps) < 2:
            continue
        hops = []
        for step in steps:
            evidence_ref = ", ".join(str(e) for e in (step.get("evidence_ids") or [])) or "finding vinculado"
            hops.append(
                f"  {step.get('step')}. [{step.get('stage')}] {step.get('family_label') or step.get('description')} "
                f"em {step.get('target')} — severidade {step.get('severity')} "
                f"(confirmado, evidência: {evidence_ref})"
            )
        edges = [
            f"{e.get('from_stage')} -[{e.get('relation')}]-> {e.get('to_stage')}"
            for e in list(path.get("edges") or [])
        ]
        max_rank = min(
            (_SEVERITY_RANK.get(str(s.get("severity") or ""), 9) for s in steps),
            default=9,
        )
        raw.append({
            "title": (
                f"Cadeia de ataque provada {path.get('attack_path_id')}: "
                f"{steps[0].get('family_label') or steps[0].get('stage')} → "
                f"{steps[-1].get('family_label') or steps[-1].get('stage')} "
                f"({len(steps)} elos confirmados)"
            ),
            "severity": "critical" if max_rank == 0 else "high",
            "risk_score": 10 if max_rank == 0 else 9,
            "details": {
                "tool": "attack_chain_synthesis",
                "kind": "attack_chain_proven",
                "attack_path_id": path.get("attack_path_id"),
                "asset": steps[-1].get("target"),
                "matched_at": steps[-1].get("target"),
                "evidence": (
                    f"Cadeia completa elo a elo ({path.get('attack_path_id')}, "
                    f"confiança {path.get('confidence')}):\n" + "\n".join(hops) +
                    ("\nRelações entre elos: " + "; ".join(edges) if edges else "")
                ),
                "owasp_category": "A04:2021 Insecure Design",
                "verification_status": "confirmed",
                "vuln_family": "attack_chain",
                "discovery_method": "correlação P20 com integridade de evidência (todos os elos confirmados)",
                "chain": {
                    "attack_path_id": path.get("attack_path_id"),
                    "status": path.get("status"),
                    "confidence": path.get("confidence"),
                    "steps": steps,
                    "edges": list(path.get("edges") or []),
                },
            },
        })
    return raw


def run_attack_chain_synthesis_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Monta as cadeias do scan, filtra as provadas e persiste findings
    compostos (dedup por attack_path_id)."""
    from app.models.models import Finding

    from app.services.attack_path import build_attack_paths

    result: dict[str, Any] = {"findings_created": 0}
    built = build_attack_paths(db, job.id, job=job)
    paths = list(built.get("paths") or [])
    result["paths_total"] = len(paths)
    result["paths_proven"] = sum(1 for p in paths if p.get("status") == "proven")

    existing: set[str] = set()
    try:
        rows = (
            db.query(Finding.details)
            .filter(Finding.scan_job_id == job.id, Finding.tool == "attack_chain_synthesis")
            .all()
        )
        for (det,) in rows:
            if isinstance(det, dict) and det.get("attack_path_id"):
                existing.add(str(det["attack_path_id"]))
    except Exception:  # noqa: BLE001
        pass

    raw = [
        f for f in synthesize_chain_findings(paths)
        if f["details"]["attack_path_id"] not in existing
    ]
    for f in raw:
        f["details"]["execution_context"] = str(execution_context or "external")
    if raw:
        try:
            from app.services.findings_extractor import persist_finding_dicts

            result["findings_created"] = persist_finding_dicts(
                db, job, raw, default_tool="attack_chain_synthesis",
                default_target=str(getattr(job, "target_query", "") or ""), source_item=None,
            )
        except Exception:  # noqa: BLE001
            pass
    result["chains_synthesized"] = [f["details"]["attack_path_id"] for f in raw]
    return result
