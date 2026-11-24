"""Motor de Oportunidade — seguir o cheiro, não só o plano.

Plano: docs/PLANO_PROFUNDIDADE_TESTES_2026-11-24.md (Pilar 1).

O pipeline de fases (P01–P21) garante COBERTURA; este motor garante
PERSEGUIÇÃO. Cada finding é uma pista: as smell rules declarativas abaixo
traduzem padrões (serviço exposto, header suspeito, comportamento de borda)
em work items de follow-up fora do grafo fixo de fases — o equivalente
determinístico ao "um especialista veria isso e iria atrás".

Regras v1 usam apenas profiles existentes no kali-runner (verificado em
/profiles). Adaptação de campo = adicionar uma entrada em SMELL_RULES.
"""
from __future__ import annotations

import re
from typing import Any


def _host_of(target: str) -> str:
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        from urllib.parse import urlparse

        return str(urlparse(raw).hostname or "").lower()
    return raw.split("/")[0].split(":")[0].lower()


# ─────────────────────────────────────────────────────────────────────────────
# Smell rules — padrão observado → follow-up direcionado
# ─────────────────────────────────────────────────────────────────────────────
# Cada regra:
#   id            identificador estável (aparece em item_metadata.opportunity)
#   when_service  regex casado contra service das entradas details.open_ports
#   when_text     regex casado contra "title evidence" do finding
#   when_port_not exclui portas já cobertas pelo fluxo web principal
#   tool          tool cujo profile existe no kali-runner (TOOL_TO_PROFILE)
#   target_kind   "host_port" (host:porta da porta que casou) | "url"
#   max_items     teto de follow-ups por finding
SMELL_RULES: list[dict[str, Any]] = [
    {
        "id": "tcpwrapped-raw-probe",
        "when_service": re.compile(r"^tcpwrapped$", re.IGNORECASE),
        "tool": "nc-probe",
        "target_kind": "host_port",
        "max_items": 5,
        "note": "tcpwrapped = handshake TCP sem banner; sonda RAW decide (ver skills/families/recon.md)",
    },
    {
        "id": "ssh-audit",
        "when_service": re.compile(r"^ssh$", re.IGNORECASE),
        "tool": "nmap-ssh-audit",
        "target_kind": "host_port",
        "max_items": 3,
        "note": "SSH exposto: auditoria de algoritmos/auth (NSE ssh2-enum-algos, ssh-auth-methods)",
    },
    {
        "id": "tls-deep-nonstandard",
        "when_service": re.compile(r"^(https|ssl|imaps|pop3s|smtps|ldaps|ftps)$", re.IGNORECASE),
        "when_port_not": {443},
        "tool": "nmap-ssl-vuln",
        "target_kind": "host_port",
        "max_items": 3,
        "note": "TLS em porta não-padrão: heartbleed/ccs/ticketbleed via NSE ssl-*",
    },
    {
        "id": "cors-wildcard-smell",
        "when_text": re.compile(r"access-control-allow-origin:\s*\*", re.IGNORECASE),
        "tool": "nuclei-cors",
        "target_kind": "url",
        "max_items": 1,
        "note": "ACAO:* observado — template CORS valida se origem arbitrária reflete com credenciais",
    },
    {
        "id": "redirect-smell",
        "when_text": re.compile(r"open redirect|\b30[1278]\b.*\blocation:", re.IGNORECASE),
        "tool": "nuclei-redirect",
        "target_kind": "url",
        "max_items": 1,
        "note": "Redirect observado — validar se destino é controlável por parâmetro",
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# Regras vindas dos skill packs (M3 — "editar conhecimento vira execução")
# ─────────────────────────────────────────────────────────────────────────────
# O contrato do family_skill_pack aceita uma lista opcional `smell_rules` com o
# mesmo shape de SMELL_RULES (regex como string). O caminho completo fica:
#   skills/families/*.md / H1 → Skill Factory → family_skill_packs (DB)
#       → get_operational_skill → opportunity_engine → work items
# Uma regra de pack SÓ é ativada se a tool resolve para um profile real do
# kali-runner (TOOL_TO_PROFILE) — conhecimento nunca executa ferramenta que
# não existe. Cache de 5 min: packs mudam raramente e o seed roda por finding.
_PACK_RULES_CACHE: dict[str, Any] = {"at": 0.0, "rules": []}
_PACK_RULES_TTL_SECONDS = 300.0


def _pack_smell_rules(db) -> list[dict[str, Any]]:
    import time

    now = time.monotonic()
    if now - float(_PACK_RULES_CACHE["at"]) < _PACK_RULES_TTL_SECONDS:
        return list(_PACK_RULES_CACHE["rules"])

    rules: list[dict[str, Any]] = []
    try:
        from app.services.kali_executor import TOOL_TO_PROFILE
        from app.services.operational_skills import get_operational_skill
        from app.services.test_families import CANONICAL_FAMILY_IDS

        for family in CANONICAL_FAMILY_IDS:
            try:
                pack = get_operational_skill(db, family)
            except Exception:
                continue
            for raw in list(pack.get("smell_rules") or []):
                if not isinstance(raw, dict):
                    continue
                tool = str(raw.get("tool") or "").strip()
                if not tool or tool not in TOOL_TO_PROFILE:
                    continue
                rule = dict(raw)
                for key in ("when_service", "when_text"):
                    if isinstance(rule.get(key), str):
                        try:
                            rule[key] = re.compile(rule[key], re.IGNORECASE)
                        except re.error:
                            rule[key] = None
                    elif rule.get(key) is not None and not hasattr(rule[key], "search"):
                        rule[key] = None
                if rule.get("when_service") is None and rule.get("when_text") is None:
                    continue
                rule["id"] = f"pack:{family}:{str(raw.get('id') or rule['tool'])[:60]}"
                rules.append(rule)
    except Exception:
        rules = []

    _PACK_RULES_CACHE["at"] = now
    _PACK_RULES_CACHE["rules"] = rules
    return list(rules)


def _cluster_ip_map(db, job) -> dict[str, str]:
    """host → IP de borda resolvido (findings carregam network.resolved_ip).

    M4-lite: N hosts atrás do MESMO IP de borda (caso real scan #17: 7 hosts
    em 177.15.70.178) não precisam de N sondas RAW idênticas — uma por
    cluster:porta basta, e o resultado vale para o cluster.
    """
    from app.models.models import Finding

    mapping: dict[str, str] = {}
    try:
        rows = (
            db.query(Finding.details)
            .filter(Finding.scan_job_id == job.id)
            .order_by(Finding.id.asc())
            .limit(800)
            .all()
        )
        for (details,) in rows:
            if not isinstance(details, dict):
                continue
            network = dict(details.get("network") or {})
            ip = str(network.get("resolved_ip") or "").strip()
            host = _host_of(str(network.get("host") or details.get("asset") or ""))
            if ip and host:
                mapping.setdefault(host, ip)
    except Exception:
        pass
    return mapping


def evaluate_finding(
    title: str,
    details: dict[str, Any] | None,
    url: str | None,
    *,
    extra_rules: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Aplica as smell rules a um finding e devolve oportunidades (puro, testável).

    Cada oportunidade: {"rule_id", "tool", "target", "note"}. O alvo é derivado
    do finding: host:porta (regras de serviço) ou URL (regras de texto).
    """
    details = dict(details or {})
    text = f"{title} {details.get('evidence') or ''}"
    host = _host_of(str(url or details.get("asset") or ""))
    if not host:
        return []

    opportunities: list[dict[str, Any]] = []
    open_ports = [p for p in list(details.get("open_ports") or []) if isinstance(p, dict)]

    for rule in list(SMELL_RULES) + list(extra_rules or []):
        target_kind = str(rule.get("target_kind") or "url")
        max_items = int(rule.get("max_items") or 1)

        if target_kind == "host_port":
            svc_re = rule.get("when_service")
            if svc_re is None:
                continue
            excluded = set(rule.get("when_port_not") or set())
            for port_row in open_ports:
                service = str(port_row.get("service") or "")
                port = port_row.get("port")
                if not svc_re.search(service) or port in excluded or not str(port or "").isdigit():
                    continue
                opportunities.append({
                    "rule_id": rule["id"],
                    "tool": rule["tool"],
                    "target": f"{host}:{int(port)}",
                    "note": rule.get("note") or "",
                })
                if len([o for o in opportunities if o["rule_id"] == rule["id"]]) >= max_items:
                    break
        else:
            text_re = rule.get("when_text")
            if text_re is None or not text_re.search(text):
                continue
            url_target = str(url or "").strip()
            if not url_target.startswith("http"):
                continue
            opportunities.append({
                "rule_id": rule["id"],
                "tool": rule["tool"],
                "target": url_target[:500],
                "note": rule.get("note") or "",
            })

    return opportunities


def seed_opportunity_work_items(db, job, source_item, finding) -> int:
    """Emite work items para as oportunidades de um finding (dedup por fila).

    Mesmo contrato do T1 (_seed_verification_work_item): dedup por
    (scan, fase, tool, target), savepoint contra a constraint de unicidade,
    scope/applicability garantidos no dispatch. Retorna quantos itens entraram.
    """
    from app.models.models import ScanWorkItem
    from app.services.scan_work_queue import _tool_profile, apply_phase_tool_metadata, resource_class_for_tool
    from app.services.work_item_contract import build_scan_work_item

    if source_item is None:
        return 0
    source_metadata = dict(getattr(source_item, "item_metadata", None) or {})
    # Follow-up nunca gera follow-up: evita recursão de oportunidades.
    if source_metadata.get("verifies_finding_id") or source_metadata.get("validation_wire_id") or source_metadata.get("opportunity"):
        return 0

    opportunities = evaluate_finding(
        str(getattr(finding, "title", "") or ""),
        dict(getattr(finding, "details", None) or {}),
        str(getattr(finding, "url", "") or "") or None,
        extra_rules=_pack_smell_rules(db),
    )
    if not opportunities:
        return 0

    cluster_ips = _cluster_ip_map(db, job)

    source_phase_id = str(getattr(source_item, "phase_id", "") or "P09")
    phase_id = source_phase_id if source_phase_id in {
        "P09", "P10", "P11", "P12", "P13", "P14", "P15", "P16", "P17", "P18", "P19", "P20", "P21",
    } else "P09"

    base_priority = int(getattr(source_item, "priority", 100) or 100)
    seeded = 0
    for opp in opportunities:
        tool = str(opp["tool"])
        target = str(opp["target"])
        already = db.query(ScanWorkItem.id).filter(
            ScanWorkItem.scan_job_id == job.id,
            ScanWorkItem.phase_id == phase_id,
            ScanWorkItem.tool_name == tool[:120],
            ScanWorkItem.target == target[:500],
        ).first()
        if already:
            continue

        # Dedup por cluster de borda: outro host com o MESMO IP resolvido e a
        # mesma porta já tem item equivalente — a sonda vale para o cluster.
        opp_host, _, opp_port = target.rpartition(":")
        opp_ip = cluster_ips.get(_host_of(opp_host))
        if opp_ip and opp_port.isdigit():
            siblings = (
                db.query(ScanWorkItem.target)
                .filter(
                    ScanWorkItem.scan_job_id == job.id,
                    ScanWorkItem.tool_name == tool[:120],
                    ScanWorkItem.target.like(f"%:{opp_port}"),
                )
                .order_by(ScanWorkItem.id.asc())
                .limit(50)
                .all()
            )
            if any(
                cluster_ips.get(_host_of(str(sibling_target).split("#easm-wire-", 1)[0].rsplit(":", 1)[0])) == opp_ip
                for (sibling_target,) in siblings
            ):
                continue

        meta = {
            "source": "opportunity_engine",
            "opportunity": {
                "rule_id": opp["rule_id"],
                "note": opp.get("note") or "",
                "cluster_ip": opp_ip or None,
            },
            "verifies_finding_id": getattr(finding, "id", None),
            "verifies_title": str(getattr(finding, "title", "") or "")[:120],
        }
        item = build_scan_work_item(
            parent_work_item=source_item,
            derivation_kind="opportunity",
            scan_job_id=job.id,
            phase_id=phase_id,
            target=target[:500],
            tool_name=tool[:120],
            profile=_tool_profile(tool)[:120],
            resource_class=resource_class_for_tool(tool),
            priority=max(1, base_priority - 3),
            status="queued",
            max_attempts=1,
            item_metadata=apply_phase_tool_metadata(meta, phase_id, tool[:120], source="opportunity_engine"),
            created_at=__import__("datetime").datetime.now(),
            updated_at=__import__("datetime").datetime.now(),
        )
        try:
            from sqlalchemy.exc import IntegrityError

            with db.begin_nested():
                db.add(item)
                db.flush()
            seeded += 1
        except IntegrityError:
            continue
    return seeded
