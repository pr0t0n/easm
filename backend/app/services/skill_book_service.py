"""Skill Book Service — consolidação de aprendizados HackerOne em "livros" por skill.

Visão: em vez de milhares de linhas soltas de aprendizado (1 por relatório H1),
cada família de vulnerabilidade tem UM aprendizado concentrado — o "livro" da
skill — que cresce e melhora a cada batch de relatórios processado.

Pipeline:
  1. crawler GitHub/H1 cria linhas raw (source_kind="github_hackerone_crawler",
     status="pending_review");
  2. auto_approve_h1_crawler_learnings() aprova tudo em bulk (sem gate humano —
     decisão explícita do operador da plataforma);
  3. consolidate_h1_crawler_learnings() faz merge das linhas raw no livro da
     família (source_kind="skill_book", 1 por família) e apaga as linhas raw —
     o livro guarda o índice de fontes (report_id → título/url), então batches
     seguintes só agregam relatórios novos (dedup por report_id).

O markdown consolidado fica em raw_llm_response do livro (o que também satisfaz
a cláusula de "aprendizado confiável" usada pelos renderers de prompt).
"""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models.models import User, VulnerabilityLearning

logger = logging.getLogger(__name__)

SOURCE_KIND_BOOK = "skill_book"
SOURCE_KIND_CRAWLER = "github_hackerone_crawler"
BOOK_MODEL = "skill-book-consolidator-v1"

MAX_SOURCE_INDEX_PER_BOOK = 5_000
MAX_SOURCE_URLS_FIELD = 500
MAX_REFERENCE_REPORTS_PER_CHAPTER = 15
MAX_TOOLS_PER_BOOK = 12
MAX_BOOK_MARKDOWN_CHARS = 120_000
MAX_BATCH_HISTORY = 50

_GENERIC_SUMMARY_PREFIX = "Conhecimento aceito derivado de indice publico"


def _family_dir_candidates() -> list[Path]:
    here = Path(__file__).resolve()
    return [
        Path("/app/skills/families"),
        here.parents[2] / "skills" / "families",
        here.parents[3] / "skills" / "families",
        Path.cwd() / "skills" / "families",
    ]


def _parse_frontmatter(text: str) -> dict[str, Any]:
    """Parser mínimo do frontmatter YAML simples dos arquivos de família.

    Suporta `key: value` e listas `key:` seguidas de linhas `- item` — formato
    usado em skills/families/*.md. Evita depender de PyYAML para um subset
    estável e controlado por nós.
    """
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    data: dict[str, Any] = {}
    current_key: str | None = None
    for line in text[3:end].splitlines():
        item_match = re.match(r"^\s*-\s+(.*)$", line)
        if item_match and current_key:
            data.setdefault(current_key, [])
            if isinstance(data[current_key], list):
                data[current_key].append(item_match.group(1).strip().strip('"').strip("'"))
            continue
        kv_match = re.match(r"^([a-zA-Z0-9_]+):\s*(.*)$", line)
        if kv_match:
            current_key = kv_match.group(1)
            value = kv_match.group(2).strip().strip('"').strip("'")
            data[current_key] = value if value else []
    return data


def load_family_definitions(families_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Carrega as famílias a partir dos arquivos skills/families/*.md."""
    dirs = [Path(families_dir)] if families_dir else _family_dir_candidates()
    root = next((d for d in dirs if d.is_dir()), None)
    if root is None:
        return []
    families: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.md")):
        try:
            meta = _parse_frontmatter(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        family_id = str(meta.get("family_id") or path.stem).strip()
        aliases = {
            str(a).lower()
            for a in (meta.get("aliases") or [])
            if str(a).strip()
        }
        aliases.add(family_id.lower())
        aliases.add(path.stem.replace("_", " ").lower())
        families.append(
            {
                "family_id": family_id,
                "name": str(meta.get("name") or family_id.replace("_", " ").title()),
                "aliases": sorted(aliases),
                "legacy_skill_ids": [str(s).lower() for s in (meta.get("legacy_skill_ids") or [])],
                "phase_ids": [str(p) for p in (meta.get("phase_ids") or [])],
                "required_tools": [str(t) for t in (meta.get("required_tools") or [])],
            }
        )
    return families


def _learning_blob_fields(row: Any) -> str:
    return " ".join(
        [
            str(getattr(row, "title", "") or ""),
            str(getattr(row, "vulnerability_type", "") or ""),
            str(getattr(row, "summary", "") or ""),
            " ".join(getattr(row, "affected_skills", None) or []),
            " ".join(getattr(row, "recommended_tools", None) or []),
        ]
    ).lower()


def classify_learning_family(blob: str, affected_skills: list[str], families: list[dict[str, Any]]) -> str:
    """Escolhe a família com maior score de alias; empate → alias mais longo."""
    best_id = "unclassified"
    best_score = 0.0
    skills = {str(s).lower() for s in (affected_skills or [])}
    for family in families:
        score = 0.0
        for alias in family["aliases"]:
            if alias and alias in blob:
                score += 1.0 + (len(alias) / 100.0)
        if skills.intersection(set(family["legacy_skill_ids"]) | {f"skill.family.{family['family_id']}"}):
            score += 2.0
        if score > best_score:
            best_score = score
            best_id = family["family_id"]
    return best_id


def _report_key(title: str, raw_extraction: dict[str, Any]) -> str:
    report_id = str((raw_extraction or {}).get("hackerone_report_id") or "").strip()
    if report_id:
        return f"h1:{report_id}"
    normalized = re.sub(r"\s+", " ", str(title or "").lower()).strip()
    normalized = re.sub(r"^h1 github skill [^#]+#\d+:\s*", "", normalized)
    return f"title:{normalized[:160]}"


def _extract_report_meta(row: Any) -> dict[str, Any]:
    raw = dict(getattr(row, "raw_extraction", None) or {})
    report_id = str(raw.get("hackerone_report_id") or "").strip()
    report_url = str(raw.get("hackerone_report_url") or "").strip()
    title = str(raw.get("hackerone_report_title") or getattr(row, "title", "") or "").strip()
    title = re.sub(r"^H1 GitHub skill [^#]+#\d+:\s*", "", title).strip()
    return {
        "report_id": report_id,
        "title": title[:220],
        "url": report_url or (f"https://hackerone.com/reports/{report_id}" if report_id else ""),
        "vulnerability_type": str(raw.get("vulnerability_type") or getattr(row, "vulnerability_type", "") or "").strip(),
    }


def _normalize_cluster_name(vulnerability_type: str, family_id: str) -> str:
    value = re.sub(r"\s+", " ", str(vulnerability_type or "").strip().lower())
    value = re.sub(r"^top\s*\d+\s*[-–]\s*", "", value)
    return value[:120] or family_id


def _new_book_data(family_id: str) -> dict[str, Any]:
    return {
        "family_id": family_id,
        "version": 0,
        "batches": [],
        "source_index": {},
        "clusters": {},
        "tools": {},
        "phases": [],
        "skills": [],
        "consolidated_at": None,
    }


def _merge_row_into_book(book: dict[str, Any], row: Any) -> bool:
    """Faz merge de uma linha raw no livro. Retorna True se agregou conteúdo novo."""
    raw = dict(getattr(row, "raw_extraction", None) or {})
    meta = _extract_report_meta(row)
    key = _report_key(str(getattr(row, "title", "") or ""), raw)
    source_index: dict[str, Any] = book["source_index"]
    if key in source_index:
        return False
    source_index[key] = meta

    family_id = str(book["family_id"])
    cluster_name = _normalize_cluster_name(meta["vulnerability_type"], family_id)
    clusters: dict[str, Any] = book["clusters"]
    cluster = clusters.setdefault(
        cluster_name,
        {"reports": [], "tools": {}, "phases": [], "skills": []},
    )
    if len(cluster["reports"]) < MAX_REFERENCE_REPORTS_PER_CHAPTER * 4:
        cluster["reports"].append({"id": meta["report_id"], "title": meta["title"], "url": meta["url"]})
    for tool in getattr(row, "recommended_tools", None) or []:
        tool = str(tool)
        cluster["tools"][tool] = int(cluster["tools"].get(tool) or 0) + 1
        book["tools"][tool] = int(book["tools"].get(tool) or 0) + 1
    for phase in getattr(row, "affected_phases", None) or []:
        if phase not in cluster["phases"]:
            cluster["phases"].append(str(phase))
        if phase not in book["phases"]:
            book["phases"].append(str(phase))
    for skill in getattr(row, "affected_skills", None) or []:
        if skill not in cluster["skills"]:
            cluster["skills"].append(str(skill))
        if skill not in book["skills"]:
            book["skills"].append(str(skill))
    return True


def _top_tools(tool_counts: dict[str, int], limit: int = MAX_TOOLS_PER_BOOK) -> list[str]:
    return [tool for tool, _ in Counter(tool_counts).most_common(limit)]


# ─────────────────────────────────────────────────────────────────────────────
# Playbook executável — o livro não é só texto: ele carrega a configuração que
# a engine genérica (family_test_runner) consome. Nada aqui é instrução de
# teste hardcoded no código de execução: o seed curado (test_families) define
# validadores/prova, o merge H1 rankeia ferramentas e técnicas, e o runner só
# resolve mecânica (superfícies, dispatch Kali, parsers).
# ─────────────────────────────────────────────────────────────────────────────

# Superfícies do inventário ofensivo onde cada família procura entrada.
# Mecânica de resolução (não instrução de teste) — o runner traduz esses
# "kinds" em queries sobre OffensiveEndpoint.
FAMILY_SURFACE_KINDS: dict[str, list[str]] = {
    "sqli": ["parameterized_get", "post_form", "api_json"],
    "nosql_injection": ["parameterized_get", "post_form", "api_json"],
    "xss": ["parameterized_get", "post_form", "api_json"],
    "ssti": ["parameterized_get", "post_form", "api_json"],
    "rce": ["parameterized_get", "post_form", "api_json"],
    "lfri": ["parameterized_get", "file_params"],
    "path_traversal": ["parameterized_get", "file_params"],
    "ssrf": ["url_params"],
    "open_redirect": ["redirect_params"],
    "xxe": ["xml_body", "post_form"],
    "csrf": ["post_forms"],
    "header_injection": ["parameterized_get", "headers"],
    "http_request_smuggling": ["base_url"],
    # Famílias de superfície HTTP base: a manifestação natural é a raiz do alvo
    # (headers, banners, fingerprint) — sem endpoint parametrizado elas nunca
    # resolvem superfície e morrem com skipped:no_surface (facts negativos mudos).
    "info_exposure": ["base_url", "headers"],
    "security_headers": ["base_url", "headers"],
    "vulnerable_dependency": ["base_url"],
    "misconfiguration": ["base_url", "headers"],
    "tls_certificate": ["base_url"],
    "dos": ["base_url"],
    "jwt_oauth": ["auth_endpoints"],
    "weak_encoding": ["auth_endpoints"],
    "auth_bypass": ["auth_endpoints", "admin_paths"],
    "user_enum": ["auth_endpoints"],
    "idor": ["object_id_endpoints"],
    "bola_bfla": ["object_id_endpoints"],
    "broken_access_control": ["admin_paths", "object_id_endpoints"],
    "business_logic": ["post_forms", "api_json"],
    "file_upload": ["upload_endpoints"],
    "graphql_api": ["graphql_endpoints"],
    "mass_assignment": ["post_form", "api_json"],
    "prototype_pollution": ["api_json", "post_form"],
    "cors": ["base_url"],
    "web_cache": ["parameterized_get"],
    "race_condition": ["post_forms", "api_json"],
    "websocket": ["websocket_endpoints"],
    "prompt_injection": ["chat_endpoints", "api_json"],
    "deserialization": ["api_json", "post_form"],
}
_DEFAULT_SURFACE_KINDS = ["parameterized_get", "post_form"]

# Tags de cadeia (exploit_chain) que a prova da família alimenta.
FAMILY_CHAIN_TAGS: dict[str, list[str]] = {
    "sqli": ["sql_injection_parameter", "database_schema_mapped"],
    "xss": ["xss_found"],
    "ssti": ["ssti_found"],
    "ssrf": ["ssrf_found"],
    "rce": ["rce_found"],
    "lfri": ["lfi_found"],
    "path_traversal": ["lfi_found"],
    "jwt_oauth": ["jwt_found"],
    "auth_bypass": ["auth_bypass"],
    "idor": ["idor_found"],
    "bola_bfla": ["idor_found"],
    "broken_access_control": ["idor_found"],
    "open_redirect": ["open_redirect_found"],
    "cors": ["cors_found"],
    "http_request_smuggling": ["http_smuggling"],
    "web_cache": ["cache_deception"],
    "prototype_pollution": ["prototype_pollution"],
    "mass_assignment": ["mass_assignment"],
    "graphql_api": ["graphql_introspection"],
    "file_upload": ["upload_endpoint_found"],
    "weak_encoding": ["weak_crypto"],
    "subdomain_takeover": ["subdomain_takeover_candidate"],
    "misconfiguration": ["misconfig_found"],
    "tls_certificate": ["tls_weak"],
}

# Profiles que NÃO são ferramentas Kali (probes python/backend) — o runner
# genérico não despacha esses; as engines dedicadas cuidam deles.
NON_KALI_PROFILES = {
    "builtin",
    "differential",
    "timing",
    "business_logic_backend",
    "backend_control",
    "code_analyzer_backend",
    "manual_review",
    "manual_scope_review",
    "report_builder",
}

PLAYBOOK_SCHEMA_VERSION = 2


def _build_win_conditions(verification: dict[str, Any], evidence_bar: dict[str, Any]) -> dict[str, Any]:
    """Condições de vitória da família — usadas pelo goal_service para
    materializar goals de família e pela aceitação quantitativa.

    A parte textual (signal/policy) orienta o planner; a parte mecânica
    (min_observed_facts / proof_role_required) é checada sem LLM.
    """
    strong = [str(item) for item in (evidence_bar.get("strong") or []) if str(item).strip()]
    weak = [str(item) for item in (evidence_bar.get("weak") or []) if str(item).strip()]
    return {
        "signal": str(verification.get("signal") or ""),
        "method": str(verification.get("method") or ""),
        "confirming_tools": [str(t) for t in (verification.get("confirming_tools") or [])],
        "promote_when": strong,
        "do_not_promote_when": weak,
        "policy": str(evidence_bar.get("policy") or ""),
        "min_observed_facts": 1,
        "proof_role_required": bool(strong),
    }


def _build_family_playbook(family_id: str, book: dict[str, Any]) -> dict[str, Any]:
    """Monta o playbook executável do livro: seed curado + ranking H1.

    - validators/proof/evidence_bar/payloads vêm do seed curado (test_families);
    - tools e techniques são rankeados pelos relatórios H1 consolidados;
    - surface_kinds/chain_tags são mecânica de ligação com o inventário e com
      o exploit_chain (mapas estáticos acima, não instruções de teste).
    """
    from app.services.test_families import get_family

    family_id = str(family_id or "")
    fam = get_family(family_id) or {}
    pack = dict(fam.get("pack") or {})
    verification = dict(fam.get("verification") or {})

    validators: list[dict[str, Any]] = []
    for raw_validator in pack.get("validators") or []:
        tool = str(raw_validator.get("tool") or "").strip()
        if not tool:
            continue
        profile = str(raw_validator.get("profile") or "").strip()
        entry: dict[str, Any] = {
            "stage": int(raw_validator.get("stage") or 1),
            "tool": tool,
            "profile": profile,
            "note": str(raw_validator.get("note") or ""),
        }
        kali_profile = ""
        try:
            from app.services.kali_executor import profile_for_tool

            kali_profile = str(profile_for_tool(tool) or "")
        except Exception:  # noqa: BLE001
            kali_profile = ""
        if kali_profile and kali_profile not in NON_KALI_PROFILES and profile not in NON_KALI_PROFILES:
            entry["engine"] = "kali"
            entry["kali_profile"] = kali_profile
        else:
            entry["engine"] = "backend"
        validators.append(entry)

    h1_ranked = _top_tools(dict(book.get("tools") or {}))
    seed_tools = list((fam.get("tools") or {}).get("required") or []) + list(
        (fam.get("tools") or {}).get("optional") or []
    )
    tools: list[str] = []
    for tool in [*seed_tools, *h1_ranked]:
        if tool and tool not in tools:
            tools.append(tool)

    clusters: dict[str, Any] = dict(book.get("clusters") or {})
    techniques = [
        {
            "name": name,
            "reference_reports": len(list(cluster.get("reports") or [])),
            "tools": _top_tools(dict(cluster.get("tools") or {}), limit=6),
        }
        for name, cluster in sorted(clusters.items())
    ]

    return {
        "schema_version": PLAYBOOK_SCHEMA_VERSION,
        "family_id": family_id,
        "label": str(fam.get("label") or family_id.replace("_", " ").title()),
        "surface_kinds": list(FAMILY_SURFACE_KINDS.get(family_id) or _DEFAULT_SURFACE_KINDS),
        "chain_tags": list(FAMILY_CHAIN_TAGS.get(family_id) or []),
        "tools": tools[:MAX_TOOLS_PER_BOOK],
        "validators": validators,
        "proof": verification,
        "evidence_bar": dict(pack.get("evidence_bar") or {}),
        "win_conditions": _build_win_conditions(verification, dict(pack.get("evidence_bar") or {})),
        "payloads": list(pack.get("payloads") or [])[:12],
        "manual_techniques": list(pack.get("manual_techniques") or [])[:12],
        "max_targets": 3,
        "techniques": techniques,
        "source": f"skill_book v{int(book.get('version') or 0) or 1} + test_families seed",
    }


def render_skill_book_markdown(family_name: str, book: dict[str, Any]) -> str:
    """Renderiza o livro consolidado da família como um único documento markdown."""
    family_id = str(book.get("family_id") or "")
    source_index: dict[str, Any] = dict(book.get("source_index") or {})
    clusters: dict[str, Any] = dict(book.get("clusters") or {})
    total_reports = len(source_index)
    lines: list[str] = [
        f"# Skill Book — {family_name}",
        "",
        f"> Livro consolidado da família `{family_id}`. {total_reports} relatórios públicos HackerOne",
        f"> integrados em {len(clusters)} capítulos de técnica. Versão do livro: v{int(book.get('version') or 1)}.",
        f"> Última consolidação: {book.get('consolidated_at') or '-'}.",
        "",
        "## Como usar",
        "",
        "Cada capítulo consolida o que os relatórios públicos ensinam sobre uma técnica:",
        "ferramentas que mais funcionaram, fases do pentest onde aplicar, e os relatórios",
        "de referência para ler antes de montar a hipótese. Só promova finding com",
        "evidência reproduzida no alvo — este livro orienta, não substitui a prova.",
        "",
        "## Panorama",
        "",
        f"- Fases cobertas: {', '.join(book.get('phases') or []) or '-'}",
        f"- Skills relacionadas: {', '.join(book.get('skills') or []) or '-'}",
        f"- Ferramentas mais citadas: {', '.join(_top_tools(book.get('tools') or {})) or '-'}",
        "",
        "## Capítulos por técnica",
        "",
    ]
    for cluster_name in sorted(clusters):
        cluster = clusters[cluster_name]
        reports = list(cluster.get("reports") or [])
        lines.append(f"### {cluster_name.title()} ({len(reports)} relatórios de referência)")
        lines.append("")
        lines.append(f"- Ferramentas: {', '.join(_top_tools(cluster.get('tools') or {})) or '-'}")
        lines.append(f"- Fases: {', '.join(cluster.get('phases') or []) or '-'}")
        lines.append(f"- Skills: {', '.join(cluster.get('skills') or []) or '-'}")
        if reports:
            lines.append("- Relatórios de referência:")
            for report in reports[:MAX_REFERENCE_REPORTS_PER_CHAPTER]:
                url = report.get("url") or ""
                label = report.get("title") or report.get("id") or "-"
                lines.append(f"  - [{label}]({url})" if url else f"  - {label}")
        lines.append("")
    lines.append("## Índice de fontes consolidadas")
    lines.append("")
    for key in sorted(source_index)[:MAX_SOURCE_INDEX_PER_BOOK]:
        meta = source_index[key]
        label = meta.get("title") or key
        url = meta.get("url") or ""
        lines.append(f"- [{label}]({url})" if url else f"- {label}")
    markdown = "\n".join(lines).strip() + "\n"
    if len(markdown) > MAX_BOOK_MARKDOWN_CHARS:
        markdown = markdown[:MAX_BOOK_MARKDOWN_CHARS] + "\n\n_(livro truncado por limite de tamanho)_\n"
    return markdown


def _book_row_payload(family: dict[str, Any], book: dict[str, Any]) -> dict[str, Any]:
    family_id = str(book["family_id"])
    family_name = str(family.get("name") or family_id)
    source_index: dict[str, Any] = dict(book.get("source_index") or {})
    clusters: dict[str, Any] = dict(book.get("clusters") or {})
    markdown = render_skill_book_markdown(family_name, book)

    techniques: list[dict[str, Any]] = []
    for cluster_name in sorted(clusters):
        cluster = clusters[cluster_name]
        reports = list(cluster.get("reports") or [])
        techniques.append(
            {
                "name": cluster_name,
                "objective": f"Aplicar o padrão '{cluster_name}' consolidado de {len(reports)} relatórios H1 da família {family_id}.",
                "when_to_use": f"Fases {', '.join(cluster.get('phases') or []) or '-'}; endpoints/parâmetros compatíveis com {cluster_name}.",
                "evidence_signals": ["resposta diferencial observável", "request/response reproduzível", "stdout/json da ferramenta"],
                "tools": _top_tools(cluster.get("tools") or {}),
                "phases": list(cluster.get("phases") or []),
                "reference_report_ids": [str(r.get("id") or "") for r in reports if r.get("id")][:MAX_REFERENCE_REPORTS_PER_CHAPTER],
                "source": "skill_book_consolidated",
            }
        )

    total_reports = len(source_index)
    source_urls = [meta["url"] for meta in source_index.values() if meta.get("url")][:MAX_SOURCE_URLS_FIELD]
    phases = list(book.get("phases") or [])
    skills = list(book.get("skills") or [])
    tools = _top_tools(book.get("tools") or {})

    return {
        "title": f"Skill Book — {family_name} (consolidado H1)"[:255],
        "vulnerability_type": family_id[:120],
        "summary": (
            f"Livro consolidado da família {family_name}: {total_reports} relatórios públicos HackerOne "
            f"integrados em {len(clusters)} técnicas. Versão v{int(book.get('version') or 1)}. "
            f"Cada batch de aprendizado faz merge neste livro — relatórios já consolidados são "
            f"reconhecidos pelo índice de fontes e não duplicam conteúdo."
        ),
        "steps_to_reproduce": markdown[:16_000],
        "impact": (
            "Impacto consolidado da família: exposição, bypass, vazamento, execução ou tomada de conta "
            "conforme a técnica — cada capítulo indica as referências públicas correspondentes."
        ),
        "remediation": (
            "Reproduzir em ambiente autorizado, corrigir a causa raiz por técnica, adicionar teste "
            "regressivo e validar por reteste."
        ),
        "learned_mission": (
            f"Usar o Skill Book de {family_name} como playbook de hipóteses nas fases "
            f"{', '.join(phases) or '-'}; converter somente evidência reproduzida em finding."
        ),
        "learned_prompt": (
            f"Consulte o Skill Book da família {family_id} ({total_reports} relatórios consolidados). "
            f"Priorize ferramentas: {', '.join(tools[:6]) or 'manual'}. Exija evidência específica antes de criar finding."
        ),
        "learned_techniques": techniques,
        "technique_count": len(techniques),
        "affected_phases": phases,
        "affected_skills": skills,
        "recommended_tools": tools,
        "source_urls": source_urls,
        "url_count": total_reports,
        "raw_llm_response": markdown,
    }


def auto_approve_h1_crawler_learnings(db: Session, reviewer: User) -> int:
    """Aprova em bulk todas as linhas pendentes do crawler H1.

    Substitui o gate humano para essa fonte: o conteúdo consolidado vive nos
    livros por família, então a aprovação linha a linha não agrega — só atrasa.
    """
    now = datetime.now()
    updated = (
        db.query(VulnerabilityLearning)
        .filter(
            VulnerabilityLearning.status == "pending_review",
            VulnerabilityLearning.source_kind == SOURCE_KIND_CRAWLER,
        )
        .update(
            {
                VulnerabilityLearning.status: "accepted",
                VulnerabilityLearning.accepted_by_id: reviewer.id,
                VulnerabilityLearning.accepted_at: now,
                VulnerabilityLearning.rejected_at: None,
                VulnerabilityLearning.review_notes: "auto-approved: skill book pipeline",
                VulnerabilityLearning.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return int(updated or 0)


def consolidate_h1_crawler_learnings(
    db: Session,
    owner: User,
    *,
    families_dir: str | Path | None = None,
    delete_raw: bool = True,
) -> dict[str, Any]:
    """Faz merge das linhas raw aceitas do crawler nos livros por família.

    Um livro = uma linha VulnerabilityLearning com source_kind="skill_book".
    Relatórios já presentes no índice de fontes do livro são ignorados
    (dedup), então batches repetidos só agregam conteúdo novo. As linhas raw
    consolidadas são apagadas — o livro é o artefato único e duradouro.
    """
    families = load_family_definitions(families_dir)
    family_by_id = {f["family_id"]: f for f in families}

    raw_rows = (
        db.query(VulnerabilityLearning)
        .filter(
            VulnerabilityLearning.source_kind == SOURCE_KIND_CRAWLER,
            VulnerabilityLearning.status == "accepted",
        )
        .order_by(VulnerabilityLearning.id.asc())
        .yield_per(500)
    )

    grouped: dict[str, list[VulnerabilityLearning]] = {}
    scanned = 0
    for row in raw_rows:
        scanned += 1
        blob = _learning_blob_fields(row)
        family_id = classify_learning_family(blob, list(row.affected_skills or []), families)
        grouped.setdefault(family_id, []).append(row)

    now = datetime.now()
    books_written: dict[str, int] = {}
    duplicates = 0
    merged = 0
    for family_id, rows in sorted(grouped.items()):
        family = family_by_id.get(family_id) or {
            "family_id": family_id,
            "name": family_id.replace("_", " ").title(),
            "phase_ids": [],
        }
        book_row = (
            db.query(VulnerabilityLearning)
            .filter(
                VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK,
                VulnerabilityLearning.vulnerability_type == family_id,
            )
            .first()
        )
        if book_row is not None:
            book = _new_book_data(family_id)
            book.update(dict((book_row.raw_extraction or {}).get("skill_book") or {}))
            book["family_id"] = family_id
        else:
            book = _new_book_data(family_id)

        added = 0
        for row in rows:
            if _merge_row_into_book(book, row):
                added += 1
            else:
                duplicates += 1
        merged += added
        if added:
            book["version"] = int(book.get("version") or 0) + 1
        book["consolidated_at"] = now.isoformat()
        batches = list(book.get("batches") or [])
        batches.append({"at": now.isoformat(), "added": added, "batch_size": len(rows)})
        book["batches"] = batches[-MAX_BATCH_HISTORY:]

        payload = _book_row_payload(family, book)
        if book_row is None:
            book_row = VulnerabilityLearning(
                owner_id=owner.id,
                status="accepted",
                source_kind=SOURCE_KIND_BOOK,
                llm_model=BOOK_MODEL,
                accepted_by_id=owner.id,
                accepted_at=now,
                review_notes="livro consolidado automático",
            )
            db.add(book_row)
        for field, value in payload.items():
            setattr(book_row, field, value)
        raw_extraction = dict(book_row.raw_extraction or {})
        raw_extraction["skill_book"] = {
            "family_id": family_id,
            "version": book["version"],
            "batches": book["batches"],
            "consolidated_at": book["consolidated_at"],
            "source_index": dict(list(book["source_index"].items())[:MAX_SOURCE_INDEX_PER_BOOK]),
            "clusters": book["clusters"],
            "tools": book["tools"],
            "total_reports": len(book["source_index"]),
            "playbook": _build_family_playbook(family_id, book),
        }
        book_row.raw_extraction = raw_extraction
        book_row.updated_at = now
        books_written[family_id] = len(book["source_index"])
        db.flush()

    deleted_raw = 0
    if delete_raw and scanned:
        deleted_raw = (
            db.query(VulnerabilityLearning)
            .filter(
                VulnerabilityLearning.source_kind == SOURCE_KIND_CRAWLER,
                VulnerabilityLearning.status == "accepted",
            )
            .delete(synchronize_session=False)
        )
    db.commit()

    seed = ensure_seed_books(db, owner)

    return {
        "raw_rows_scanned": scanned,
        "reports_merged": merged,
        "reports_duplicated_skipped": duplicates,
        "raw_rows_deleted": int(deleted_raw or 0),
        "books": books_written,
        "books_written": len(books_written),
        "seed_books_created": seed["books_created"],
        "playbooks_backfilled": seed["playbooks_updated"],
    }


def ensure_seed_books(db: Session, owner: User) -> dict[str, Any]:
    """Garante 1 livro por família canônica e playbook em todos os livros.

    - Famílias canônicas (test_families) sem nenhum relatório H1 recebem um
      livro seed-only (versão 1, 0 relatórios) — a execução guiada funciona
      desde o primeiro scan mesmo antes do crawler cobrir a família.
    - Livros existentes (de consolidações anteriores ao playbook) recebem o
      playbook executável reconstruído a partir do conteúdo já consolidado.
    """
    from app.services.test_families import CANONICAL_FAMILY_IDS, get_family

    now = datetime.now()
    rows = (
        db.query(VulnerabilityLearning)
        .filter(VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK)
        .all()
    )
    existing = {str(row.vulnerability_type or ""): row for row in rows}

    playbooks_updated = 0
    for family_id, row in existing.items():
        raw_extraction = dict(row.raw_extraction or {})
        book = dict(raw_extraction.get("skill_book") or {})
        if book.get("playbook"):
            continue
        book.setdefault("family_id", family_id)
        book.setdefault("version", 1)
        book["playbook"] = _build_family_playbook(family_id, book)
        raw_extraction["skill_book"] = book
        row.raw_extraction = raw_extraction
        row.updated_at = now
        playbooks_updated += 1

    books_created: list[str] = []
    for family_id in CANONICAL_FAMILY_IDS:
        if family_id in existing:
            continue
        fam = get_family(family_id) or {}
        book = _new_book_data(family_id)
        book["version"] = 1
        book["consolidated_at"] = now.isoformat()
        payload = _book_row_payload(
            {"family_id": family_id, "name": str(fam.get("label") or family_id)},
            book,
        )
        row = VulnerabilityLearning(
            owner_id=owner.id,
            status="accepted",
            source_kind=SOURCE_KIND_BOOK,
            llm_model=BOOK_MODEL,
            accepted_by_id=owner.id,
            accepted_at=now,
            review_notes="livro seed automático (família canônica sem relatórios H1 ainda)",
        )
        db.add(row)
        for field, value in payload.items():
            setattr(row, field, value)
        book["playbook"] = _build_family_playbook(family_id, book)
        row.raw_extraction = {
            "skill_book": {
                "family_id": family_id,
                "version": book["version"],
                "batches": book["batches"],
                "consolidated_at": book["consolidated_at"],
                "source_index": {},
                "clusters": {},
                "tools": {},
                "total_reports": 0,
                "playbook": book["playbook"],
            }
        }
        row.updated_at = now
        books_created.append(family_id)

    db.commit()
    return {"books_created": books_created, "playbooks_updated": playbooks_updated}


def get_skill_book(db: Session, family_id: str) -> dict[str, Any] | None:
    """Livro completo da família (markdown + playbook executável)."""
    row = (
        db.query(VulnerabilityLearning)
        .filter(
            VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK,
            VulnerabilityLearning.vulnerability_type == str(family_id or ""),
        )
        .first()
    )
    if row is None:
        return None
    book = dict((row.raw_extraction or {}).get("skill_book") or {})
    return {
        "family_id": str(row.vulnerability_type or ""),
        "learning_id": row.id,
        "title": row.title,
        "version": int(book.get("version") or 1),
        "total_reports": int(book.get("total_reports") or 0),
        "markdown": row.raw_llm_response or "",
        "playbook": dict(book.get("playbook") or {}),
        "tools": list(row.recommended_tools or []),
    }


def list_skill_books(db: Session) -> list[dict[str, Any]]:
    rows = (
        db.query(VulnerabilityLearning)
        .filter(VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK)
        .order_by(VulnerabilityLearning.vulnerability_type.asc())
        .all()
    )
    books: list[dict[str, Any]] = []
    for row in rows:
        book = dict((row.raw_extraction or {}).get("skill_book") or {})
        books.append(
            {
                "learning_id": row.id,
                "family_id": row.vulnerability_type,
                "title": row.title,
                "version": int(book.get("version") or 1),
                "total_reports": int(book.get("total_reports") or row.url_count or 0),
                "techniques": int(row.technique_count or 0),
                "phases": row.affected_phases or [],
                "tools": row.recommended_tools or [],
                "consolidated_at": book.get("consolidated_at"),
                "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            }
        )
    return books


def get_skill_book_markdown(db: Session, family_id: str) -> dict[str, Any] | None:
    row = (
        db.query(VulnerabilityLearning)
        .filter(
            VulnerabilityLearning.source_kind == SOURCE_KIND_BOOK,
            VulnerabilityLearning.vulnerability_type == family_id,
        )
        .first()
    )
    if row is None:
        return None
    return {
        "family_id": family_id,
        "learning_id": row.id,
        "title": row.title,
        "markdown": row.raw_llm_response or "",
        "stats": {
            "total_reports": int((row.raw_extraction or {}).get("skill_book", {}).get("total_reports") or 0),
            "techniques": int(row.technique_count or 0),
        },
    }
