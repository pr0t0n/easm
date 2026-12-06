"""security_taxonomy.py — Pack de taxonomia de segurança embutido (visão ARTEX).

Três fontes canônicas carregadas de ``app/knowledge/data/`` (licenças e NOTICE
em ``app/knowledge/licenses/`` — não cobertas pela licença do repositório):

- ``attack``: MITRE ATT&CK techniques (a visão ofensiva — como o ataque anda);
- ``cwe``: MITRE CWE weaknesses (a classificação do achado);
- ``wstg``: OWASP Web Security Testing Guide (a metodologia de análise — o que
  um pentest web/API deveria exercitar).

Dois usos, espelhando o ``knowledge_lookup`` que o ARTEX expõe a planner e
workers:

1. ``search(source, query)`` / ``lookup(source, entry_id)`` — consulta por id
   ou keyword, usada por qualquer serviço (planner, relatório, enrichment);
2. ``FAMILY_TAXONOMY`` — família canônica → refs curadas (cwe/wstg/attack),
   alimentando o situational do planner (a LLM planeja com a metodologia WSTG
   e cita ids nos facts/findings), o enriquecimento de findings (CWE) e o
   scorecard de metodologia (cobertura WSTG por categoria).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_DATA_DIR = Path(__file__).resolve().parents[1] / "knowledge" / "data"
_SOURCES = ("attack", "cwe", "wstg")
_DESC_CAP = 240

_PACKS: dict[str, list[dict[str, Any]]] = {}
_BY_ID: dict[str, dict[str, dict[str, Any]]] = {}


def _load(source: str) -> list[dict[str, Any]]:
    source = str(source or "").strip().lower()
    if source not in _SOURCES:
        raise ValueError(f"fonte desconhecida: {source!r} (use attack|cwe|wstg)")
    if source not in _PACKS:
        path = _DATA_DIR / f"{source}.json"
        with path.open(encoding="utf-8") as fh:
            payload = json.load(fh)
        entries = [dict(e) for e in payload.get("entries") or []]
        _PACKS[source] = entries
        _BY_ID[source] = {str(e.get("id") or "").upper(): e for e in entries}
    return _PACKS[source]


def _shape(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(entry.get("id") or ""),
        "name": str(entry.get("name") or ""),
        "category": list(entry.get("category") or []),
        "description": str(entry.get("description") or "")[:_DESC_CAP],
        "truncated": bool(entry.get("truncated")),
        "url": str(entry.get("url") or ""),
    }


def lookup(source: str, entry_id: str) -> dict[str, Any] | None:
    """Entrada exata por id (T1190, CWE-79, WSTG-INJT-04). None se ausente."""
    _load(source)
    key = str(entry_id or "").strip().upper()
    entry = _BY_ID[source].get(key)
    return _shape(entry) if entry else None


def search(source: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Busca por id (exato/prefixo) ou keyword em nome+descrição.

    Espelha o comportamento do pack do ARTEX: ids vêm primeiro, keywords
    ordenadas por nº de termos casados. Limit default 5, max 20.
    """
    entries = _load(source)
    q = str(query or "").strip()
    if not q:
        return []
    limit = max(1, min(int(limit or 5), 20))
    upper = q.upper()

    exact = _BY_ID[source].get(upper)
    if exact is not None:
        return [_shape(exact)]

    prefix = [_shape(e) for e in entries if str(e.get("id") or "").upper().startswith(upper)][:limit]
    if prefix:
        return prefix

    terms = [t for t in q.lower().split() if len(t) >= 2]
    if not terms:
        return []
    # Hits no NOME pesam mais que hits só na descrição — senão "sql injection"
    # enterra CWE-89 atrás de qualquer weakness cuja descrição cite SQL.
    scored: list[tuple[int, int, dict[str, Any]]] = []
    for entry in entries:
        name = str(entry.get("name") or "").lower()
        desc = str(entry.get("description") or "").lower()
        name_hits = sum(1 for t in terms if t in name)
        desc_hits = sum(1 for t in terms if t in desc)
        if name_hits or desc_hits:
            scored.append((name_hits, name_hits + desc_hits, entry))
    scored.sort(key=lambda item: (-item[0], -item[1], str(item[2].get("id") or "")))
    return [_shape(entry) for _name_hits, _total, entry in scored[:limit]]


# ── Família canônica → taxonomia curada ──────────────────────────────────────
# Cada família aponta as fraquezas (CWE), os testes metodológicos (WSTG) e as
# técnicas ofensivas (ATT&CK) que a representam. Ids verificados contra os
# packs em tests/test_security_taxonomy.py — se o pack muda, o teste quebra.

FAMILY_TAXONOMY: dict[str, dict[str, list[str]]] = {
    "xss": {"cwe": ["CWE-79"], "wstg": ["WSTG-INJT-01", "WSTG-INJT-02", "WSTG-CLNT-01"], "attack": ["T1059.007", "T1189"]},
    "sqli": {"cwe": ["CWE-89"], "wstg": ["WSTG-INJT-04"], "attack": ["T1190"]},
    "nosql_injection": {"cwe": ["CWE-943"], "wstg": ["WSTG-INJT-10"], "attack": ["T1190"]},
    "rce": {"cwe": ["CWE-94", "CWE-78"], "wstg": ["WSTG-INJT-10", "WSTG-INJT-11"], "attack": ["T1190", "T1059", "T1505.003"]},
    "ssrf": {"cwe": ["CWE-918"], "wstg": ["WSTG-INJT-18"], "attack": ["T1190", "T1090"]},
    "xxe": {"cwe": ["CWE-611"], "wstg": ["WSTG-INJT-06"], "attack": ["T1190", "T1005"]},
    "ssti": {"cwe": ["CWE-1336"], "wstg": ["WSTG-INJT-17"], "attack": ["T1190", "T1059"]},
    "lfri": {"cwe": ["CWE-22", "CWE-98"], "wstg": ["WSTG-ATHZ-01"], "attack": ["T1005", "T1190"]},
    "path_traversal": {"cwe": ["CWE-22"], "wstg": ["WSTG-ATHZ-01"], "attack": ["T1005"]},
    "idor": {"cwe": ["CWE-639"], "wstg": ["WSTG-ATHZ-04", "WSTG-APIT-02"], "attack": ["T1190"]},
    "bola_bfla": {"cwe": ["CWE-862", "CWE-639"], "wstg": ["WSTG-APIT-02", "WSTG-APIT-04"], "attack": ["T1190"]},
    "broken_access_control": {"cwe": ["CWE-862", "CWE-863", "CWE-284"], "wstg": ["WSTG-ATHZ-02", "WSTG-ATHZ-03"], "attack": ["T1190", "T1078"]},
    "auth_bypass": {"cwe": ["CWE-287", "CWE-306"], "wstg": ["WSTG-ATHN-03", "WSTG-ATHN-01"], "attack": ["T1078", "T1110"]},
    "user_enum": {"cwe": ["CWE-204"], "wstg": ["WSTG-IDNT-04", "WSTG-ATHN-02"], "attack": ["T1110.004", "T1110.001"]},
    "jwt_oauth": {"cwe": ["CWE-345", "CWE-347"], "wstg": ["WSTG-SESS-10", "WSTG-ATHZ-05", "WSTG-ATHN-13"], "attack": ["T1539", "T1550.001"]},
    "csrf": {"cwe": ["CWE-352"], "wstg": ["WSTG-SESS-05"], "attack": ["T1189"]},
    "open_redirect": {"cwe": ["CWE-601"], "wstg": ["WSTG-INJT-23", "WSTG-CLNT-04"], "attack": ["T1189"]},
    "cors": {"cwe": ["CWE-942", "CWE-346"], "wstg": ["WSTG-CLNT-07"], "attack": ["T1189"]},
    "clickjacking": {"cwe": ["CWE-1021"], "wstg": ["WSTG-CLNT-08"], "attack": ["T1189"]},
    "header_injection": {"cwe": ["CWE-113", "CWE-644"], "wstg": ["WSTG-INJT-14", "WSTG-INJT-16"], "attack": ["T1071"]},
    "http_request_smuggling": {"cwe": ["CWE-444"], "wstg": ["WSTG-INJT-15"], "attack": ["T1071"]},
    "file_upload": {"cwe": ["CWE-434"], "wstg": ["WSTG-BUSL-08", "WSTG-BUSL-09"], "attack": ["T1505.003", "T1190"]},
    "deserialization": {"cwe": ["CWE-502"], "wstg": ["WSTG-INJT-22"], "attack": ["T1190", "T1059"]},
    "mass_assignment": {"cwe": ["CWE-915"], "wstg": ["WSTG-INJT-19", "WSTG-APIT-07"], "attack": ["T1190"]},
    "prototype_pollution": {"cwe": ["CWE-1321"], "wstg": ["WSTG-INJT-21"], "attack": ["T1059.007"]},
    "graphql_api": {"cwe": ["CWE-200"], "wstg": ["WSTG-APIT-99"], "attack": ["T1190"]},
    "websocket": {"cwe": ["CWE-1385"], "wstg": ["WSTG-CLNT-09"], "attack": ["T1071"]},
    "subdomain_takeover": {"cwe": ["CWE-1188"], "wstg": ["WSTG-CONF-08"], "attack": ["T1584.001"]},
    "cloud_exposure": {"cwe": ["CWE-200", "CWE-532"], "wstg": ["WSTG-CONF-09"], "attack": ["T1552.005", "T1530"]},
    "secrets": {"cwe": ["CWE-798", "CWE-312"], "wstg": ["WSTG-INFO-05", "WSTG-CONF-03"], "attack": ["T1552", "T1552.001"]},
    "info_exposure": {"cwe": ["CWE-200", "CWE-209"], "wstg": ["WSTG-ERRH-01", "WSTG-INFO-05", "WSTG-CONF-03"], "attack": ["T1592"]},
    "security_headers": {"cwe": ["CWE-693"], "wstg": ["WSTG-CONF-10", "WSTG-CONF-12", "WSTG-CONF-06"], "attack": []},
    "tls_certificate": {"cwe": ["CWE-295", "CWE-327", "CWE-319"], "wstg": ["WSTG-CRYP-01", "WSTG-CRYP-04"], "attack": ["T1557"]},
    "vulnerable_dependency": {"cwe": ["CWE-1104", "CWE-829"], "wstg": ["WSTG-CONF-02"], "attack": ["T1195.002"]},
    "business_logic": {"cwe": ["CWE-841"], "wstg": ["WSTG-BUSL-01", "WSTG-BUSL-06", "WSTG-BUSL-10"], "attack": ["T1190"]},
    "excessive_data_exposure": {"cwe": ["CWE-200"], "wstg": ["WSTG-APIT-03"], "attack": ["T1592"]},
    "race_condition": {"cwe": ["CWE-362", "CWE-367"], "wstg": ["WSTG-BUSL-03"], "attack": ["T1499.004"]},
    "dos": {"cwe": ["CWE-400", "CWE-770"], "wstg": ["WSTG-APIT-06", "WSTG-INJT-27"], "attack": ["T1498", "T1499"]},
    "rate_limiting": {"cwe": ["CWE-770"], "wstg": ["WSTG-APIT-06", "WSTG-ATHN-02"], "attack": ["T1110"]},
    "prompt_injection": {"cwe": ["CWE-77"], "wstg": [], "attack": ["T1059"]},
    "type_juggling": {"cwe": ["CWE-697"], "wstg": [], "attack": ["T1190"]},
    "weak_encoding": {"cwe": ["CWE-116"], "wstg": [], "attack": ["T1027"]},
    "web_cache": {"cwe": ["CWE-525"], "wstg": ["WSTG-CONF-14"], "attack": ["T1027"]},
    "waf_bypass": {"cwe": ["CWE-693"], "wstg": [], "attack": ["T1027", "T1090"]},
    "misconfiguration": {"cwe": ["CWE-1188"], "wstg": ["WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-04", "WSTG-CONF-05"], "attack": ["T1190"]},
    "recon": {"cwe": [], "wstg": ["WSTG-INFO-04", "WSTG-INFO-06", "WSTG-INFO-09"], "attack": ["T1595", "T1593", "T1592"]},
}


def taxonomy_for_family(family_id: str, *, max_per_source: int = 3) -> dict[str, list[dict[str, Any]]]:
    """Refs resolvidas da família: {cwe: [...], wstg: [...], attack: [...]}.

    Entradas inexistentes no pack são omitidas (nunca quebra o chamador).
    """
    refs = FAMILY_TAXONOMY.get(str(family_id or "").strip()) or {}
    out: dict[str, list[dict[str, Any]]] = {"cwe": [], "wstg": [], "attack": []}
    for source in out:
        for entry_id in list(refs.get(source) or [])[:max_per_source]:
            try:
                entry = lookup(source, entry_id)
            except ValueError:
                entry = None
            if entry:
                out[source].append(entry)
    return out


def default_cwe_for_family(family_id: str) -> dict[str, Any] | None:
    """CWE primária da família (para enriquecer finding sem classificação)."""
    entries = taxonomy_for_family(family_id, max_per_source=1)["cwe"]
    return entries[0] if entries else None


def wstg_categories_for_families(families: list[str] | set[str]) -> dict[str, list[str]]:
    """Categorias WSTG exercitadas por um conjunto de famílias.

    Usado pelo scorecard de metodologia: família testada → os testes WSTG
    dela contam como cobertos; o delta contra o pack inteiro mostra o que a
    metodologia ainda não exerceu.
    """
    covered: dict[str, set[str]] = {}
    for family in families:
        for entry in taxonomy_for_family(family)["wstg"]:
            for category in entry.get("category") or []:
                covered.setdefault(str(category), set()).add(entry["id"])
    return {category: sorted(ids) for category, ids in sorted(covered.items())}


def all_wstg_categories() -> dict[str, list[str]]:
    """Todas as categorias WSTG do pack → ids (universo da metodologia)."""
    cats: dict[str, list[str]] = {}
    for entry in _load("wstg"):
        for category in entry.get("category") or []:
            cats.setdefault(str(category), []).append(str(entry.get("id") or ""))
    return {category: sorted(ids) for category, ids in sorted(cats.items())}
