"""Testes do pack de taxonomia (visão ARTEX: attack/cwe/wstg).

Garante que os packs carregam, que lookup/search funcionam nos três formatos
e — principalmente — que TODO id referenciado no FAMILY_TAXONOMY existe no
pack correspondente (se o pack muda, este teste quebra, não o runtime).
"""
from __future__ import annotations

import pytest

from app.services.security_taxonomy import (
    FAMILY_TAXONOMY,
    all_wstg_categories,
    default_cwe_for_family,
    lookup,
    search,
    taxonomy_for_family,
    wstg_categories_for_families,
)


def test_lookup_exato_por_id_nas_tres_fontes():
    assert lookup("attack", "T1190")["name"] == "Exploit Public-Facing Application"
    assert lookup("cwe", "CWE-79")["name"].startswith("Improper Neutralization")
    assert lookup("wstg", "WSTG-INJT-04")["name"] == "SQL Injection"
    assert lookup("cwe", "CWE-999999") is None


def test_lookup_case_insensitive_e_shape():
    entry = lookup("attack", "t1190")
    assert entry is not None
    assert set(entry) == {"id", "name", "category", "description", "truncated", "url"}
    assert entry["url"].startswith("https://attack.mitre.org/")
    assert len(entry["description"]) <= 240


def test_search_por_prefixo_de_id():
    results = search("wstg", "WSTG-INJT", limit=5)
    assert len(results) == 5
    assert all(r["id"].startswith("WSTG-INJT") for r in results)


def test_search_por_keyword():
    results = search("cwe", "sql injection", limit=5)
    assert results
    assert any(r["id"] == "CWE-89" for r in results)


def test_search_fonte_desconhecida_levanta():
    with pytest.raises(ValueError):
        search("nist", "xss")


def test_family_taxonomy_todos_ids_resolvem_nos_packs():
    invalidos = []
    for family, refs in FAMILY_TAXONOMY.items():
        for source, ids in refs.items():
            for entry_id in ids:
                if lookup(source, entry_id) is None:
                    invalidos.append((family, source, entry_id))
    assert invalidos == []


def test_family_taxonomy_so_familias_canonicas():
    from app.services.test_families import CANONICAL_FAMILY_IDS

    for family in FAMILY_TAXONOMY:
        assert family in CANONICAL_FAMILY_IDS


def test_taxonomy_for_family_resolve_com_nomes():
    refs = taxonomy_for_family("xss")
    assert refs["cwe"][0]["id"] == "CWE-79"
    assert any(e["id"] == "WSTG-INJT-01" for e in refs["wstg"])
    assert refs["cwe"][0]["name"]  # nome veio resolvido do pack
    assert taxonomy_for_family("familia_inventada") == {"cwe": [], "wstg": [], "attack": []}


def test_default_cwe_for_family():
    assert default_cwe_for_family("sqli")["id"] == "CWE-89"
    assert default_cwe_for_family("recon") is None  # recon não tem CWE


def test_wstg_categories_cobertura():
    covered = wstg_categories_for_families({"xss", "sqli"})
    assert "Injection" in covered
    assert "Client-side" in covered
    all_cats = all_wstg_categories()
    assert len(all_cats) >= 10
    assert set(covered) <= set(all_cats)


def test_max_per_source_limita_entradas():
    refs = taxonomy_for_family("misconfiguration", max_per_source=2)
    assert len(refs["wstg"]) == 2
