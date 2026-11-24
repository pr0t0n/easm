from __future__ import annotations

from app.services.waf_block_detector import (
    body_similarity,
    detect_waf_block,
    _normalize_block_body,
)

# Página real de bloqueio F5 BIG-IP ASM reportada pelo usuário em 2026-11-24
# (rbac141.anac.gov.br/api/backup retornou HTTP 200 com este corpo).
F5_BLOCK_PAGE = (
    "<html><head><title>Request Rejected</title></head><body>"
    "The requested URL was rejected. Please consult with your administrator.<br><br>"
    "Your support ID is: 4342166951287588089<br><br>"
    "<a href='javascript:history.back();'>[Go Back]</a></body></html>"
)


def test_f5_block_page_with_200_is_detected_as_waf_block():
    hit = detect_waf_block(F5_BLOCK_PAGE, {}, 200)

    assert hit is not None
    assert hit["kind"] == "waf_block"
    assert hit["waf"] == "f5_bigip_asm"
    assert hit["status_code"] == 200


def test_normal_200_page_is_not_flagged():
    body = "<html><head><title>Backup API</title></head><body>{\"status\":\"ok\"}</body></html>"

    assert detect_waf_block(body, {}, 200) is None


def test_support_id_rotation_does_not_defeat_similarity():
    page_a = F5_BLOCK_PAGE.replace("4342166951287588089", "1111111111111111111")
    page_b = F5_BLOCK_PAGE.replace("4342166951287588089", "9999999999999999999")

    assert body_similarity(page_a, page_b) >= 0.90
    assert _normalize_block_body(page_a) == _normalize_block_body(page_b)


def test_distinct_pages_have_low_similarity():
    real_page = "<html><body><h1>Dashboard</h1><p>Dados reais da aplicação.</p></body></html>"

    assert body_similarity(F5_BLOCK_PAGE, real_page) < 0.90


def test_incapsula_and_cloudflare_signatures():
    incapsula = detect_waf_block("<html>Incapsula incident ID: 123-456</html>", {}, 200)
    cloudflare = detect_waf_block("<html><title>Attention Required! | Cloudflare</title></html>", {}, 403)

    assert incapsula and incapsula["waf"] == "incapsula"
    assert cloudflare and cloudflare["waf"] == "cloudflare"


def test_empty_body_is_not_flagged():
    assert detect_waf_block("", {}, 200) is None
    assert body_similarity("", "anything") == 0.0


def test_extract_urls_from_finding_evidence():
    from app.services.waf_block_detector import _extract_urls_from_finding_evidence

    details = {"evidence": ("https://h.test/api/backup [200]\n"
                            "https://h.test/api/config/all [200]\n"
                            "https://h.test/old [404]\n"
                            "sem url aqui")}
    urls = _extract_urls_from_finding_evidence(details)
    assert urls == ["https://h.test/api/backup", "https://h.test/api/config/all"]


def test_dirsearch_aggregated_finding_paths_all_match_f5_block():
    """Reproduz o FP real: 17 paths REST distintos, todos 200 = página de bloqueio."""
    from app.services.waf_block_detector import detect_waf_block

    # Simula o que a revalidação encontra ao refazer o GET de cada path: o WAF
    # responde a MESMA página de bloqueio (só o support ID muda).
    for path in ("/api/backup", "/api/config/all", "/api/config/create", "/api/config/delete"):
        body = F5_BLOCK_PAGE.replace("4342166951287588089", str(abs(hash(path))))
        hit = detect_waf_block(body, {}, 200)
        assert hit and hit["waf"] == "f5_bigip_asm", path
