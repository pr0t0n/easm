"""Detector de falso positivo "200 que é bloqueio de WAF" — content discovery.

Caso real (2026-11-24, rbac141.anac.gov.br /api/backup): dirsearch reportou 200,
mas quem respondeu foi o WAF (F5 BIG-IP ASM) com página de bloqueio:

    <title>Request Rejected</title> ... The requested URL was rejected.
    Your support ID is: 4342166951287588089

WAFs como F5/ASM, Incapsula, Barracuda, FortiWeb e ModSecurity frequentemente
respondem HTTP 200 (ou 403) com uma página HTML de bloqueio estática. Sem
revalidação do CORPO, qualquer path brute-forçado vira "endpoint descoberto".

Dois sinais, em ordem de força:
  1. ASSINATURA: corpo contém marcador conhecido de página de bloqueio de WAF
     → waf_block (forte, marca endpoint como FP);
  2. BASELINE CANÁRIO: um path aleatório inexistente retorna corpo quase
     idêntico ao do candidato (similaridade ≥ 0.90 após normalizar IDs de
     suporte) → soft_404/waf_block genérico (suspeito, confidence rebaixada).
"""

from __future__ import annotations

import re
import secrets
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlparse

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=10.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 40
_SIMILARITY_THRESHOLD = 0.90

# Assinaturas de páginas de bloqueio de WAF (case-insensitive).
WAF_BLOCK_SIGNATURES: tuple[tuple[str, str], ...] = (
    (r"request rejected.*support id|the requested url was rejected", "f5_bigip_asm"),
    (r"incapsula incident id|visid_incap|_incap_ses", "incapsula"),
    (r"attention required!.*cloudflare|error 1020|cf-ray.*blocked", "cloudflare"),
    (r"access denied.*reference #[0-9a-f.]+|akamai.*reference #", "akamai"),
    (r"you have been blocked.*barracuda|barracuda.*block", "barracuda"),
    (r"fortiweb.*block|blocked by fortiweb|fortiweb-id", "fortiweb"),
    (r"modsecurity|mod_security|not acceptable!.*mod_security", "modsecurity"),
    (r"sucuri (website )?firewall|access denied - sucuri", "sucuri"),
    (r"aws waf|awselb.*blocked|x-amzn-requestid.*blocked", "aws_waf"),
    (r"imperva.*block|blocked by imperva", "imperva"),
    (r"web application firewall.*blocked|waf.*blocked this request", "generic_waf"),
)

_DISCOVERY_TOOLS = {"dirsearch", "dirsearch-api", "dirsearch-api-post", "gobuster", "feroxbuster", "ffuf", "ffuf-content"}


def detect_waf_block(body: str, headers: dict | None = None, status_code: int | None = None) -> dict[str, Any] | None:
    """Retorna detalhes se o corpo for uma página de bloqueio de WAF, senão None."""
    text = str(body or "")[:20000]
    if not text:
        return None
    for pattern, waf in WAF_BLOCK_SIGNATURES:
        if re.search(pattern, text, re.I | re.S):
            return {"kind": "waf_block", "waf": waf, "pattern": pattern,
                    "status_code": status_code, "snippet": text[:300]}
    return None


def _normalize_block_body(body: str) -> str:
    """Normaliza corpo para comparação: remove support IDs, números e espaços."""
    text = re.sub(r"(support id is:?|reference #|incident id:?)\s*[0-9a-f.-]+", " ", str(body or ""), flags=re.I)
    text = re.sub(r"\d+", " ", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def body_similarity(a: str, b: str) -> float:
    """Similaridade 0..1 entre corpos normalizados (ignora IDs de suporte)."""
    na, nb = _normalize_block_body(a), _normalize_block_body(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    return SequenceMatcher(None, na[:4000], nb[:4000]).ratio()


def _canary_url(origin: str) -> str:
    return f"{origin}/easm-canary-{secrets.token_hex(8)}"


def _extract_urls_from_finding_evidence(details: dict[str, Any]) -> list[str]:
    """Extrai URLs com status das linhas 'URL [200]' do evidence agregado."""
    out: list[str] = []
    for line in str(details.get("evidence") or "").splitlines():
        m = re.match(r"\s*(https?://\S+)\s*\[(\d{3})\]", line)
        if m and m.group(2) == "200":
            out.append(m.group(1))
    return out


def _revalidate_finding_paths(db, job, client, baselines: dict[str, str], result: dict[str, Any]) -> None:
    """Revalida paths dentro de findings agregados de content discovery.

    dirsearch-api agrega N paths num único finding ("Paths sensiveis expostos:
    N encontrados") sem OffensiveEndpoint por path — o FP de WAF vive aqui.
    Amostra até 6 paths por finding: se TODOS os amostrados forem bloqueio de
    WAF/soft-404, o finding inteiro vira FP; se parte for válida, anota o
    detalhamento por path em details["waf_revalidation"] sem derrubar o resto.
    """
    from app.models.models import Finding

    findings = (
        db.query(Finding)
        .filter(
            Finding.scan_job_id == int(job.id),
            Finding.tool.in_(sorted(_DISCOVERY_TOOLS)),
            Finding.is_false_positive.is_(False),
        )
        .order_by(Finding.id.asc())
        .limit(30)
        .all()
    )
    for finding in findings:
        details = dict(finding.details or {})
        if details.get("waf_revalidation"):
            continue
        urls = _extract_urls_from_finding_evidence(details)[:6]
        if not urls:
            continue
        blocked: list[str] = []
        valid: list[str] = []
        for url in urls:
            origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
            try:
                if origin not in baselines:
                    baselines[origin] = client.get(_canary_url(origin)).text or ""
                resp = client.get(url)
            except Exception:
                continue  # sem egress agora ≠ prova; não classifica
            result["checked"] += 1
            body = resp.text or ""
            if detect_waf_block(body, dict(resp.headers), resp.status_code) or (
                baselines[origin] and body_similarity(body, baselines[origin]) >= _SIMILARITY_THRESHOLD
            ):
                blocked.append(url)
            else:
                valid.append(url)
        if not blocked:
            continue
        if blocked and not valid:
            finding.is_false_positive = True
            finding.verification_status = "refuted"
            finding.fp_notes = (
                f"FP automático: {len(blocked)} path(s) revalidado(s) com página de bloqueio de "
                f"WAF/soft-404 respondendo status 200; nenhum path amostrado retornou conteúdo real "
                f"(waf_block_detector)."
            )
            result["waf_blocked"] += len(blocked)
            result["findings_marked_fp"] += 1
        else:
            details["waf_revalidation"] = {
                "blocked_by_waf": blocked, "valid_paths": valid,
                "note": f"{len(blocked)} de {len(blocked) + len(valid)} paths amostrados são páginas de bloqueio de WAF",
            }
            finding.details = details
            result["soft_404_suspect"] += len(blocked)
        result["endpoints_flagged"].extend({"url": u, "reason": "finding_path_waf_block"} for u in blocked)


def revalidate_scan_content_discovery(db, job, *, execution_context: str = "external",
                                      max_endpoints: int = _MAX_ENDPOINTS) -> dict[str, Any]:
    """Revalida endpoints 200 vindos de content discovery contra páginas de WAF.

    Para cada endpoint 200 de dirsearch/gobuster/feroxbuster/ffuf do scan:
    refaz o GET, checa assinatura de WAF e compara com baseline canário por
    origem. Marca endpoint com tag waf_block_200 / soft_404_suspect e marca
    findings ligados como is_false_positive.
    """
    from app.models.models import Finding, OffensiveEndpoint

    result: dict[str, Any] = {
        "checked": 0, "waf_blocked": 0, "soft_404_suspect": 0,
        "endpoints_flagged": [], "findings_marked_fp": 0, "safe_proof": True,
    }
    rows = (
        db.query(OffensiveEndpoint)
        .filter(
            OffensiveEndpoint.scan_job_id == int(job.id),
            OffensiveEndpoint.status_code == 200,
            OffensiveEndpoint.source_tool.in_(sorted(_DISCOVERY_TOOLS)),
        )
        .order_by(OffensiveEndpoint.id.asc())
        .limit(max_endpoints * 3)
        .all()
    )
    rows = [r for r in rows if not set(r.tags or []) & {"waf_block_200", "soft_404_suspect"}]
    rows = rows[:max_endpoints]

    baselines: dict[str, str] = {}  # origin -> corpo canário normalizado
    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False,
                          headers={"User-Agent": "Mozilla/5.0 (easm-waf-block-revalidation)"}) as client:
            for ep in rows:
                url = str(ep.url or "")
                if not url.startswith("http"):
                    continue
                origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                try:
                    if origin not in baselines:
                        baselines[origin] = client.get(_canary_url(origin)).text or ""
                    resp = client.get(url)
                except Exception:
                    continue
                result["checked"] += 1
                body = resp.text or ""

                hit = detect_waf_block(body, dict(resp.headers), resp.status_code)
                if hit:
                    result["waf_blocked"] += 1
                    _flag_endpoint(db, ep, "waf_block_200", confidence=10, metadata={
                        "fp_reason": "waf_block_page_with_200",
                        "waf": hit["waf"], "block_snippet": hit["snippet"][:300],
                        "revalidation": "assinatura de página de bloqueio de WAF no corpo da resposta 200",
                    })
                    result["endpoints_flagged"].append({"url": url, "reason": f"waf_block:{hit['waf']}"})
                    continue

                sim = body_similarity(body, baselines[origin])
                if sim >= _SIMILARITY_THRESHOLD:
                    result["soft_404_suspect"] += 1
                    _flag_endpoint(db, ep, "soft_404_suspect", confidence=25, metadata={
                        "fp_reason": "soft_404_or_generic_waf_block",
                        "baseline_similarity": round(sim, 3),
                        "revalidation": "corpo do 200 quase idêntico ao de path canário inexistente",
                    })
                    result["endpoints_flagged"].append({"url": url, "reason": f"soft_404:sim={sim:.2f}"})

            # Findings agregados de content discovery (dirsearch-api & cia):
            # os paths vivem em details.evidence, não em OffensiveEndpoint.
            _revalidate_finding_paths(db, job, client, baselines, result)
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    # Marca findings ligados aos endpoints flagados como falso positivo.
    flagged_urls = {str(e["url"]) for e in result["endpoints_flagged"]}
    if flagged_urls:
        findings = (
            db.query(Finding)
            .filter(Finding.scan_job_id == int(job.id), Finding.is_false_positive.is_(False))
            .all()
        )
        for finding in findings:
            details = dict(finding.details or {})
            tool = str(details.get("tool") or "").lower()
            if tool not in _DISCOVERY_TOOLS:
                continue
            matched = str(details.get("matched_at") or details.get("asset") or "")
            if matched not in flagged_urls:
                continue
            finding.is_false_positive = True
            finding.fp_notes = (
                "FP automático: resposta 200 é página de bloqueio de WAF / soft-404 "
                "(waf_block_detector.revalidate_scan_content_discovery)."
            )
            finding.verification_status = "refuted"
            result["findings_marked_fp"] += 1

    try:
        db.commit()
    except Exception:
        db.rollback()
    if not result["endpoints_flagged"]:
        result["note"] = f"{result['checked']} endpoints revalidados — nenhuma página de bloqueio de WAF detectada."
    return result


def _flag_endpoint(db, endpoint, tag: str, *, confidence: int, metadata: dict[str, Any]) -> None:
    tags = list(endpoint.tags or [])
    if tag not in tags:
        tags.append(tag)
    endpoint.tags = tags
    endpoint.confidence = min(int(endpoint.confidence or 60), confidence)
    merged = dict(endpoint.endpoint_metadata or {})
    merged.update(metadata)
    endpoint.endpoint_metadata = merged
    try:
        from sqlalchemy.orm.attributes import flag_modified

        flag_modified(endpoint, "tags")
        flag_modified(endpoint, "endpoint_metadata")
    except Exception:
        pass
