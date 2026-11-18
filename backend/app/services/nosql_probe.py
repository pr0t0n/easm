"""Verifier ativo de NoSQL Injection (MongoDB-style) — read-only, seguro.

Testa parâmetros com OPERADORES NoSQL inócuos ([$ne], [$gt], [$regex]) e confirma
por:
  - SINAL DE ERRO do banco (MongoError/CastError/BSON/$where...) → forte; ou
  - RESPOSTA DIFERENCIAL (o operador é interpretado como query → corpo muda
    significativamente vs baseline).

Disciplina (igual rce_proof/bola_probe): prova com evidência; nunca extrai dados,
nunca altera. Se nada diferencia, retorna refutado honestamente.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

_TIMEOUT = httpx.Timeout(connect=6.0, read=12.0, write=6.0, pool=6.0)
_MAX_ENDPOINTS = 20

# Assinaturas de erro de NoSQL/Mongo na resposta (prova forte).
_ERROR_RE = re.compile(
    r"(MongoError|Mongo\s*Server|BSONError|CastError|E11000|\$where|"
    r"unexpected token.*\$|querySelector|MongooseError|unterminated)", re.I)

# Resposta diferencial PODE ser vazamento real ou só página de erro/redirect.
# Sem essa análise, um delta de tamanho virava "confirmed" — evidência fraca.
_RECORD_RE = re.compile(r'"[\w\-]+"\s*:\s*', re.DOTALL)          # JSON com campos
_HTML_ERROR_RE = re.compile(r"(<html|<!doctype|<title>|stack trace|exception|error page)", re.I)
_REDIRECT_RE = re.compile(r'(window\.location|http-equiv="refresh"|location\.href)', re.I)


def _classify_differential(body: str) -> tuple[str, str]:
    """Classifica o corpo da resposta diferencial: 'data_leak' (registros),
    'error_page', 'redirect', 'unknown'. Retorna também amostra redigida."""
    text = body or ""
    if not text.strip():
        return "empty", ""
    if _REDIRECT_RE.search(text) and len(_RECORD_RE.findall(text)) < 5:
        return "redirect", ""
    if _HTML_ERROR_RE.search(text) and len(_RECORD_RE.findall(text)) < 5:
        sample = re.sub(r"\s+", " ", text)[:160]
        return "error_page", sample
    records = _RECORD_RE.findall(text)
    if len(records) >= 5:
        # amostra de um suposto registro, sem dados sensíveis completos
        m = re.search(r'"[\w\-]+"\s*:\s*"([^"]{0,60})', text)
        sample = (m.group(0)[:80] + "…") if m else re.sub(r"\s+", " ", text)[:120] + "…"
        return "data_leak", sample
    return "unknown", re.sub(r"\s+", " ", text)[:120]

# Operadores benignos (não destrutivos) para teste diferencial.
_OPERATORS = ["[$ne]", "[$gt]", "[$regex]"]
_QUERY_PARAM = re.compile(r"([?&])([A-Za-z_][\w\-]*)=([^&#]*)")

# Apenas estes operadores, quando encontrados nas learnings H1, são EXECUTADOS.
# [$where] e afins executam JS no banco — NUNCA auto-executados; viram nota de
# técnica manual no finding (política: probe read-only).
_SAFE_LEARNING_OPERATORS = {"[$ne]", "[$gt]", "[$regex]", "[$eq]", "[$nin]", "[$exists]"}
_OPERATOR_RE = re.compile(r"\[\$(\w{1,12})\]")
_UNSAFE_NOTES = {"[$where]", "[$mapReduce]", "[$accumulator]", "[$function]"}


def operators_from_h1_learnings(db: Any) -> tuple[list[str], list[str]]:
    """Extrai operadores NoSQL do corpus H1 aceito. Retorna (operadores seguros
    a executar, técnicas NÃO executadas que vão para análise manual).

    As 12-13 learnings NoSQLi do corpus incluem padrões de fase genéricos
    (rasos) e reports reais com operadores no corpo — o regex pega os dois e o
    allowlist decide o que é executável."""
    from app.models.models import VulnerabilityLearning

    rows = (
        db.query(VulnerabilityLearning)
        .filter(VulnerabilityLearning.status == "accepted")
        .filter(
            VulnerabilityLearning.title.ilike("%nosql%")
            | VulnerabilityLearning.title.ilike("%mongo%")
            | VulnerabilityLearning.summary.ilike("%mongo%")
            # operadores moram nos steps de reports classificados como idor/
            # info_exposure — título não revela; '[\$' literal casa [ $ne ] etc.
            | VulnerabilityLearning.steps_to_reproduce.ilike("%[$%")
            | VulnerabilityLearning.learned_prompt.ilike("%mongo%")
        )
        .limit(150)
        .all()
    )
    safe: list[str] = []
    manual: list[str] = []
    for row in rows:
        text = " ".join([
            str(getattr(row, "title", "") or ""),
            str(getattr(row, "summary", "") or "")[:3000],
            str(getattr(row, "steps_to_reproduce", "") or "")[:3000],
        ])
        for op in _OPERATOR_RE.findall(text):
            token = f"[${op}]"
            if token in _SAFE_LEARNING_OPERATORS and token not in safe:
                safe.append(token)
            elif token in _UNSAFE_NOTES and token not in manual:
                manual.append(token)
    return safe[:6], manual[:5]


def _inject_operator(url: str, op: str) -> str | None:
    """Transforma o 1º param ?p=v em ?p[$ne]=v (injeção de operador)."""
    m = _QUERY_PARAM.search(url)
    if not m:
        return None
    sep, name, val = m.group(1), m.group(2), m.group(3)
    return url[:m.start()] + f"{sep}{name}{op}={val}" + url[m.end():]


def _candidate_endpoints(urls: list[str]) -> list[str]:
    out, seen = [], set()
    _static = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|woff2?|ico|map|webp)(?:\?|$)", re.I)
    for u in urls:
        if not isinstance(u, str) or not u.startswith("http") or "=" not in u:
            continue
        if not _QUERY_PARAM.search(u) or _static.search(u):
            continue
        key = re.sub(r"=[^&#]*", "=V", u)
        if key not in seen:
            seen.add(key)
            out.append(u)
        if len(out) >= _MAX_ENDPOINTS:
            break
    return out


def _fetch_limited(client: httpx.Client, url: str, headers: dict, max_redirects: int = 5) -> httpx.Response | None:
    """GET seguindo redirects MANUALMENTE até max_redirects. Em loop de redirect
    (hosts homolog), devolve a última resposta em vez de abortar — sem isso o
    probe pulava silenciosamente TODO o host (except continue)."""
    current, redirects = url, 0
    while True:
        try:
            r = client.get(current, headers=headers)
        except Exception:
            return None
        if r.is_redirect and redirects < max_redirects:
            location = r.headers.get("location") or ""
            if not location:
                return r
            from urllib.parse import urljoin
            current = urljoin(current, location)
            redirects += 1
            continue
        return r


def verify_nosql(
    endpoints: list[str],
    auth_headers: dict | None = None,
    *,
    extra_operators: list[str] | None = None,
) -> dict:
    """Testa NoSQLi nos endpoints com parâmetro. Read-only."""
    auth = {k: v for k, v in (auth_headers or {}).items() if v}
    ua = {"User-Agent": "Mozilla/5.0 (easm-nosql-probe)", **auth}
    result = {"confirmed": False, "findings": [], "attempts": 0, "safe_proof": True}
    # Operadores das learnings H1 (allowlist segura) entram na frente; o
    # hardcoded cobre corpus frio. Dedup preserva ordem.
    operators = list(dict.fromkeys([*(extra_operators or []), *_OPERATORS]))[:6]
    cands = _candidate_endpoints(endpoints)
    if not cands:
        result["note"] = "Nenhum endpoint com parâmetro para testar NoSQLi."
        return result

    try:
        with httpx.Client(timeout=_TIMEOUT, follow_redirects=False, verify=False) as c:
            for url in cands:
                try:
                    base = _fetch_limited(c, url, ua)
                    if base is None:
                        continue
                except Exception:
                    continue
                base_len = len(base.text or "")
                for op in operators:
                    inj = _inject_operator(url, op)
                    if not inj:
                        break
                    result["attempts"] += 1
                    try:
                        r = _fetch_limited(c, inj, ua)
                        if r is None:
                            continue
                    except Exception:
                        continue
                    body = r.text or ""
                    # 1) erro de banco = prova forte
                    em = _ERROR_RE.search(body)
                    if em:
                        result["confirmed"] = True
                        result["findings"].append({
                            "endpoint": url, "payload": inj,
                            "evidence": f"Operador {op} disparou erro NoSQL: …{body[max(0,em.start()-20):em.end()+40]}…",
                            "severity": "high", "vuln_family": "nosql_injection", "kind": "error-based",
                        })
                        break
                    # 2) diferencial — só vira confirmação se o corpo trouxer
                    # REGISTROS (vazamento real). Delta de tamanho sozinho é
                    # hipótese (pode ser página de erro/redirect).
                    if r.status_code == 200 and base.status_code == 200 and base_len > 0:
                        if abs(len(body) - base_len) > max(800, base_len * 0.6):
                            kind_body, sample = _classify_differential(body)
                            if kind_body == "data_leak":
                                result["confirmed"] = True
                                result["findings"].append({
                                    "endpoint": url, "payload": inj,
                                    "evidence": (f"Operador {op}: resposta com REGISTROS "
                                                 f"(base={base_len} → inj={len(body)} bytes; "
                                                 f"amostra redigida: {sample}) — operador interpretado "
                                                 f"como query NoSQL com retorno de dados."),
                                    "severity": "high", "vuln_family": "nosql_injection",
                                    "kind": "differential-data",
                                })
                            else:
                                result["findings"].append({
                                    "endpoint": url, "payload": inj,
                                    "evidence": (f"Operador {op}: resposta diferencial "
                                                 f"(base={base_len} → inj={len(body)} bytes; corpo="
                                                 f"{kind_body}) — delta isolado NÃO é prova; "
                                                 f"analisar conteúdo e tentar bypass de autenticação "
                                                 f"com [$regex]."),
                                    "severity": "medium", "vuln_family": "nosql_injection",
                                    "kind": "differential-weak",
                                })
                            break
    except Exception as exc:
        result["note"] = f"erro: {type(exc).__name__}"
        return result

    if not result["confirmed"]:
        result["note"] = f"{result['attempts']} testes — sem sinal de NoSQLi. Não comprovado."
    return result


def run_nosql_for_scan(db, job, *, execution_context: str = "external") -> dict:
    """Coleta endpoints com parâmetro descobertos + roda o probe + persiste."""
    from app.models.models import Finding

    state = dict(getattr(job, "state_data", None) or {})
    execution_context = str(execution_context or "external").lower()
    if execution_context not in {"external", "internal"}:
        execution_context = "external"
    auth = {}
    if execution_context == "internal":
        try:
            from app.services.auth_session_manager import AuthSessionManager

            material = AuthSessionManager(db, job).get_material()
            if material and material.valid:
                auth = dict(material.headers or {})
                cookies = dict(material.cookies or {})
                if cookies and not any(str(k).lower() == "cookie" for k in auth):
                    auth["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        except Exception:
            try:
                from app.services.scan_intelligence import auth_headers_from_state
                auth = auth_headers_from_state(state) or {}
            except Exception:
                auth = {}
    urls = list(state.get("discovered_endpoints") or [])
    if execution_context == "internal":
        urls.extend(list(state.get("internal_discovered_endpoints") or []))
    try:
        for (det,) in db.query(Finding.details).filter(Finding.scan_job_id == job.id).limit(800).all():
            if isinstance(det, dict):
                u = det.get("matched_at") or det.get("url")
                if u:
                    urls.append(str(u))
    except Exception:
        pass

    # Operadores extraídos do corpus H1 (allowlist segura; [$where] etc. viram
    # nota de técnica manual, nunca executado).
    h1_ops, h1_manual = [], []
    try:
        h1_ops, h1_manual = operators_from_h1_learnings(db)
    except Exception:
        pass

    res = verify_nosql(urls, auth, extra_operators=h1_ops)
    if h1_manual:
        res["manual_techniques_from_h1"] = h1_manual
    created = 0
    if res.get("findings"):
        raw = [{
            "title": f"NoSQL Injection ({f.get('kind')}): {f['endpoint'][:110]}",
            "severity": f.get("severity", "high"), "risk_score": 8 if f.get("severity") == "high" else 5,
            "details": {
                "tool": "nosql_probe", "asset": f.get("endpoint"), "matched_at": f.get("endpoint"),
                "payload": f.get("payload"), "evidence": f.get("evidence"),
                "owasp_category": "A03:2021 Injection",
                # Só error-based ou differential-data com REGISTROS é confirmed;
                # delta de tamanho sozinho entra como hipótese a validar.
                "verification_status": "confirmed" if f.get("kind") in {"error-based", "differential-data"} else "hypothesis",
                "vuln_family": "nosql_injection",
                "execution_context": execution_context,
                "discovery_method": "injeção de operador NoSQL ([$ne]/[$gt]/[$regex]) read-only"
                + (f" + operadores do corpus H1: {', '.join(h1_ops)}" if h1_ops else ""),
                "h1_operators_tested": list(h1_ops or []),
                "h1_manual_techniques": list(h1_manual or []),
            },
        } for f in res["findings"]]
        try:
            from app.services.findings_extractor import persist_finding_dicts
            created = persist_finding_dicts(db, job, raw, default_tool="nosql_probe",
                                            default_target=str(getattr(job, "target_query", "") or ""),
                                            source_item=None)
        except Exception:
            pass
    res["findings_created"] = created
    return res
