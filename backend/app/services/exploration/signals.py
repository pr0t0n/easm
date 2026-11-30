"""signals.py — extrator mecânico de sinais do stdout das ferramentas.

A prova (parser → finding) é o fechamento; os SINAIS são o cheiro que guia o
depth-first: erro SQL vazado, payload refletido, stack trace, HTTP 500 — tudo
isso vira fact ``observed`` mesmo sem prova parseada, para o planner escalar
a ferramenta certa em cima do fio quente.

A contrapartida da missão ("ver até onde existe controle de segurança") é o
detector de controles: WAF, bloqueio, rate limit — registrados como facts de
controle, que são resultado legítimo do scan, não ruído.

Tudo aqui é regex/keyword determinístico — nenhuma decisão delegada ao LLM.
"""

from __future__ import annotations

import re
from typing import Any

MAX_SIGNALS_PER_RUN = 4
MAX_CONTROLS_PER_RUN = 3

# (signal_id, regex, famílias que o sinal sugere, trecho-âncora)
_SQL_ERROR = re.compile(
    r"(sql syntax|mysql_fetch|mysql_num_rows|ORA-\d{4}|PostgreSQL.*ERROR|"
    r"sqlite3?\.OperationalError|unclosed quotation mark|quoted string not properly terminated|"
    r"Microsoft OLE DB Provider for SQL Server|SqlException|Npgsql\.|"
    r"supplied argument is not a valid MySQL|ODBC SQL Server Driver)",
    re.I,
)
_XSS_REFLECTION = re.compile(
    r"(<script>alert|onerror\s*=|javascript:|<img[^>]+onerror|dalfox|xss.*reflect)",
    re.I,
)
_STACK_TRACE = re.compile(
    r"(stack trace|traceback \(most recent call last\)|at\s+[\w.]+\([\w.]+:\d+\)|"
    r"System\.Exception|NullReferenceException|Fatal error)",
    re.I,
)
_TEMPLATE_ERROR = re.compile(r"(jinja2|twig|freemarker|velocity|smarty).*(error|exception)", re.I)
_JWT_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
_HTTP_500 = re.compile(r"\bHTTP/1\.[01] 500\b|\bstatus.{0,12}500\b|Internal Server Error", re.I)

_SIGNAL_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("sql_error", _SQL_ERROR, "sqli"),
    ("xss_reflection", _XSS_REFLECTION, "xss"),
    ("stack_trace", _STACK_TRACE, "info_exposure"),
    ("template_error", _TEMPLATE_ERROR, "ssti"),
    ("jwt_token", _JWT_TOKEN, "jwt_oauth"),
    ("http_500", _HTTP_500, ""),  # sem família canônica própria — herda a do intent
]

_WAF_SIGNATURES = re.compile(
    r"(cloudflare|akamai|imperva|incapsula|mod_security|modsecurity|sucuri|"
    r"aws waf|barracuda|f5 big-ip|fortiweb|denied by|web application firewall)",
    re.I,
)
_BLOCK_STATUS = re.compile(r"\b(401|403|406|419|429|501)\b")
_BLOCK_TEXT = re.compile(
    r"(access denied|request blocked|blocked by|forbidden|not acceptable|"
    r"rate limit|too many requests|captcha|challenge-platform)",
    re.I,
)


def _excerpt(line: str, limit: int = 160) -> str:
    return line.strip()[:limit]


def extract_signals(stdout: str, *, family_id: str | None = None) -> list[dict[str, Any]]:
    """Sinais ofensivos no stdout — o 'sangue' que manda cavar mais fundo.

    ``family_hint`` marca o sinal com a família sugerida pelo padrão (o sinal
    pode ser de OUTRA família que a do intent — erro SQL num probe de XSS é
    informação valiosa, não descarte).
    """
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in str(stdout or "").splitlines():
        if not line.strip():
            continue
        for signal_id, pattern, suggested_family in _SIGNAL_PATTERNS:
            if signal_id in seen or not pattern.search(line):
                continue
            seen.add(signal_id)
            found.append({
                "signal": signal_id,
                "suggested_family": suggested_family,
                "intent_family": str(family_id or "") or None,
                "excerpt": _excerpt(line),
            })
            break
        if len(found) >= MAX_SIGNALS_PER_RUN:
            break
    return found


def detect_security_controls(stdout: str) -> list[dict[str, Any]]:
    """Controles de segurança observados — medida de 'até onde vai o controle'."""
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in str(stdout or "").splitlines():
        text = line.strip()
        if not text:
            continue
        if "waf" not in seen and _WAF_SIGNATURES.search(text):
            seen.add("waf")
            found.append({"control": "waf", "excerpt": _excerpt(text)})
            continue
        if "block_status" not in seen and _BLOCK_STATUS.search(text) and _BLOCK_TEXT.search(text):
            seen.add("block_status")
            found.append({"control": "block_or_filter", "excerpt": _excerpt(text)})
            continue
        if "rate_limit" not in seen and re.search(r"(rate.?limit|too many requests|\b429\b)", text, re.I):
            seen.add("rate_limit")
            found.append({"control": "rate_limit", "excerpt": _excerpt(text)})
        if len(found) >= MAX_CONTROLS_PER_RUN:
            break
    return found
