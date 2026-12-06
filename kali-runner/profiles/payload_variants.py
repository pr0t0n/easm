"""payload_variants.py — gerador mecânico de variantes de payload (attack-variants).

Mesma semente, N formas de entrega: o que separa "o WAF/filtro segurou" de
"o WAF/filtro segurou UMA codificação". Toda transformação é pura (sem rede)
— os probes que consomem estas variantes decidem onde e como replayar.

Famílias de transformação (determinísticas, sem LLM):
- encoding: URL encode simples/duplo, Unicode escape, entidade HTML, base64
- case: alternância de caixa (contorna filtros case-sensitive)
- comments/whitespace: comentários SQL/C-style e tabs/CR onde o parser tolera
- concat: quebra de keyword em partes (alert → 'al'+'ert' / CONCAT em SQL)
- quote: troca de aspas e envelope (aspas simples/duplas/backtick/sem aspas)
"""
from __future__ import annotations

import base64
import urllib.parse


def _url_encode_once(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _url_encode_twice(value: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="=%")


def _unicode_escape(value: str) -> str:
    return "".join(ch if ord(ch) < 128 else f"\\u{ord(ch):04x}" for ch in value)


def _html_entity(value: str) -> str:
    return "".join(f"&#{ord(ch)};" if not ch.isalnum() else ch for ch in value)


def _base64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _case_toggle(value: str) -> str:
    return "".join(ch.upper() if i % 2 else ch.lower() for i, ch in enumerate(value))


def _sql_comments(value: str) -> str:
    return value.replace(" ", "/**/")


def _whitespace_tabs(value: str) -> str:
    return value.replace(" ", "\t")


def _crlf_whitespace(value: str) -> str:
    return value.replace(" ", "%0a")


def _js_concat(value: str) -> str:
    for keyword in ("alert", "confirm", "prompt"):
        if keyword in value:
            return value.replace(keyword, f"'{keyword[:2]}'+'{keyword[2:]}'")
    return value


def _sql_concat(value: str) -> str:
    for keyword in ("UNION", "SELECT"):
        if keyword.upper() in value.upper():
            idx = value.upper().index(keyword.upper())
            word = value[idx : idx + len(keyword)]
            return value.replace(word, word[:2] + "/**/" + word[2:])
    return value


def _quote_swap(value: str) -> str:
    if '"' in value:
        return value.replace('"', "'")
    if "'" in value:
        return value.replace("'", '"')
    return value


def _no_quote_envelope(value: str) -> str:
    for ch in ("'", '"'):
        value = value.replace(ch, "")
    return value


_TRANSFORMS: dict[str, list[tuple[str, object]]] = {
    "encoding": [
        ("url_encode_1x", _url_encode_once),
        ("url_encode_2x", _url_encode_twice),
        ("unicode_escape", _unicode_escape),
        ("html_entity", _html_entity),
        ("base64", _base64),
    ],
    "case": [("case_toggle", _case_toggle)],
    "comments": [
        ("sql_comment_squeeze", _sql_comments),
        ("sql_concat_split", _sql_concat),
    ],
    "whitespace": [
        ("tab_whitespace", _whitespace_tabs),
        ("crlf_whitespace", _crlf_whitespace),
    ],
    "concat": [("js_string_concat", _js_concat)],
    "quote": [
        ("quote_swap", _quote_swap),
        ("no_quote_envelope", _no_quote_envelope),
    ],
}

# Famílias de vulnerabilidade → classes de transformação que fazem sentido.
_FAMILY_TRANSFORM_CLASSES: dict[str, list[str]] = {
    "xss": ["encoding", "case", "concat", "quote"],
    "sqli": ["comments", "encoding", "case", "whitespace"],
    "waf_bypass": ["encoding", "case", "comments", "whitespace", "concat", "quote"],
}


def variants(seed: str, family: str = "waf_bypass", *, limit: int = 24) -> list[dict[str, str]]:
    """Gera variantes da semente. Retorna [{"technique", "payload"}] deduplicado."""
    classes = _FAMILY_TRANSFORM_CLASSES.get(str(family or "").lower(), list(_TRANSFORMS.keys()))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for class_name in classes:
        for technique, fn in _TRANSFORMS.get(class_name, []):
            try:
                payload = str(fn(seed))
            except Exception:  # noqa: BLE001 — uma transformação ruim não para as demais
                continue
            if not payload or payload == seed or payload in seen:
                continue
            seen.add(payload)
            out.append({"technique": technique, "payload": payload})
            if len(out) >= limit:
                return out
    return out
