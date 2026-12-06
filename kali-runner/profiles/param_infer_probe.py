#!/usr/bin/env python3
"""param_infer_probe.py — descoberta de parâmetros por inferência de erro.

Equivalente ao "Phase 5c" do ARTEX (api-recon): manda o request INCOMPLETO e
lê a mensagem de erro do alvo — `field 'x' is required`, `missing parameter`,
`400: y must be a string` — para descobrir parâmetros obrigatórios que nem o
crawl nem o fuzzing de nomes revelam. É recon de parâmetro, NÃO teste de
vulnerabilidade: payloads são vazios/placeholder, nada destrutivo.

Fluxo (determinístico):
1. Baseline: POST sem body (ou GET sem query) → captura status + corpo.
2. Extrai nomes de campo das mensagens de erro (regexes genéricas multi-framework).
3. Confirmação: reenvia COM cada candidato (valor placeholder) — se o erro muda
   (outro campo passa a faltar ou o status muda), o parâmetro é real.
4. Saída JSON por linha: {"param": name, "location": ..., "confidence": ...,
   "evidence": ..., "status_before": ..., "status_after": ...}

argv[1] URL     endpoint alvo (POST ou GET — method inferido do arg extra)
argv[2] METHOD  opcional: GET|POST|PUT|PATCH (default: POST se URL sem query)
argv[3] HEADER  opcional: "Key: Value" repetível via vírgula (auth do grafo)
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

URL = sys.argv[1] if len(sys.argv) > 1 else ""
METHOD = (sys.argv[2].upper() if len(sys.argv) > 2 and sys.argv[2] else
          ("GET" if urllib.parse.urlparse(URL).query else "POST"))
RAW_HEADERS = sys.argv[3] if len(sys.argv) > 3 else ""
HEADERS = {}
for pair in (RAW_HEADERS.split(",") if RAW_HEADERS else []):
    if ":" in pair:
        k, v = pair.split(":", 1)
        HEADERS[k.strip()] = v.strip()

TIMEOUT = 10
PLACEHOLDER = "pnt0"

# Mensagens de erro genéricas multi-framework (django/rails/express/spring/
# laravel/fastapi). Cada regex captura o NOME do campo.
_FIELD_ERROR_PATTERNS = [
    re.compile(r"field ['\"]([\w.\[\]-]+)['\"] is required", re.I),
    re.compile(r"['\"]([\w.\[\]-]+)['\"] is required", re.I),
    re.compile(r"missing (?:required )?(?:parameter|param|field|argument)[: ]+['\"]?([\w.\[\]-]+)", re.I),
    re.compile(r"(?:parameter|param|field|argument) ['\"]([\w.\[\]-]+)['\"] is missing", re.I),
    re.compile(r"required (?:parameter|param|field|argument)[: ]+['\"]?([\w.\[\]-]+)", re.I),
    re.compile(r"['\"]([\w.\[\]-]+)['\"] (?:must|should) (?:be|not be blank)", re.I),
    re.compile(r"\"([\w.\[\]-]+)\":\s*\[\"[^\"]*required[^\"]*\"\]", re.I),
]
_MAX_PARAMS = 12


def _request(method: str, url: str, body: dict | None) -> tuple[int, str]:
    data = None
    headers = dict(HEADERS)
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(200_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(200_000).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return exc.code, ""
    except Exception as exc:  # noqa: BLE001 — alvo inalcançável/timeout
        return 0, f"probe_error: {type(exc).__name__}"


def _extract_fields(body: str) -> list[str]:
    found: list[str] = []
    for pattern in _FIELD_ERROR_PATTERNS:
        for match in pattern.finditer(body or ""):
            name = match.group(1).strip()
            if name and len(name) <= 60 and name not in found:
                found.append(name)
            if len(found) >= _MAX_PARAMS:
                return found
    return found


def main() -> None:
    if not URL:
        print(json.dumps({"error": "no_target"}))
        return
    base_body = {} if METHOD != "GET" else None
    status_before, body_before = _request(METHOD, URL, base_body)
    candidates = _extract_fields(body_before)
    location = "query" if METHOD == "GET" else "body"

    emitted = 0
    for name in candidates:
        if emitted >= _MAX_PARAMS:
            break
        if METHOD == "GET":
            sep = "&" if urllib.parse.urlparse(URL).query else "?"
            status_after, body_after = _request("GET", f"{URL}{sep}{urllib.parse.quote(name)}={PLACEHOLDER}", None)
        else:
            status_after, body_after = _request(METHOD, URL, {name: PLACEHOLDER})
        # Confirmação: o erro mudou de foco (outro campo, outro status, outra
        # mensagem) — o nome era de fato um parâmetro que o alvo esperava.
        confirmed = (status_after != status_before) or (body_after != body_before)
        print(json.dumps({
            "param": name,
            "location": location,
            "confidence": "observed" if confirmed else "candidate",
            "evidence": (body_before or "")[:200],
            "status_before": status_before,
            "status_after": status_after,
        }))
        emitted += 1

    if not emitted:
        print(json.dumps({
            "status": status_before,
            "note": "sem mensagem de erro com nome de campo — endpoint não revela schema por inferência",
            "evidence": (body_before or "")[:200],
        }))


if __name__ == "__main__":
    main()
