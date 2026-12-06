#!/usr/bin/env python3
"""js_harvest_probe.py — harvest estático de JS (Phase 1/1b do ARTEX api-recon).

O crawl BFS e o katana veem o HTML; a superfície REST real de uma SPA vive nos
bundles JS. Este probe:
1. Baixa o HTML da raiz e coleta os <script src>.
2. Descobre o manifest webpack/Vite (asset manifest, chunkmap, build manifest)
   e baixa TODOS os chunks lazy listados — os endpoints de áreas pouco
   navegadas moram em chunks que nenhum crawl renderizado dispara.
3. Extrai API paths por regex ("/api/...", graphql, rest, v1/v2) com janela
   âncora de ±120 chars para achar o objeto de parâmetros (params/data/body).
4. Saída JSON por linha:
   {"type":"endpoint","method":..., "path":...}   (METHOD inferido do contexto)
   {"type":"param","path":..., "fields":[...]}    (anchor-window do callsite)

argv[1] URL        raiz do alvo
argv[2] MAX_CHUNKS opcional (default 40)
argv[3] HEADER     opcional "Key: Value" csv (auth do grafo)
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

URL = sys.argv[1] if len(sys.argv) > 1 else ""
MAX_CHUNKS = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 40
RAW_HEADERS = sys.argv[3] if len(sys.argv) > 3 else ""
HEADERS = {}
for pair in (RAW_HEADERS.split(",") if RAW_HEADERS else []):
    if ":" in pair:
        k, v = pair.split(":", 1)
        HEADERS[k.strip()] = v.strip()

TIMEOUT = 15
MAX_BODY_BYTES = 400_000
_SCRIPT_SRC = re.compile(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', re.I)
# Manifests webpack (window.__webpack_require__ / *.chunk.js referenciados) e
# Vite (assets/*-*.js no manifest). Para o harvest não precisamos do manifesto
# perfeito: todos os srcs diretos + os caminhos de chunk referenciados nos JS
# já baixados cobrem o grosso dos bundles.
_CHUNK_REF = re.compile(r'["\']([^"\']+\.(?:chunk\.)?js)["\']', re.I)
_API_PATH = re.compile(r'["\'`](/(?:api|rest|graphql|v\d|auth|user|users|admin|ajax)[\w./:{}-]{1,120})["\'`]', re.I)
_METHOD_HINT = re.compile(r'(get|post|put|patch|delete)\s*[(:]', re.I)
_PARAM_OBJ = re.compile(r'(?:params|data|body|payload)\s*:\s*\{([^{}]{0,400})\}', re.I)
_FIELD_NAME = re.compile(r'([\w$-]{1,40})\s*:')
_STATIC_NOISE = (".css", ".png", ".svg", ".woff", ".ico", ".map")
# URLs absolutas para outros hosts que o próprio código da aplicação declara.
# Genérico de propósito: nenhuma lista de provedores — a LLM do grafo é quem
# analisa e classifica o que cada host é (backend cloud, API, SaaS, CDN).
_ABS_URL = re.compile(
    r'https?://(?:[\w-]+\.)+[\w-]{2,}(?::\d{1,5})?(?:/[^\s"\'<>`\\]{0,140})?',
    re.I,
)
MAX_EXTERNAL_HOSTS = 30


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers=dict(HEADERS))
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            if "javascript" not in (resp.headers.get("content-type") or "").lower() \
               and "html" not in (resp.headers.get("content-type") or "").lower() \
               and "json" not in (resp.headers.get("content-type") or "").lower():
                return ""
            return resp.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 — chunk 404/timeout não derruba o harvest
        return ""


def _absolutize(src: str, base: str) -> str | None:
    url = urllib.parse.urljoin(base, src)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return None
    root = urllib.parse.urlparse(URL)
    if (parsed.hostname or "") != (root.hostname or ""):
        return None  # mesmo host — CDN externo fica fora do escopo do recon
    return url


def _external_refs_from(body: str, root_host: str, seen_hosts: set[str]) -> list[dict]:
    """Refs absolutas para OUTROS hosts declaradas no código da aplicação.

    A aplicação declara a própria arquitetura no bundle (backends, serviços
    de nuvem, APIs que ela chama). Aqui só medimos o que ela declara —
    nada de lista hardcoded de provedores: quem analisa e classifica cada
    host é a LLM do grafo.
    """
    refs: list[dict] = []
    for match in _ABS_URL.finditer(body or ""):
        url = match.group(0).rstrip('.,;)]}')
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not host or host == root_host or host.endswith(f".{root_host}"):
            continue  # mesmo domínio — já coberto pelo recon de escopo
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        window = body[max(0, match.start() - 60): match.end() + 60]
        context = " ".join(window.split())[:120]
        refs.append({"host": host, "url": url[:300], "context": context})
        if len(seen_hosts) >= MAX_EXTERNAL_HOSTS:
            break
    return refs


def main() -> None:
    if not URL:
        print(json.dumps({"error": "no_target"}))
        return
    root_host = (urllib.parse.urlparse(URL).hostname or "").lower()
    html = _fetch(URL)
    queue: list[str] = []
    seen: set[str] = set()
    for src in _SCRIPT_SRC.findall(html):
        url = _absolutize(src, URL)
        if url and url not in seen:
            seen.add(url)
            queue.append(url)

    endpoints: dict[str, str] = {}
    params: dict[str, list[str]] = {}
    chunks_downloaded = 0
    external_refs: list[dict] = []
    seen_ext_hosts: set[str] = set()
    external_refs.extend(_external_refs_from(html, root_host, seen_ext_hosts))

    cursor = 0
    while cursor < len(queue) and chunks_downloaded < MAX_CHUNKS:
        js_url = queue[cursor]
        cursor += 1
        body = _fetch(js_url)
        if not body:
            continue
        chunks_downloaded += 1
        external_refs.extend(_external_refs_from(body, root_host, seen_ext_hosts))
        # descobre novos chunks referenciados (lazy loading)
        for ref in _CHUNK_REF.findall(body):
            url = _absolutize(ref, js_url)
            if url and url not in seen and len(queue) < MAX_CHUNKS * 2:
                seen.add(url)
                queue.append(url)
        # endpoints + janela âncora de params
        for match in _API_PATH.finditer(body):
            path = match.group(1)
            if path.lower().endswith(_STATIC_NOISE):
                continue
            window = body[max(0, match.start() - 200): match.end() + 200]
            method_match = _METHOD_HINT.search(window)
            method = method_match.group(1).upper() if method_match else "GET"
            endpoints[path] = method
            obj = _PARAM_OBJ.search(window)
            if obj:
                fields = [f for f in _FIELD_NAME.findall(obj.group(1))][:10]
                if fields:
                    bucket = params.setdefault(path, [])
                    for field in fields:
                        if field not in bucket:
                            bucket.append(field)

    for path, method in sorted(endpoints.items())[:300]:
        print(json.dumps({"type": "endpoint", "method": method, "path": path}))
    for path, fields in list(params.items())[:100]:
        print(json.dumps({"type": "param", "path": path, "fields": fields[:10]}))
    for ref in external_refs:
        print(json.dumps({"type": "external_ref", **ref}))
    print(json.dumps({
        "type": "summary",
        "scripts_seen": len(seen),
        "chunks_downloaded": chunks_downloaded,
        "endpoints": len(endpoints),
        "paths_with_params": len(params),
        "external_refs": len(external_refs),
    }))


if __name__ == "__main__":
    main()
