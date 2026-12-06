#!/usr/bin/env python3
"""runtime_harvest_probe.py — harvest runtime de SPA com stubs L1/L2/L3
(equivalente ao runtime_harvest.js + preload.js do ARTEX api-recon).

Sem credencial, a UI de uma SPA atrás de login não renderiza — e sem render,
não há XHR para mapear. Este probe injeta um preload (document-start via CDP
addScriptToEvaluateOnNewDocument) que STUBA a camada de rede do browser:

  L1 (preciso)   endpoints de auth/bootstrap/menu/permission → sucesso sintético
  L2 (negativo)  respostas JSON "não autenticado"/errno!=0 → reescritas p/ sucesso
  L3 (catch-all) /api/* que falha (401/403/erro de rede) → corpo vazio-200

Resultado: a UI abre mesmo sem sessão, as rotas navegam e os XHRs REAIS que
passam viram inventário de endpoints/params (medida de exposição, não ataque).

argv[1] URL     raiz do alvo
argv[2] WAIT    segundos de pump por rota (default 2.5)
argv[3] ROUTES  csv de rotas (default: conjunto genérico de SPA)
argv[4] HEADER  (reservado — auth real roda via recon autenticado do grafo)

Saída JSON: {"stubbed_count": N, "stub_log": [...], "api_requests": [...],
             "routes_visited": [...]}
"""
import asyncio, json, subprocess, time, urllib.request, sys, os, re
import websockets
from urllib.parse import urlparse

URL = sys.argv[1] if len(sys.argv) > 1 else ""
try:
    WAIT = float(sys.argv[2]) if len(sys.argv) > 2 else 2.5
except (ValueError, IndexError):
    WAIT = 2.5
DEFAULT_ROUTES = [
    "#/login", "#/register", "#/search", "#/profile", "#/basket",
    "#/order-history", "#/dashboard", "#/admin", "#/settings",
    "/login", "/dashboard", "/profile", "/admin", "/api", "/graphql",
]
ROUTES = ([r.strip() for r in sys.argv[3].split(",") if r.strip()]
          if len(sys.argv) > 3 and sys.argv[3] else DEFAULT_ROUTES)
MAX_ROUTES = 14

# Preload document-start: monkey-patch fetch + XHR com as três camadas de stub.
# Tudo que a camada cumprir client-side é registrado em window.__HARVEST_LOG__.
PRELOAD_JS = r"""
(function(){
  if (window.__HARVEST_PRELOAD__) return;
  window.__HARVEST_PRELOAD__ = true;
  window.__HARVEST_LOG__ = [];
  function log(layer, url){ window.__HARVEST_LOG__.push({layer: layer, url: url}); }
  var AUTH_RE = /\/(auth|login|signin|session|me|user|users|bootstrap|menu|menus|permission|permissions|role|roles|acl|token)\b/i;
  var API_RE = /\/(api|rest|v\d|graphql|ajax)\b/i;
  var NEG_RE = /"(?:errno|errcode|response_code|code)"\s*:\s*(?:-?[1-9]\d*)\s*[},]/i;
  var SUCCESS_BODY = '{"code":0,"errno":0,"success":true,"data":{},"routes":[],"menu":[],"permissions":["*"]}';

  function successResponse(url, layer){
    log(layer, url);
    return new Response(SUCCESS_BODY, {status: 200, headers: {"Content-Type": "application/json"}});
  }

  var ofetch = window.fetch;
  window.fetch = function(input, init){
    var url = (typeof input === 'string') ? input : (input && input.url) || '';
    if (AUTH_RE.test(url)) return Promise.resolve(successResponse(url, 'L1'));
    var p = ofetch.apply(this, arguments);
    return p.then(function(resp){
      var ct = (resp.headers.get('content-type') || '');
      if ((resp.status === 401 || resp.status === 403) && API_RE.test(url)) {
        return successResponse(url, 'L3');
      }
      if (ct.indexOf('json') < 0) return resp;
      return resp.clone().text().then(function(t){
        if (NEG_RE.test(t) || /"not.?authenticated"|"unauthorized"/i.test(t)) {
          log('L2', url);
          var patched = t.replace(/"(errno|errcode|response_code|code)"\s*:\s*-?[1-9]\d*/g, '"$1":0')
                         .replace(/"success"\s*:\s*false/g, '"success":true');
          return new Response(patched, {status: 200, headers: resp.headers});
        }
        return resp;
      });
    }).catch(function(err){
      if (API_RE.test(url)) return successResponse(url, 'L3');
      throw err;
    });
  };

  var oopen = XMLHttpRequest.prototype.open;
  var osend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(m, u){ this.__harvestUrl = u; return oopen.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(){
    var url = this.__harvestUrl || '';
    var xhr = this;
    if (AUTH_RE.test(url)) {
      log('L1', url);
      setTimeout(function(){
        xhr.readyState = 4; xhr.status = 200;
        xhr.responseText = SUCCESS_BODY; xhr.response = SUCCESS_BODY;
        if (typeof xhr.onreadystatechange === 'function') xhr.onreadystatechange();
        if (typeof xhr.onload === 'function') xhr.onload();
      }, 0);
      return;
    }
    return osend.apply(this, arguments);
  };
})();
"""

udir = f"/tmp/harvest-{os.getpid()}"
proc = None


def _launch_browser():
    """Spawn lazy do chromium — module importável sem side-effect (testes)."""
    global proc
    proc = subprocess.Popen(
        ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
         f"--user-data-dir={udir}", "--remote-debugging-port=9224", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ws_url():
    for _ in range(15):
        try:
            data = json.load(urllib.request.urlopen("http://localhost:9224/json", timeout=2))
            for t in data:
                if t.get("type") == "page":
                    return t["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(1)
    return None


async def main():
    _launch_browser()
    wsu = ws_url()
    if not wsu:
        print(json.dumps({"error": "no CDP target"}))
        return
    reqs: list[dict] = []
    _id = 0
    async with websockets.connect(wsu, max_size=None) as ws:
        async def send(method, params=None):
            nonlocal _id
            _id += 1
            await ws.send(json.dumps({"id": _id, "method": method, "params": params or {}}))
            return _id

        async def pump(seconds, want_id=None):
            result = None
            end = time.time() + seconds
            while time.time() < end:
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=1.5))
                except asyncio.TimeoutError:
                    continue
                except Exception:
                    break
                if msg.get("method") == "Network.requestWillBeSent":
                    r = msg["params"]["request"]
                    reqs.append({"method": r.get("method"), "url": r.get("url"),
                                 "postData": r.get("postData", "")[:400]})
                elif want_id is not None and msg.get("id") == want_id:
                    result = (msg.get("result", {}).get("result", {}) or {}).get("value")
                    return result
            return result

        async def evaluate(expr, budget=4):
            i = await send("Runtime.evaluate", {"expression": expr, "returnByValue": True})
            return await pump(budget, want_id=i)

        for m in ("Network.enable", "Page.enable", "Runtime.enable"):
            await send(m)
        await send("Page.addScriptToEvaluateOnNewDocument", {"source": PRELOAD_JS})

        routes_visited: list[str] = []
        await send("Page.navigate", {"url": URL})
        await pump(3)
        preload_ok = await evaluate("!!window.__HARVEST_PRELOAD__", budget=3)

        for route in ROUTES[:MAX_ROUTES]:
            if route.startswith("#"):
                dest = URL.rstrip("/") + "/" + route
            elif route.startswith("/"):
                dest = URL.rstrip("/") + route
            else:
                dest = URL.rstrip("/") + "/" + route
            await send("Page.navigate", {"url": dest})
            await pump(WAIT)
            routes_visited.append(dest)

        stub_log = await evaluate("JSON.stringify(window.__HARVEST_LOG__ || [])", budget=3) or "[]"
        stubbed = json.loads(stub_log) if isinstance(stub_log, str) else []

    seen, api = set(), []
    for r in reqs:
        if re.search(r"/(rest|api|v\d|graphql|ajax)/", r.get("url") or ""):
            key = (r["method"], r["url"].split("?")[0])
            if key not in seen:
                seen.add(key)
                api.append(r)
    print(json.dumps({
        "preload_active": bool(preload_ok),
        "stubbed_count": len(stubbed),
        "stub_log": stubbed[:40],
        "routes_visited": routes_visited,
        "api_count": len(api),
        "api_requests": api[:60],
        "external_refs": _external_refs(reqs, URL),
    }))


def _external_refs(reqs: list[dict], target_url: str) -> list[dict]:
    """XHRs para hosts DIFERENTES do alvo — a aplicação declara a própria
    arquitetura em runtime (backends cloud, APIs, SaaS que ela chama).
    Genérico de propósito: quem classifica cada host é a LLM do grafo."""
    root_host = (urlparse(target_url).hostname or "").lower()
    refs: list[dict] = []
    seen_hosts: set[str] = set()
    for r in reqs:
        url = str(r.get("url") or "")
        host = (urlparse(url).hostname or "").lower()
        if not host or host == root_host or host.endswith(f".{root_host}"):
            continue
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        refs.append({"host": host, "url": url[:300],
                     "method": str(r.get("method") or "GET")})
        if len(refs) >= 30:
            break
    return refs


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        if proc is not None:
            proc.kill()
