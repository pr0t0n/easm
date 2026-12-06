#!/usr/bin/env python3
"""variant_replay_probe.py — attack-variants genérico: replay de variantes de
payload contra um parâmetro e medida de qual forma passa/executa.

O planner traz a semente (ex.: um payload XSS que o dalfox sugeriu mas o
filtro barrou); o probe gera as variantes (payload_variants), replaya cada uma
e reporta status + se o marcador da semente reflete na resposta. É o músculo
da regra 4 do prompt ("controle também é resultado") generalizada para
qualquer família — bypass provado de filtro em XSS, SQLi, SSTI, path…

Saída JSON: {"param":..., "seed":..., "results": [{"technique","payload",
"status","reflected"}], "passed": N, "reflected_hits": M}

argv[1] URL     endpoint com parâmetro
argv[2] PARAM   nome do parâmetro
argv[3] SEED    payload semente
argv[4] FAMILY  opcional (default waf_bypass — todas as transformações)
argv[5] HEADER  opcional "Key: Value" csv (auth do grafo)
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, "/app/profiles")
try:
    from payload_variants import variants
except Exception:  # noqa: BLE001
    sys.path.insert(0, ".")
    from payload_variants import variants  # type: ignore[no-redef]

URL = sys.argv[1] if len(sys.argv) > 1 else ""
PARAM = sys.argv[2] if len(sys.argv) > 2 else ""
SEED = sys.argv[3] if len(sys.argv) > 3 else "test9337"
FAMILY = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else "waf_bypass"
RAW_HEADERS = sys.argv[5] if len(sys.argv) > 5 else ""
BASE_HEADERS = {}
for pair in (RAW_HEADERS.split(",") if RAW_HEADERS else []):
    if ":" in pair:
        k, v = pair.split(":", 1)
        BASE_HEADERS[k.strip()] = v.strip()

TIMEOUT = 10
MAX_REPLAYS = 24
_BLOCK_STATUS = {403, 406, 419, 429, 501}
# Marcador: o trecho alfanumérico da semente que sobreviveria a reflexões
# parciais — serve para medir execução/reflexão independente de transformação.
_marker_match = re.search(r"\d{3,}", SEED)
MARKER = _marker_match.group(0) if _marker_match else SEED[:12]


def _inject(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlparse(url)
    query = dict(urllib.parse.parse_qsl(parsed.query))
    query[param] = value
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(query)))


def _request(url: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=dict(BASE_HEADERS))
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(100_000).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(100_000).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return exc.code, ""
    except Exception as exc:  # noqa: BLE001
        return 0, f"probe_error: {type(exc).__name__}"


def main() -> None:
    if not URL or not PARAM:
        print(json.dumps({"error": "missing_url_or_param"}))
        return
    results: list[dict] = []
    # baseline com a semente crua — mede o filtro de referência
    status, body = _request(_inject(URL, PARAM, SEED))
    results.append({
        "technique": "seed_raw",
        "payload": SEED[:160],
        "status": status,
        "reflected": MARKER in (body or ""),
    })
    for variant in variants(SEED, FAMILY, limit=MAX_REPLAYS):
        status, body = _request(_inject(URL, PARAM, variant["payload"]))
        results.append({
            "technique": variant["technique"],
            "payload": variant["payload"][:160],
            "status": status,
            "reflected": MARKER in (body or ""),
        })
    passed = sum(1 for r in results if r["status"] not in _BLOCK_STATUS and r["status"] != 0)
    reflected = sum(1 for r in results if r["reflected"])
    print(json.dumps({
        "param": PARAM,
        "seed": SEED[:200],
        "family": FAMILY,
        "results": results,
        "passed": passed,
        "reflected_hits": reflected,
    }))


if __name__ == "__main__":
    main()
