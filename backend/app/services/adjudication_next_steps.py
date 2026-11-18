"""Next-steps determinísticos para findings inconclusivos.

Todo veredito inconclusive sai COM um plano de ação concreto (payloads,
o que coletar, como provar) — nunca só "inconclusive" nu. Usa a família,
o payload já observado e a visão da aplicação (tech stack fingerprint)
que o scan coletou (whatweb/httpx/wafw00f).
"""
from __future__ import annotations

from typing import Any

_FAMILY_STEPS: dict[str, list[str]] = {
    "nosql_injection": [
        "Reenviar o payload já observado e ANEXAR amostra do corpo (redigida) — sem conteúdo da resposta, o diferencial não é prova.",
        "Tentar bypass de autenticação: trocar o valor por [$regex]=.* (ou [$gt]=) e verificar se a resposta passa a exigir auth.",
        "Procurar erro de banco na resposta: injetar aspas simples no valor e capturar MongoError/CastError/BSON.",
        "Se a resposta contiver registros (JSON com campos), anexar 1 registro redigido como prova mínima.",
    ],
    "sqli": [
        "MAPEAR AS TABELAS como prova mínima (ex.: sqlmap --tables ou equivalente) — sem mapeamento ou demonstração de exploração, o achado não é promovível.",
        "Amostra mínima: 1-2 linhas de uma tabela não sensível, redigidas, com o comando exato usado.",
        "Confirmar booleano consistente: AND 1=1 vs AND 1=2 com diferença estável no conteúdo (não só no tamanho).",
    ],
    "xss": [
        "Testar bypass de filtros: encoding duplo, <svg/onload>, payloads em atributos — capturar execução (navegador/DOM).",
        "Anexar o payload exato que executou e o contexto de saída (HTML/attr/JS).",
    ],
    "ssrf": [
        "Validar com callback interno controlado (OOB) ou resposta diferencial com URL canônica externa.",
        "Anexar a requisição completa e o trecho da resposta que prova o acesso.",
    ],
    "security_headers": [
        "Confirmar com re-probe direta ao ORIGIN (bypass de CDN: Host header / IP direto) — a borda pode injetar headers que a origem não tem.",
        "Anexar a resposta bruta do origin com os headers ausentes.",
    ],
    "exposed_service": [
        "Validar a porta no ORIGIN direto (a resposta atual pode vir da borda CDN).",
        "Para tcpwrapped: nc -z -v host porta como teste mínimo de refutação.",
    ],
    "osint_exposure": [
        "Verificar no ORIGIN direto (bypass de CDN): re-probe com Host header ou IP direto do servidor.",
        "Porta/serviço atrás de CDN: o 'aberto' medido é da BORDA — validar no origin antes de confirmar.",
        "Anexar a evidência do origin (não da borda) como prova.",
    ],
    "info_exposure": [
        "Confirmar a exposição com probe ativa direta (a fonte OSINT pode estar desatualizada).",
        "Anexar o trecho da resposta atual que confirma a exposição.",
    ],
}

_GENERIC_STEPS = [
    "Coletar par baseline vs exploit da mesma probe (mesmo alvo, mesma sessão).",
    "Anexar payload exato, request e trecho da response que sustenta o achado.",
    "Verificar se a resposta veio da aplicação ou de WAF/CDN (edge_control_detected).",
]


def build_next_steps(
    *,
    family: str,
    payload: str = "",
    tech_stack: list[str] | None = None,
    evidence: str = "",
) -> dict[str, Any]:
    steps = list(_FAMILY_STEPS.get(str(family or ""), _GENERIC_STEPS))
    if str(family or "") in _FAMILY_STEPS and str(family or "") not in {"security_headers", "exposed_service"}:
        steps = steps + _GENERIC_STEPS[-2:]
    view = [str(t) for t in (tech_stack or []) if str(t).strip()][:8]
    if view:
        steps.append(f"Visão da aplicação (fingerprint): {', '.join(view)} — usar para direcionar o payload (versão/tech específica).")
    if payload:
        steps.append(f"Payload já observado neste achado: {payload[:200]}")
    if evidence:
        steps.append(f"Evidência atual (a reforçar): {evidence[:200]}")
    return {
        "family": str(family or "unknown"),
        "tech_stack": view,
        "steps": steps,
        "policy": "injection: prova mínima = mapeamento/exploração demonstrável; diferencial de tamanho não é prova",
    }
