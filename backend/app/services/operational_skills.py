"""Operational Skills — 1 skill COMPLETA por tipo de teste, consumida pelos probes.

Arquitetura definitiva do fluxo:
  H1 reports (~30k) → Skill Factory (JEV) → learnings aceitas
      → extract_pack_from_learning → family_skill_packs (1 pack por família)
          → get_operational_skill(family) → probes/validators/testes

Onde o H1 tem profundidade, o pack é enriquecido pelas fontes reais
(h1_depth > 0, quality_score do Factory). Onde o H1 é RASO (ex.: nosql_injection
— boilerplate de fase, zero operadores), o BUILTIN plataforma completa o pack
(platform_complete=True) com a inteligência operacional própria — e o Factory
continua agregando por cima quando o corpus melhorar.

Consumidores atuais: nosql_probe (operators/validators), adjudication_next_steps
(técnicas + evidence_bar), FAMILY_VALIDATORS (validators por família).
"""
from __future__ import annotations

import re
from typing import Any

# ─────────────────────────────────────────────────────────────
# BUILTIN — skills plataforma completas (inteligência própria).
# Cada entrada segue o contrato do pack. O Factory NUNCA remove builtin;
# só adiciona fontes/payloads/técnicas novas (merge por prioridade:
# builtin payloads primeiro, H1 extras depois, dedup).
# ─────────────────────────────────────────────────────────────

BUILTIN_SKILL_PACKS: dict[str, dict[str, Any]] = {
    "nosql_injection": {
        "payloads": ["[$ne]", "[$gt]", "[$regex]"],
        "manual_techniques": [
            "[$where] — JS no banco; NUNCA auto-executar; requer autorização específica e análise manual",
            "[$exists]=false / [$nin][] — negação de conjunto para bypass de filtro",
            "login bypass: {\"user\":\"admin\",\"pass\":{\"$ne\":\"\"}} no body JSON (content-type application/json)",
            "[$regex]=^a com timing — booleano por tempo quando o corpo é idêntico",
        ],
        "validators": [
            {"stage": 1, "tool": "nosql_probe", "profile": "builtin", "note": "injeção de operador read-only; erro de banco = prova forte"},
            {"stage": 2, "tool": "nosql_probe", "profile": "differential", "note": "diferencial só conta com REGISTROS no corpo (data_leak); delta de tamanho = hipótese"},
            {"stage": 3, "tool": "sqlmap", "profile": "sqlmap", "note": "mapeamento de coleções como prova mínima (política injection)"},
        ],
        "evidence_bar": {
            "strong": ["erro de banco NoSQL/Mongo na resposta (MongoError/CastError/BSON)", "registros (JSON com campos) na resposta diferencial, com amostra redigida"],
            "weak": ["delta de tamanho isolado", "status code diferente sem conteúdo probante"],
            "policy": "injection: sem evidência forte = hypothesis; nunca confirmed por delta",
        },
        "platform_complete": True,
    },
    "sqli": {
        "payloads": ["' AND 1=1-- -", "' AND 1=2-- -", "' ORDER BY 1-- -"],
        "manual_techniques": [
            "UNION-based: enumerar colunas via ORDER BY, depois UNION SELECT com marcadores",
            "time-based: ' AND SLEEP(3)-- - quando booleano é invisível",
            "error-based: ' AND EXTRACTVALUE(1,CONCAT(0x7e,version()))-- - (MySQL)",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-sqli", "profile": "nuclei_sqli", "note": "templates de detecção"},
            {"stage": 2, "tool": "sqlmap", "profile": "sqlmap", "note": "PROVA MÍNIMA = mapeamento de tabelas (--tables) + amostra mínima redigida"},
        ],
        "smell_rules": [
            {
                "id": "sqli-error-smell",
                "when_text": r"sql syntax|mysql_|pg_query|ORA-\d{4}|sqlite3?\.|odbc.*error|unclosed quotation",
                "tool": "nuclei-sqli",
                "target_kind": "url",
                "max_items": 1,
                "note": "Erro de banco refletido na resposta — confirmar com templates sqli no endpoint exato",
            },
        ],
        "evidence_bar": {
            "strong": ["mapeamento de tabelas/colunas executado", "booleano consistente (1=1 vs 1=2) com diferença de CONTEÚDO", "erro SQL refletido com query visível"],
            "weak": ["WAF block page", "delta de tamanho isolado"],
            "policy": "sqli: sem mapeamento de tabelas ou exploração demonstrável = não promove",
        },
        "platform_complete": True,
    },
    "security_headers": {
        "payloads": [],
        "manual_techniques": [
            "re-probe direta ao ORIGIN (bypass CDN: Host header / IP direto) — a borda injeta headers que a origem não tem",
        ],
        "validators": [
            {"stage": 1, "tool": "curl-headers", "profile": "curl_headers", "note": "observação inicial"},
            {"stage": 2, "tool": "nuclei-headers", "profile": "nuclei_headers", "note": "confirmação por template"},
        ],
        "evidence_bar": {
            "strong": ["header ausente na resposta do ORIGIN direto"],
            "weak": ["header ausente só na borda CDN"],
            "policy": "config: confirmar no origin antes de reportar como finding da aplicação",
        },
        "platform_complete": True,
    },
    "exposed_service": {
        "payloads": [],
        "manual_techniques": [
            "validar porta no ORIGIN direto (resposta pode vir da borda CDN)",
            "banner grab manual para identificar o serviço real",
        ],
        "validators": [
            {"stage": 1, "tool": "nmap", "profile": "nmap", "note": "serviço/versão"},
            {"stage": 2, "tool": "nc-probe", "profile": "nc_probe", "note": "teste mínimo tcpwrapped (nc -z -v)"},
        ],
        "evidence_bar": {
            "strong": ["porta aberta + serviço identificado no origin"],
            "weak": ["porta aberta só na borda CDN", "tcpwrapped sem confirmação"],
            "policy": "porta atrás de CDN: anotar edge vs origin na evidência",
        },
        "platform_complete": True,
    },
    "osint_exposure": {
        "payloads": [],
        "manual_techniques": [
            "verificar no ORIGIN direto (bypass CDN: Host header / IP direto)",
            "corroborar com fonte ativa (nmap/httpx) — OSINT pode estar desatualizado",
        ],
        "validators": [
            {"stage": 1, "tool": "osint_corroboration", "profile": "builtin", "note": "segunda fonte JÁ COLETADA (sem chamada externa nova)"},
        ],
        "evidence_bar": {
            "strong": ["corroboração por fonte ativa + evidência do origin"],
            "weak": ["fonte OSINT única"],
            "policy": "osint: fonte única = hypothesis/refuted; nunca confirmed",
        },
        "platform_complete": True,
    },
    # ── Injection ativo ─────────────────────────────────────────
    "xss": {
        "payloads": ['\"><svg/onload=alert(1)>', "'-alert(1)-'", 'javascript:alert(1)'],
        "manual_techniques": [
            "bypass de filtro: encoding duplo (%253C), <svg/onload>, payloads em atributo sem aspas",
            "testar contexto: refletido, DOM (sink), stored — cada um com evidência diferente",
        ],
        "validators": [
            {"stage": 1, "tool": "dalfox", "profile": "dalfox", "note": "parametrizado no endpoint exato"},
            {"stage": 2, "tool": "nuclei-xss", "profile": "nuclei_xss", "note": "templates de confirmação"},
        ],
        "evidence_bar": {
            "strong": ["execução JS observada (payload refletido sem sanitização + confirmação por segunda probe)"],
            "weak": ["payload refletido APENAS dentro de script/textarea (não executável)", "WAF block page"],
            "policy": "xss: sem demonstração de execução ou reflexão em contexto executável = candidate",
        },
        "platform_complete": True,
    },
    "ssrf": {
        "payloads": ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://localhost:80/"],
        "manual_techniques": [
            "OOB callback controlado (interactsh/equivalente interno) — prova de egresso",
            "esquemas alternativos: file://, gopher:// (manual, pode ser destrutivo)",
            "redirecionamento encadeado: URL externa que redireciona para interno",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-ssrf", "profile": "nuclei_ssrf", "note": "detecção por templates"},
            {"stage": 2, "tool": "curl", "profile": "curl_probe", "note": "prova manual com callback OOB"},
        ],
        "smell_rules": [
            {
                "id": "ssrf-url-param-smell",
                "when_text": r"[?&](url|uri|target|dest|redirect|callback|webhook|feed|host|site|path|domain)=https?%3A|[?&](url|uri|target|dest|callback|webhook)=https?://",
                "tool": "nuclei-ssrf",
                "target_kind": "url",
                "max_items": 1,
                "note": "Parâmetro de URL remota observado — vetor clássico de SSRF, validar com templates",
            },
        ],
        "evidence_bar": {
            "strong": ["callback OOB recebido do alvo", "conteúdo de metadata interna na resposta"],
            "weak": ["timeout diferencial isolado", "blind sem callback"],
            "policy": "ssrf: sem prova de egresso ou conteúdo interno = hypothesis",
        },
        "platform_complete": True,
    },
    "cors": {
        "payloads": [],
        "manual_techniques": [
            "Origin: https://evil.example com credentials — verificar Access-Control-Allow-Credentials",
            "null origin (sandbox iframe / local file)",
            "prefix/suffix bypass do domínio validado",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-cors", "profile": "nuclei_cors", "note": "templates CORS"},
        ],
        "evidence_bar": {
            "strong": ["reflexão de origem arbitrária + Allow-Credentials: true + dados autenticados acessíveis"],
            "weak": ["reflexão sem credentials em endpoint sem dados sensíveis"],
            "policy": "cors: prova = origem arbitrária refletida com credenciais em recurso sensível",
        },
        "platform_complete": True,
    },
    "open_redirect": {
        "payloads": ["https://example.com/", "//example.com", "/\\example.com"],
        "manual_techniques": ["bypass de filtro de domínio: /@example.com, ?next=//evil"],
        "validators": [{"stage": 1, "tool": "nuclei-redirect", "profile": "nuclei_open_redirect", "note": "templates open redirect"}],
        "evidence_bar": {
            "strong": ["redirecionamento 302 para domínio externo controlado observado"],
            "weak": ["parâmetro de URL refletido sem redirect efetivo"],
            "policy": "redirect: sem 302 efetivo observado = candidate",
        },
        "platform_complete": True,
    },
    "path_traversal": {
        "payloads": ["../../../etc/passwd", "..%2f..%2fetc%2fpasswd", "....//....//etc/passwd"],
        "manual_techniques": ["wrapper/bypass: ..;/ (Nginx), %252e duplo, absoluto /etc/passwd"],
        "validators": [{"stage": 1, "tool": "nuclei-lfi", "profile": "nuclei_lfi", "note": "path traversal templates"}],
        "evidence_bar": {
            "strong": ["conteúdo de arquivo alvo (/etc/passwd root:x, win.ini) na resposta"],
            "weak": ["erro 500/403 sem conteúdo", "WAF block"],
            "policy": "traversal: sem conteúdo de arquivo lido = candidate",
        },
        "platform_complete": True,
    },
    "rce": {
        "payloads": ["; id", "| id", "$(id)", "`id`"],
        "manual_techniques": [
            "comandos inócuos apenas (id, hostname, pwd) — nunca exfiltração/destruição",
            "out-of-band: nsleep/callback com token único quando resposta é cega",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-rce", "profile": "nuclei_rce", "note": "RCE templates (read-only checks)"},
            {"stage": 2, "tool": "curl", "profile": "curl_probe", "note": "confirmação manual com comando inócuo"},
        ],
        "evidence_bar": {
            "strong": ["saída de comando (uid=...) refletida na resposta", "callback OOB com token executado"],
            "weak": ["erro 500 isolado", "tempo de resposta (sem saída)"],
            "policy": "rce: só comandos inócuos; saída refletida ou callback = confirmed; destrutivo = guardrail humano",
        },
        "platform_complete": True,
    },
    "ssti": {
        "payloads": ["{{7*7}}", "${7*7}", "<%= 7*7 %>"],
        "manual_techniques": [
            "aritmético que só difere se avaliado (7*7 → 49) — descarta reflexo estático",
            "escopo do template: {{7*'7'}} vs string concat para identificar engine",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-ssti", "profile": "nuclei_ssti", "note": "SSTI templates"}],
        "evidence_bar": {
            "strong": ["resultado da expressão avaliada (49) na resposta"],
            "weak": ["payload refletido cru (não avaliado)"],
            "policy": "ssti: sem avaliação observada = candidate",
        },
        "platform_complete": True,
    },
    "deserialization": {
        "payloads": [],
        "manual_techniques": [
            "ysoserial gadget inócuo (sleep/ping) — NUNCA gadget destrutivo",
            "identificar formato: Java serial (ACED), .NET, PHP serialize, pickle",
        ],
        "validators": [{"stage": 1, "tool": "curl", "profile": "curl_probe", "note": "confirmação manual com gadget inócuo"}],
        "evidence_bar": {
            "strong": ["execução observada de gadget inócuo (callback/delay com token)"],
            "weak": ["erro de desserialização refletido sem execução"],
            "policy": "deserialization: sem execução demonstrável = hypothesis",
        },
        "platform_complete": True,
    },
    "jwt_oauth": {
        "payloads": [],
        "manual_techniques": [
            "alg:none — remover assinatura e verificar aceite",
            "RS256→HS256 confusion (chave pública como HMAC secret)",
            "secret fraco da wordlist (jwt_tool)",
        ],
        "validators": [
            {"stage": 1, "tool": "jwt_tool", "profile": "jwt_tool_audit", "note": "auditoria JWT automatizada"},
            {"stage": 2, "tool": "nuclei-jwt", "profile": "nuclei_jwt", "note": "templates JWT/OAuth"},
        ],
        "evidence_bar": {
            "strong": ["token alterado ACEITO pelo servidor (resposta autenticada com token modificado)"],
            "weak": ["token decodificável (padrão — não é vuln por si)"],
            "policy": "jwt: prova = token adulterado aceito; decodificação sozinha = info",
        },
        "platform_complete": True,
    },
    "auth_bypass": {
        "payloads": [],
        "manual_techniques": [
            "credenciais default da plataforma (admin/admin por ambiente)",
            "path alternativo do endpoint protegido (/.json, /api/v1 vs /v2)",
            "header de confiança: X-Forwarded-For 127.0.0.1, X-Original-URL",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-auth-bypass", "profile": "nuclei_auth", "note": "templates auth bypass"},
            {"stage": 2, "tool": "nuclei-default-credentials", "profile": "nuclei_default_credentials", "note": "default creds"},
        ],
        "evidence_bar": {
            "strong": ["acesso a recurso protegido SEM credenciais válidas (resposta 200 com dado autenticado)"],
            "weak": ["redirect para login (sem bypass)"],
            "policy": "auth_bypass: prova = recurso protegido acessado sem auth",
        },
        "platform_complete": True,
    },
    "csrf": {
        "payloads": [],
        "manual_techniques": ["form HTML auto-submit sem token para ação sensível; verificar SameSite do cookie"],
        "validators": [{"stage": 1, "tool": "nuclei-csrf", "profile": "nuclei_csrf", "note": "CSRF templates"}],
        "evidence_bar": {
            "strong": ["ação sensível executável via request cross-origin sem token (prova com conta de teste)"],
            "weak": ["form sem token mas cookie SameSite=Strict"],
            "policy": "csrf: sem demonstração de execução = hypothesis",
        },
        "platform_complete": True,
    },
    "idor": {
        "payloads": [],
        "manual_techniques": [
            "troca de ID sequencial/UUID entre duas identidades (autenticado)",
            "IDOR em massa: IDOR + export em lote",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-idor", "profile": "nuclei_idor", "note": "IDOR templates (com identidade)"}],
        "evidence_bar": {
            "strong": ["objeto de identidade B acessado com sessão de identidade A (comparação lado a lado)"],
            "weak": ["endpoint com objeto sem checagem mas sem dados de terceiro presente"],
            "policy": "idor: prova = acesso cruzado entre identidades; exige 2 identidades (sem = blocked)",
        },
        "platform_complete": True,
    },
    "bola_bfla": {
        "payloads": [],
        "manual_techniques": ["mesma requisição com papéis diferentes (user/admin) — resposta diferencial"],
        "validators": [{"stage": 1, "tool": "bl-test", "profile": "bl_test", "note": "business logic test (duas identidades)"}],
        "evidence_bar": {
            "strong": ["função administrativa executada com papel de usuário comum"],
            "weak": ["enumeração de endpoint admin sem execução"],
            "policy": "bola/bfla: prova = execução cross-role; exige 2 identidades (sem = blocked)",
        },
        "platform_complete": True,
    },
    "business_logic": {
        "payloads": [],
        "manual_techniques": [
            "fluxo fora de ordem (skip step, replay de confirmação)",
            "valores de limite negativos/zero em quantidade/preço",
        ],
        "validators": [{"stage": 1, "tool": "bl-test", "profile": "bl_test", "note": "business logic test"}],
        "evidence_bar": {
            "strong": ["estado inconsistente aceito (preço negativo, etapa pulada com efeito)"],
            "weak": ["erro de validação genérico"],
            "policy": "business_logic: sem estado inconsistente demonstrado = hypothesis",
        },
        "platform_complete": True,
    },
    "race_condition": {
        "payloads": [],
        "manual_techniques": [
            "N requisições paralelas idênticas (cupom/uso único) — verificar aceite múltiplo",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-race", "profile": "nuclei_race", "note": "race condition templates"}],
        "evidence_bar": {
            "strong": ["recurso de uso único consumido N vezes (saldo/cupom duplicado)"],
            "weak": ["latência diferencial sem efeito"],
            "policy": "race: sem efeito duplicado observado = hypothesis",
        },
        "platform_complete": True,
    },
    "secrets": {
        "payloads": [],
        "manual_techniques": [
            "validar segredo ATIVO: chamada mínima ao serviço (ex.: whoami de token AWS) — read-only",
        ],
        "validators": [
            {"stage": 1, "tool": "nuclei-exposure", "profile": "nuclei_exposure", "note": "exposure templates"},
            {"stage": 2, "tool": "gitleaks", "profile": "gitleaks", "note": "segredos em código"},
        ],
        "evidence_bar": {
            "strong": ["segredo VALIDADO como ativo (resposta de API com credencial testada)"],
            "weak": ["string parecida com segredo sem validação"],
            "policy": "secrets: sem validação de atividade = hypothesis (nunca reportar segredo não validado como confirmed)",
        },
        "platform_complete": True,
    },
    "info_exposure": {
        "payloads": [],
        "manual_techniques": ["confirmar a exposição com probe ativa direta; anexar trecho da resposta"],
        "validators": [{"stage": 1, "tool": "nuclei-exposure", "profile": "nuclei_exposure", "note": "exposure templates"}],
        "evidence_bar": {
            "strong": ["dado sensível exposto na resposta (stack trace com credencial, backup, .env)"],
            "weak": ["mensagem de erro genérica"],
            "policy": "info_exposure: sem dado sensível concreto na resposta = hypothesis",
        },
        "platform_complete": True,
    },
    "file_upload": {
        "payloads": [],
        "manual_techniques": [
            "upload de arquivo inócuo com extensão dupla (test.jpg.php) — NUNCA webshell executável sem autorização",
            "content-type bypass, path traversal no filename",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-file-upload", "profile": "nuclei_file_upload", "note": "upload templates"}],
        "evidence_bar": {
            "strong": ["arquivo aceito + acessível/execução demonstrada em ambiente controlado"],
            "weak": ["upload aceito sem acesso ao arquivo"],
            "policy": "upload: execução real só com autorização; sem isso = hypothesis",
        },
        "platform_complete": True,
    },
    "subdomain_takeover": {
        "payloads": [],
        "manual_techniques": ["verificar CNAME dangling apontando para serviço não provisionado (S3, Heroku, Zendesk...)"],
        "validators": [{"stage": 1, "tool": "nuclei-takeover", "profile": "nuclei_takeover", "note": "takeover templates"}],
        "evidence_bar": {
            "strong": ["página de 'não encontrado' do serviço de terceiros servida no subdomínio (claim parcial controlado)"],
            "weak": ["CNAME externo sem resposta característica"],
            "policy": "takeover: sem resposta característica do serviço = hypothesis",
        },
        "platform_complete": True,
    },
    "graphql_api": {
        "payloads": ["{__schema{types{name}}}", "query{__typename}"],
        "manual_techniques": [
            "introspection completa se exposta; field suggestion para mapear schema",
            "batching/aliases para bypass de rate limit",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-graphql", "profile": "nuclei_graphql", "note": "GraphQL templates"}],
        "evidence_bar": {
            "strong": ["introspection completa retornada OU query não autorizada executada"],
            "weak": ["endpoint GraphQL existente sem exposição"],
            "policy": "graphql: sem dados de schema/_execução = info",
        },
        "platform_complete": True,
    },
    "clickjacking": {
        "payloads": [],
        "manual_techniques": ["confirmar ausência de X-Frame-Options E frame-ancestors no origin; PoC de overlay opcional"],
        "validators": [{"stage": 1, "tool": "nuclei-headers", "profile": "nuclei_headers", "note": "clickjacking via templates de header"}],
        "evidence_bar": {
            "strong": ["página enquadrável (sem proteção) + ação sensível disponível"],
            "weak": ["sem headers mas sem ação sensível embarcadável"],
            "policy": "clickjacking: sem ação sensível enquadrável = low",
        },
        "platform_complete": True,
    },
    "header_injection": {
        "payloads": ["%0d%0aX-Injected:1", "\\r\\nX-Injected:1"],
        "manual_techniques": ["CRLF: injeção de header resposta; cache poisoning somente com autorização"],
        "validators": [{"stage": 1, "tool": "nuclei-crlf", "profile": "nuclei_crlf", "note": "CRLF templates"}],
        "evidence_bar": {
            "strong": ["header injetado presente na resposta do servidor"],
            "weak": ["payload refletido sem split de header"],
            "policy": "header_injection: sem header injetado observado = candidate",
        },
        "platform_complete": True,
    },
    "mass_assignment": {
        "payloads": [',"isAdmin":true', ',"role":"admin"'],
        "manual_techniques": ["adicionar campos privilegiados no body de create/update e verificar persistência"],
        "validators": [{"stage": 1, "tool": "bl-test", "profile": "bl_test", "note": "business logic test"}],
        "evidence_bar": {
            "strong": ["campo privilegiado aceito e persistido (resposta confirma role/admin)"],
            "weak": ["campo ignorado pela API"],
            "policy": "mass_assignment: sem persistência do campo = refuted",
        },
        "platform_complete": True,
    },
    "websocket": {
        "payloads": [],
        "manual_techniques": ["mensagens de controle não validadas (autorização por canal); fuzz manual de eventos"],
        "validators": [{"stage": 1, "tool": "bl-test", "profile": "bl_test", "note": "business logic test (manual-assisted)"}],
        "evidence_bar": {
            "strong": ["evento de outro usuário/canal recebido sem autorização"],
            "weak": ["socket acessível sem dados cruzados"],
            "policy": "websocket: sem acesso cruzado demonstrado = hypothesis",
        },
        "platform_complete": True,
    },
    "broken_access_control": {
        "payloads": [],
        "manual_techniques": [
            "acessar função/URL de papel superior sem elevar papel (forçar URL, trocar método)",
            "comparar respostas entre papéis para o MESMO recurso",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-idor", "profile": "nuclei_idor", "note": "access control templates"}],
        "evidence_bar": {
            "strong": ["recurso de papel superior acessado com papel inferior (200 + dado protegido)"],
            "weak": ["403 genérico sem bypass"],
            "policy": "broken_access_control: prova = acesso cross-role a dado protegido",
        },
        "platform_complete": True,
    },
    "misconfiguration": {
        "payloads": [],
        "manual_techniques": ["confirmar a configuração vulnerável com probe ativa (não só banner); anexar resposta"],
        "validators": [{"stage": 1, "tool": "nuclei", "profile": "nuclei_cves", "note": "templates de misconfig"}],
        "evidence_bar": {
            "strong": ["configuração insegura observada ativamente (método HTTP aceito, dir listing, default page exposta)"],
            "weak": ["versão/banner sem confirmação de comportamento"],
            "policy": "misconfig: banner sem confirmação ativa = hypothesis",
        },
        "platform_complete": True,
    },
    "tls_ssl": {
        "payloads": [],
        "manual_techniques": ["testssl.sh / nmap --script ssl-enum-ciphers para versões/ciphers fracos; cert expirado/auto-assinado"],
        "validators": [
            {"stage": 1, "tool": "sslscan", "profile": "sslscan", "note": "versões e ciphers"},
            {"stage": 2, "tool": "nmap", "profile": "nmap", "note": "scripts ssl"},
        ],
        "evidence_bar": {
            "strong": ["handshake com TLS ≤1.1 ou cipher fraco (RC4/DES/3DES/NULL) estabelecido"],
            "weak": ["cipher fraco anunciado mas não negociado"],
            "policy": "tls: prova = handshake fraco estabelecido; só anúncio = medium",
        },
        "platform_complete": True,
    },
    "vulnerable_dependency": {
        "payloads": [],
        "manual_techniques": ["mapear CVE à versão EXATA do componente; verificar aplicabilidade (not_a_possible quando a versão não é afetada)"],
        "validators": [{"stage": 1, "tool": "httpx", "profile": "httpx", "note": "re-probe de versão"}],
        "evidence_bar": {
            "strong": ["versão exata afetada pela CVE + evidência de exploração/aplicabilidade"],
            "weak": ["CVE genérica sem match de versão"],
            "policy": "dependency: sem match de versão confirmado = hypothesis; nunca critical sem aplicabilidade",
        },
        "platform_complete": True,
    },
    "xxe": {
        "payloads": ['<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'],
        "manual_techniques": [
            "XXE OOB (blind): entidade externa para callback controlado",
            "XXE em SOAP/Office/Upload — content-types alternativos",
        ],
        "validators": [{"stage": 1, "tool": "nuclei-xxe", "profile": "nuclei_xxe", "note": "XXE templates"}],
        "evidence_bar": {
            "strong": ["conteúdo de arquivo/pedido externo na resposta (file:///etc/passwd refletido)"],
            "weak": ["erro de parser sem exfiltração"],
            "policy": "xxe: sem leitura/callback demonstrado = candidate",
        },
        "platform_complete": True,
    },
}


# ── Merge do registro canônico de famílias (test_families.py) ───────────────
# Toda família canônica TEM um pack: os builtins acima (mais detalhados, com
# histórico) prevalecem; famílias sem builtin próprio recebem o pack do
# registro. Aliases legados (lfi→lfri, tls_ssl→tls_certificate) apontam para
# o pack da família canônica.
def _merge_canonical_family_packs() -> None:
    try:
        from app.services.test_families import TEST_FAMILIES
    except Exception:
        return
    for fam in TEST_FAMILIES:
        pack = dict(fam.get("pack") or {})
        if not pack:
            continue
        existing = BUILTIN_SKILL_PACKS.get(fam["id"])
        if existing is None:
            BUILTIN_SKILL_PACKS[fam["id"]] = pack
        for legacy in fam.get("legacy_family_ids") or []:
            BUILTIN_SKILL_PACKS.setdefault(str(legacy), BUILTIN_SKILL_PACKS[fam["id"]])


_merge_canonical_family_packs()


_OPERATOR_RE = re.compile(r"\[\$(\w{1,12})\]")
_SAFE_NOSQL_OPS = {"[$ne]", "[$gt]", "[$regex]", "[$eq]", "[$nin]", "[$exists]"}
_UNSAFE_NOSQL = {"[$where]", "[$mapReduce]", "[$accumulator]", "[$function]"}

# Quantidade máxima de payloads executáveis por pack — probe não vira fuzzer.
_MAX_EXECUTABLE_PAYLOADS = 8


def extract_pack_from_learning(row: Any) -> dict[str, Any] | None:
    """Extrai payloads/técnicas de UMA learning aceita. None se nada útil."""
    text = " ".join([
        str(getattr(row, "title", "") or ""),
        str(getattr(row, "summary", "") or "")[:3000],
        str(getattr(row, "steps_to_reproduce", "") or "")[:3000],
        str(getattr(row, "learned_mission", "") or "")[:1500],
    ])
    payloads: list[str] = []
    manual: list[str] = []
    for op in _OPERATOR_RE.findall(text):
        token = f"[${op}]"
        if token in _SAFE_NOSQL_OPS and token not in payloads:
            payloads.append(token)
        elif token in _UNSAFE_NOSQL and token not in manual:
            manual.append(f"{token} (do corpus H1 — técnica manual, nunca auto-executar)")
    if not payloads and not manual:
        return None
    return {"payloads": payloads[:6], "manual_techniques": manual[:4]}


def upsert_pack_from_learning(db: Any, learning: Any, *, quality: int = 0) -> str | None:
    """Skill Factory → pack: mescla o extrato da learning no pack da família."""
    from app.models.models import FamilySkillPack

    fam = str(getattr(learning, "vulnerability_type", "") or "").strip().lower()
    if fam not in BUILTIN_SKILL_PACKS and not fam:
        return None
    pack = extract_pack_from_learning(learning)
    if not pack:
        return None
    row = db.query(FamilySkillPack).filter(FamilySkillPack.family == fam).first()
    if row is None:
        builtin = BUILTIN_SKILL_PACKS.get(fam, {})
        row = FamilySkillPack(
            family=fam,
            payloads=list(builtin.get("payloads") or []),
            manual_techniques=list(builtin.get("manual_techniques") or []),
            validators=list(builtin.get("validators") or []),
            evidence_bar=dict(builtin.get("evidence_bar") or {}),
            sources=[],
            quality_score=0.0,
            h1_depth=0,
            platform_complete=bool(builtin.get("platform_complete")),
        )
        db.add(row)
    merged = list(dict.fromkeys([*row.payloads, *pack["payloads"]]))[:_MAX_EXECUTABLE_PAYLOADS]
    row.payloads = merged
    row.manual_techniques = list(dict.fromkeys([*row.manual_techniques, *pack["manual_techniques"]]))[:12]
    lid = int(getattr(learning, "id", 0) or 0)
    if lid and lid not in row.sources:
        row.sources = [*row.sources, lid][:50]
    row.h1_depth = len(row.sources)
    if quality:
        n = row.h1_depth or 1
        row.quality_score = round(((row.quality_score or 0) * (n - 1) + quality) / n, 2)
    from datetime import datetime
    row.updated_at = datetime.now()
    db.add(row)
    db.flush()
    return fam


def rebuild_packs_from_corpus(db: Any, *, limit: int = 5000) -> dict[str, int]:
    """Backfill: constrói/atualiza os packs a partir de TODAS as learnings
    aceitas (não só as triadas pelo Factory). Idempotente (sources dedup)."""
    from app.models.models import FamilySkillPack, VulnerabilityLearning

    rows = (
        db.query(VulnerabilityLearning)
        .filter(VulnerabilityLearning.status == "accepted")
        .order_by(VulnerabilityLearning.id.asc())
        .limit(int(limit))
        .all()
    )
    touched: dict[str, int] = {}
    for row in rows:
        fam = upsert_pack_from_learning(db, row)
        if fam:
            touched[fam] = touched.get(fam, 0) + 1
    for fam in BUILTIN_SKILL_PACKS:
        existing = db.query(FamilySkillPack).filter(FamilySkillPack.family == fam).first()
        if existing is None:
            b = BUILTIN_SKILL_PACKS[fam]
            db.add(FamilySkillPack(
                family=fam,
                payloads=list(b.get("payloads") or []),
                manual_techniques=list(b.get("manual_techniques") or []),
                validators=list(b.get("validators") or []),
                evidence_bar=dict(b.get("evidence_bar") or {}),
                smell_rules=list(b.get("smell_rules") or []),
                sources=[], quality_score=0.0, h1_depth=0,
                platform_complete=bool(b.get("platform_complete")),
            ))
            touched.setdefault(fam, 0)
    db.flush()
    return touched


def get_operational_skill(db: Any, family: str) -> dict[str, Any]:
    """O que os probes consomem: builtin + enriquecimento H1 do Factory."""
    try:
        from app.services.test_families import canonical_family_id

        fam = canonical_family_id(family)
    except Exception:
        fam = str(family or "").strip().lower()
    builtin = BUILTIN_SKILL_PACKS.get(fam, {})
    out: dict[str, Any] = {
        "family": fam or "unknown",
        "payloads": list(builtin.get("payloads") or []),
        "manual_techniques": list(builtin.get("manual_techniques") or []),
        "validators": list(builtin.get("validators") or []),
        "evidence_bar": dict(builtin.get("evidence_bar") or {}),
        "smell_rules": list(builtin.get("smell_rules") or []),
        "platform_complete": bool(builtin.get("platform_complete")),
        "h1_depth": 0,
        "quality_score": 0.0,
        "sources": [],
    }
    try:
        from app.models.models import FamilySkillPack
        row = db.query(FamilySkillPack).filter(FamilySkillPack.family == fam).first() if fam else None
        if row is not None:
            out["payloads"] = list(row.payloads or out["payloads"])
            out["manual_techniques"] = list(row.manual_techniques or out["manual_techniques"])
            out["validators"] = list(row.validators or out["validators"])
            out["evidence_bar"] = dict(row.evidence_bar or out["evidence_bar"])
            out["smell_rules"] = list(row.smell_rules or out["smell_rules"])
            out["platform_complete"] = bool(row.platform_complete)
            out["h1_depth"] = int(row.h1_depth or 0)
            out["quality_score"] = float(row.quality_score or 0.0)
            out["sources"] = list(row.sources or [])
    except Exception:
        pass
    return out
