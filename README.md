# ScriptKidd.o - Plataforma de Pentest Defensivo e Visibilidade de Ambiente

ScriptKidd.o e uma plataforma de pentest defensivo orientada por agentes, criada para aumentar a visibilidade de ambientes autorizados e apoiar a protecao do ambiente. Ela nao deve se comportar como um scanner generico de vulnerabilidades: o backend orquestra hipoteses, skills, tecnicas, ferramentas e evidencias com LangGraph, distribui o trabalho em workers Celery por fases da Cyber Kill Chain e executa as ferramentas tecnicas exclusivamente dentro do container Kali, que funciona como repositorio central de ferramentas e evidencias.

O ciclo operacional e baseado em um loop explícito **Supervisor → Agente → Skill Library → Tool Catalog → Execucao → Relatorio → Avaliacao**, onde cada atividade passa por aprovacao do supervisor antes de avançar na Kill Chain.

## Sumario rapido

| Item | Detalhe |
| --- | --- |
| Arquitetura | Kali-only para tools - backend/worker tool-free - LangGraph para fluxo - RAG em pgvector (backend) - MCP como ponte de execucao Kali-only |
| Containers | 20 servicos (1 Kali - 1 backend - 1 MCP - 10 workers - 1 ZAP - 1 browser_runner (captura de sessao autenticada) - 5 infra/UI: postgres/redis/ollama/celery_beat/frontend) |
| Imagem backend | 4.06 GB lean (era 21.3 GB com tools embarcadas) |
| Imagem Kali | ~55 GB (kali-linux-everything + ProjectDiscovery + jwt_tool/paramspider) |
| Tool count | 4 077 binarios no Kali, 48 profiles YAML, 22 fases tecnicas |
| Visibilidade | 5 paineis frontend + 8 endpoints REST de telemetria |

## Diagrama do fluxo (cerebro vs. maos)

```
       usuario (browser)
              |
              v
       Frontend React 18                       http://localhost:5174
       - Agent Flow: supervisor↔agente em tempo real
       - Skill Library: 17 skills, 50+ ferramentas com scores
              |
              | JWT Bearer
              v
       Backend FastAPI                         http://localhost:8001
              |  POST /api/scans
              |  GET  /api/agent-flow/scans/{id}
              |  GET  /api/agent-flow/skill-library
              v
            Redis (broker Celery)
              |
   +----------+----------+----------+----------+----------+
   |          |          |          |          |          |
worker     worker     worker     worker     worker     ...
scope      recon      weapon     delivery   exploit
   |          |          |          |          |
   +----------+----------+--POST----+----------+
                            /jobs
                              |
                              v
                       Kali Runner FastAPI         http://kali_runner:8088
                              v
                       subprocess.run dentro do container Kali
                              v
                       /workspace/{scan_id}/{tool}/{job_id}/
                              v
                       PostgreSQL:
                         scan_jobs, findings, asset_activity_logs,
                         skill_library, skill_tool_mappings,
                         agent_activity_logs
```

Princípio fundamental: o **cerebro** (LangGraph supervisor) decide *quando* e *qual* ferramenta usar consultando a **Skill Library** e o **Tool Catalog** no banco; as **maos** (container Kali) executam. O agente reporta de volta ao supervisor que aprova ou rejeita antes de avançar na Kill Chain.

## Principios Operacionais

- Premissa do produto: ScriptKidd.o e uma ferramenta de pentest defensivo para visibilidade e protecao de ambientes, nao apenas uma analise automatizada de vulnerabilidades.
- Uso defensivo e autorizado: scans devem ser executados somente contra alvos sob escopo aprovado.
- Pensamento de pentest: cada scan deve escolher skills, formular hipoteses, executar tecnicas, correlacionar conhecimento via RAG (pgvector no backend) e adaptar o plano conforme as evidencias. O `mcp_server` e apenas a ponte de execucao para o Kali (Kali-only); nao guarda mais conhecimento.
- Execucao centralizada: workers nao executam ferramentas ofensivas localmente; todos chamam o `kali_runner`.
- Evidencia primeiro: achados criticos e altos precisam de evidencia tecnica, impacto e reprodutibilidade para serem promovidos.
- Visibilidade continua: progresso, logs, jobs, ferramentas usadas, findings, ratings e workers ficam expostos via API e frontend.
- Auditoria por scan: cada scan possui `trace_id`, logs, audit trail, execucoes de ferramentas, estado do grafo e evidencias no volume do Kali.

## Exploration Layer (grafo de exploracao estilo ARTEX)

Em modo `scan_engine="exploration"` o grafo E o motor do scan — o pipeline P01-P22 nao toca esses scans (guard estrutural no offensive_operator e no watchdog). A espinha dorsal sao 5 entidades:

| Entidade | Papel |
| --- | --- |
| `ScanGoal` | O que precisa ser provado. Invariantes mecanicos (>=80% de cobertura de endpoints; 100% de findings confirmados com evidencia em papel `proof`) + goals de familia materializados por regra mecanica sobre a superficie (GET parametrizado/forms -> sqli/xss/nosqli; /api -> bola_bfla/idor; auth -> auth_bypass/user_enum/jwt_oauth; XML -> xxe; mutantes -> csrf). Aceitacao SEMPRE quantitativa e avaliada mecanicamente — o LLM nunca declara goal provado. Familias usam aceitacao por PROFUNDIDADE (`family_depth`): fecha com finding confirmado da familia (prova) OU so refuta apos >=3 mecanismos/ferramentas distintos executados sem sinal — uma probe unica nao encerra uma familia. |
| `ScanIntent` | Intencao de teste emitida SOMENTE pelo planner LLM, com acao concreta `{"tool", "target", "args"}` em `metadata.action` — executada DIRETAMENTE no Kali (`execute_via_kali`), sem playbook de validators. Estados ricos: `open/running/done/exhausted/blocked/stopped/paused`. `exhausted` = progresso parcial cortado por budget (max_wait 240s + teto 600s por intent) — sinal de "continue de onde parou", nao fracasso. `blocked` carrega `blocked_reason` estruturado (retry <=2). |
| `ScanFact` | Descoberta afirmativa ou negativa com confianca tipada: `observed` (saiu de output real — verdade operacional) ou `inferred`. Fact negativo e resultado legitimo ("probei, nao achei"), mas nao fecha familia sozinho. |
| `ScanPlannerTodo` | Cadeia serial viva entre rodadas: o proximo elo so destrava quando os facts do elo anterior existem. |
| `ScanPlannerEvent` | Gatilho COM CONTEUDO (fact novo, intent_done com conclusao, finding persistido) que acorda o planner — nao e polling por fase/tempo. |

O ciclo: **tick minuto a minuto** (`exploration.planner.tick`, fila `platform.control`, Celery beat — sem container novo) emite o recon bootstrap (**crawl BFS de TODAS as paginas internas**, sem teto de paginas — limitado so por `RECON_MAX_ENDPOINTS=500` e budget de 240s, com forms e campos -> superficie real em `OffensiveEndpoint/OffensiveParameter`) -> agrupa os gatilhos (debounce) -> roda uma rodada do planner -> varre intents zumbis (running sem atividade >30min => `exhausted`) -> drena a fronteira de execucao (CAS `open -> running`, dispatch direto ao Kali com budget) -> stall detector (rodadas sem fact novo => gap report honesto em `state_data.exploration.gap_report`) -> finalize: sem fronteira e sem goals abertos => `completed`; com goals abertos e stall persistente => `completed_with_gaps` + lista honesta do que ficou sem prova.

Profundidade pos-execucao (`executor.py` + `signals.py` — mecanico, sem LLM):

- **Sinais (o cheiro)**: todo stdout passa pelo extrator de sinais — erro SQL, reflexao XSS, stack trace, erro de template, token JWT, HTTP 500 viram facts `observed` (com a familia SUGERIDA pelo sinal, que pode ser outra que a do intent) quando nao houve prova parseada. E o que alimenta o depth-first do planner.
- **Controles de seguranca**: WAF, bloqueio/filtro (403/406/429 + texto) e rate limit viram facts `[controle]` sempre — medida explicita de "ate onde vai o controle", resultado legitimo do scan.
- **Cadeia de profundidade pos-prova** (`DEPTH_CHAIN`): prova confirmada destrava mecanicamente o proximo elo como cadeia serial (`depends_on_fact_ids` = fact da prova, owner `exploration-depth`): nuclei-sqli -> sqlmap -> sqlmap-schema-enum (mapear tabelas = prova de exfiltracao); nuclei-xss -> dalfox -> browser-xss; nuclei-jwt -> jwt_tool; nuclei-ssrf/xxe/ssti -> interactsh-client.
- **Evidencia proof vinculada**: cada proof parseado vira `EvidenceArtifact` (payload + request/response de exploit) ligado ao finding, com bind de papeis (`bind_evidence_to_finding`) e verificacao mecanica (`verify_finding_evidence`) gravadas no `details` do finding — o invariante "100% findings confirmados com evidencia proof" so fecha assim.

Identidade descartavel e superficie autenticada (`session.py` — o ciclo de vida da sessao):

- **Session bootstrap**: superficie com registro/login (heuristica mecanica: URL de register/login ou form com campo de senha) e nenhuma sessao ativa ⇒ o loop emite `self-register-probe` (enablement, como o recon bootstrap — nao e teste fabricado). O probe cria conta descartavel `pentest.*@scriptkiddo.test`, loga, e retorna token/cookie.
- **Sessao material** vive em `state_data.exploration.session`; a captura grava fact `observed` e emite encadeado o **recon autenticado** (`recon_auth`): o mesmo crawl BFS com os headers/cookies da sessao, marcando endpoints novos como `authenticated` — o que materializa goals de **idor/bola_bfla** (territorio pos-login).
- **Toda acao Kali posterior roda autenticada**: `auth_context` e injetado no `skill_context` e o runner traduz por ferramenta (nuclei `-H`, sqlmap `--cookie`, dalfox `--header`, katana `-H`, ffuf/gobuster/wfuzz/dirsearch `-H`).
- **Goal mecanico** `session_established` (invariante) fecha quando o material de sessao existe; o situational do planner mostra `sessao_autenticada` para o LLM saber que as logicas pos-login estao abertas.

Recon profundo: alem do crawl BFS (sem teto de paginas), o bootstrap anonimo roda **katana** (headless — ve rotas de SPA/JS) e **gau** (wayback/commoncrawl — URLs historicas com parametros) via Kali, mergeando URLs do mesmo host na superficie (assets estaticos fora).

Planner LLM (`planner.py`): **UM prompt só, com UMA missão** — *explorar o máximo de vulnerabilidades, descobrir o tamanho real da exposição e TODAS as portas de entrada do alvo*. Tudo que precisa ser garantido sempre está em código (admissão, aceitação quantitativa, quotas, anti-loop), não em prosa. O situational traz goals com medida atual **e `tools_ja_usadas`/`intents_ativos` por familia** (o planner VE quais familias estao famintas), facts recentes, intents conhecidos (com tool), **inventario de superficie rankeado por valor ofensivo** (parametrizados primeiro, assets estaticos fora), **catalogo de ferramentas Kali** que podem ser invocadas, **conhecimento_rag** (livros H1 por familia com goal aberto: tools/tecnicas que mais funcionaram — conhecimento, nao contrato de execucao) e **rejeicoes_recentes** (feedback da admissao para o LLM nao repetir proposta barrada). O prompt impede invencao: tool tem que ser do catalogo, alvo tem que ser URL da superficie conhecida, depth-first onde ha sinal, escalada de ferramenta especializada quando o probe veio limpo.

Conducao do planner (espelha o `Plan()`/`renderTriggers`/`renderPlannerTodos` do ARTEX):

- **`instrucao_rodada` medida em codigo, nao tom de prompt**: fronteira vazia (0 intents open/running) + goals abertos => **PISO DURO** ("emitir 0 intents = scan paralisado" — equivalente ao `HasActiveIntent` + hard floor do ARTEX); com gatilhos => reagir primeiro ao que mudou; heartbeat sem mudanca => explicito que NADA mudou (proibido fingir progresso).
- **`planejamento_todos` vivo entre rodadas**: os todos que o proprio planner escreveu voltam ao situational a cada despertar, com a disciplina de so avancar o elo cujos facts predecessores existem — a cadeia serial nao morre entre rodadas.
- **`advance_todos` mecanico**: intent `done` completa o passo in_progress do seu plano e destrava o proximo; blocked/exhausted NAO avancam (o passo nao foi entregue).

Controle de admissao mecanico (`admission.py`): valida a acao (tool existe no catalogo Kali, alvo dentro do escopo autorizado, args saneados — o guardrail destrutivo roda de novo no `execute_via_kali`), dedupe por assinatura `normalize(family_id, surface, method, param, tool)` (mesma superficie com tool diferente NAO e duplicata — e o depth-first por mecanismo), regras de estado (mesma assinatura `open/running` => rejeita; `done` => so com delta de mecanismo; `exhausted` => 1 continue; `blocked` => retry <=2), loop detector permanente (mesma assinatura >=3x), **quota de 1 intent por familia por rodada** (exceto cadeia serial com `depends_on_fact_ids` — impede o LLM pequeno de travar numa familia enquanto as demais morrem de fome) e dedupe semantico por embedding (nao barra retry/continue/cadeia serial). O LLM propoe; o mecanico dispoe.

Evidencia com papeis (`evidence_roles.py`): todo artefato de um finding recebe papel mecanico `baseline` (comportamento de referencia), `proof` (payload + request/response de exploit), `verification` (reteste confirmado) ou `supporting` (contexto). Findings promovidos por acao do grafo so nascem de prova parseada mecanicamente do stdout da ferramenta (parsers por tool: nuclei JSONL, dalfox [POC], sqlmap tables, interactsh OOB) — nunca de "o LLM acha".

Flags: `EXPLORATION_PLANNER_ENABLED` (default false — sem LLM o grafo nao fabrica trabalho: goals e provas rodam, stall/gap honesto e registrado), `EXPLORATION_PLANNER_MAX_INTENTS_PER_ROUND` (default 4), `EXPLORATION_PLANNER_MODEL` (default qwen2.5:7b-instruct no Ollama nativo do host), `EXPLORATION_KALI_MAX_WAIT_SECONDS` (240), `EXPLORATION_INTENT_BUDGET_SECONDS` (600). Prompt do planner com conteudo do alvo sanitizado via `untrusted_content`.

| Endpoint | O que expoe |
| --- | --- |
| `GET /api/exploration/scans/{id}/graph` | grafo completo: goals (com medida), intents, facts, cadeia de todos, eventos, resumo de evidencia |
| `GET /api/exploration/scans/{id}/endpoint-map` | overlay por endpoint: intents/facts/findings por URL com cobertura (tested/in_flight/proven/untested) e arestas de cadeia serial |
| Frontend | Mapa de endpoints (`/endpoint-map`) ganha a visao "Exploracao (novo fluxo)" — overlay por endpoint + painel do grafo; Findings (`/vulnerabilidades`) ganha a aba "Exploracao (grafo)" com o mesmo painel |

## Stack Atual

| Camada | Tecnologia | Responsabilidade |
| --- | --- | --- |
| Frontend | React + Vite + Tailwind/CSS do produto | Dashboard, scans, targets, phase monitor, workers, jobs, vulnerabilidades, evolucao e relatorios |
| Backend API | FastAPI + SQLAlchemy + Alembic | Autenticacao, autorizacao, criacao de scans, consultas, agregacoes, relatorios e proxy do Kali |
| Orquestracao | LangGraph | Supervisor autonomo, roteamento de capacidades, loop de decisao e estado da missao |
| Filas | Celery + Redis | Execucao assincrona de scans, schedules, workers e pos-processamentos. Work queue paralela (`scan.parallel`) com admissao FIFO, lock de cadeia com renovacao, semaforos de inflight por classe (`kali:inflight:*`), capacidade adaptativa (AIMD) e watchdog de recuperacao de scan |
| Banco | PostgreSQL | ScanJob, logs, findings, assets, vulnerabilities, historico de rating, auditoria e heartbeats |
| Execucao de ferramentas | Kali Runner FastAPI | Perfis YAML, execucao de CLI, persistencia de jobs e evidencias em `/workspace` |
| LLM local | Ollama | Narrativas, recomendacoes e apoio ao relatorio, quando configurado |

## Servicos Docker

O `docker-compose.yml` usa profiles `dev` e `prod`. No profile `dev`, os servicos principais sao:

| Servico | Identificador operacional | Funcao |
| --- | --- | --- |
| `postgres` | compose service `postgres` | Banco transacional |
| `redis` | compose service `redis` | Broker/result backend Celery |
| `ollama` | compose service `ollama` | Runtime LLM local (CPU por padrao) |
| `mcp_server` | compose service `mcp_server` | Ponte de execucao Kali-only (resolve profile/alias, aplica guardrail, faz proxy de jobs). NAO faz RAG |
| `kali_runner` | compose service `kali_runner` | Unico local de execucao das ferramentas |
| `backend` | compose service `backend` | API FastAPI |
| `worker_scope` | compose service `worker_scope` | Validacao de escopo e entrada |
| `worker_recon` | compose service `worker_recon` | Reconhecimento |
| `worker_weaponization` | compose service `worker_weaponization` | Correlacao CVE/OSINT/leaks |
| `worker_delivery` | compose service `worker_delivery` | Descoberta de caminhos, parametros e vetores |
| `worker_exploitation` | compose service `worker_exploitation` | Validacao de vulnerabilidades |
| `worker_installation` | compose service `worker_installation` | Risco de persistencia, auth e credenciais |
| `worker_c2` | compose service `worker_c2` | Risco de C2/canais externos + APIs (filas `command_control` e `api`) |
| `worker_parallel` | compose service `worker_parallel` | Dispatcher/poll dos work items paralelos (fila `scan.parallel`) |
| `worker_actions` | compose service `worker_actions` | Secrets, SAST, dependencias e impacto |
| `worker_reporting` | compose service `worker_reporting` | Narrativa e consolidacao |
| `celery_beat` | compose service `celery_beat` | Agendamentos + watchdog de recuperacao de scan |
| `zap` | compose service `zap` | OWASP ZAP (scans ativos/baseline via profiles zap-*) |
| `browser_runner` | compose service `browser_runner` | Playwright `run-server` remoto — browser real usado pela captura de sessão autenticada (CDP), nao usado para crawling |
| `frontend` | compose service `frontend` | Interface web |

Portas sao configuraveis por `.env`. Defaults do compose:

| Variavel | Default | Uso |
| --- | --- | --- |
| `BACKEND_HOST_PORT` | `8000` | FastAPI no host |
| `FRONTEND_HOST_PORT` | `5173` | Frontend no host |
| `KALI_RUNNER_HOST_PORT` | `8088` | Runner Kali no host |
| `POSTGRES_HOST_PORT` | `5432` | PostgreSQL |
| `REDIS_HOST_PORT` | `6379` | Redis |
| `OLLAMA_HOST_PORT` | `11434` | Ollama |

Para conferir o ambiente real:

```bash
docker compose --profile dev ps
```

## Fluxo de Operacao Completo

### 1. Usuario acessa a plataforma

O usuario autentica no frontend via `/api/auth/login`. O token JWT e salvo no cliente e usado nas chamadas subsequentes. As rotas sensiveis verificam usuario, admin e grupos de acesso.

Visibilidade:

- Frontend: tela de login e shell autenticado.
- Backend: `/api/auth/me`.
- Banco: usuarios, grupos e permissoes.

### 2. Operador define alvo e cria scan

Um scan pode nascer por:

- Pagina `Targets`: operador cadastra ou escolhe alvo autorizado e dispara scan.
- Pagina `Scans`: operador cria scan manual.
- `Schedules`: `celery_beat` dispara execucoes recorrentes.
- API: `POST /api/scans`.

Ao criar o scan, o backend cria um `ScanJob` com:

- `owner_id`
- `target_query`
- `mode` (`unit` ou `scheduled`)
- `status=queued`
- `compliance_status`
- `current_step`
- `state_data` inicial com configuracoes complementares, como `llm_risk`

Em seguida, o backend registra auditoria (`scan.created`, `compliance.gate_pass`) e enfileira a task Celery:

- `run_scan_job_unit` na fila `scan.unit`
- `run_scan_job_scheduled` na fila `scan.scheduled`

Visibilidade:

- `GET /api/scans`
- `GET /api/jobs/registry`
- Pagina `Scans`
- Pagina `Jobs Registry`
- Audit trail em `/api/audit/events`

### 3. Worker assume o scan

Quando uma task Celery pega o scan:

1. O worker abre sessao no PostgreSQL.
2. Atualiza `ScanJob.status` para `running`.
3. Define `current_step="Iniciando grafo"`.
4. Cria logs em `ScanLog`.
5. Atualiza `WorkerHeartbeat` com `status=busy`, `current_scan_id` e `last_task_name`.
6. Inicia um pulse periodico para progresso.

Visibilidade:

- `GET /api/scans/{scan_id}/status`
- `GET /api/scans/{scan_id}/logs`
- WebSocket `/ws/scans/{scan_id}/logs?token=...`
- Pagina `Workers`
- Pagina `Scans`

### 4. LangGraph inicializa o estado da missao

O worker chama `initial_state()` em `backend/app/graph/workflow.py`. O estado inclui:

- `trace_id`
- `scan_id`
- `owner_id`
- `target`
- `scan_mode`
- `target_type`
- `input_targets`
- `lista_ativos`
- `discovered_ports`
- `vulnerabilidades_encontradas`
- `mission_items`
- `mission_metrics`
- `node_history`
- `completed_capabilities`
- `analyst_framework`
- `operation_plan`
- `confidence_state`
- `evidence_contract`
- `autonomy_notes`
- `autonomy_todos`
- `autonomy_actions`
- `autonomy_observations`
- `autonomy_errors`
- `tool_runtime`
- `validation_backlog`
- `rating de vulnerabilidade`
- `fair_decomposition`
- `executive_summary`

Esse estado e o "caderno de trabalho" dos agentes. Ao final do scan ele e persistido em `ScanJob.state_data`.

Visibilidade:

- `GET /api/scans/{scan_id}/status` mostra fatias do estado.
- `GET /api/scans/{scan_id}/autonomy` mostra memoria operacional.
- `GET /api/scans/{scan_id}/phase-monitor` cruza esse estado com ferramentas e findings.

### 5. Supervisor decide o proximo node

O grafo tem entrada em `supervisor`. Ele roteia dinamicamente para as capacidades:

1. `strategic_planning`
2. `asset_discovery`
3. `threat_intel`
4. `adversarial_hypothesis`
5. `risk_assessment`
6. `evidence_adjudication`
7. `governance`
8. `executive_analyst`

Cada capability node retorna ao `supervisor`. O supervisor avalia:

- cobertura de ferramentas
- progresso de missao
- confianca global
- evidencia coletada
- erros e skips
- nodes ainda nao visitados
- limite de iteracoes
- objetivo atingido

O loop encerra quando o objetivo e atingido ou quando o orcamento de iteracoes acaba. O default atual e `max_iterations=18`.

Visibilidade:

- `node_history`
- `completed_capabilities`
- `loop_iteration`
- `termination_reason`
- `objective_met`
- `agent_validation`
- Pagina `Phase Monitor`

### 6. As fases de analise sao mapeadas para a Cyber Kill Chain

A plataforma expoe 9 fases executivas de Cyber Kill Chain:

| Fase | Node associado | O que representa |
| --- | --- | --- |
| `SCOPE_VALIDATION` | `strategic_planning` | Validacao de escopo, contrato e plano |
| `RECONNAISSANCE` | `asset_discovery` | Subdominios, DNS, portas, crawling e fingerprint |
| `WEAPONIZATION_SIMULATION` | `threat_intel` | CVEs, OSINT, leaks e sinais de explorabilidade |
| `DELIVERY_MAPPING` | `adversarial_hypothesis` | Vetores de entrega, paths, parametros e hipoteses |
| `EXPLOITATION_VALIDATION` | `risk_assessment` | Probes read-only para confirmar risco |
| `INSTALLATION_RISK_ANALYSIS` | `evidence_adjudication` | Persistencia, auth fraca e qualidade de evidencia |
| `COMMAND_AND_CONTROL_RISK` | `governance` | Risco de C2, governanca, FAIR e priorizacao |
| `ACTIONS_ON_OBJECTIVES` | derivado de evidencias | Impacto, secrets, SAST e supply chain |
| `REPORTING` | `executive_analyst` | Narrativa, rating, recomendacoes e relatorio |

Por baixo, existem 22 fases tecnicas (`P01` a `P22`) em `backend/app/graph/mission.py`. O `Phase Monitor` usa essas fases para verificar se as ferramentas esperadas foram tentadas. O modulo de aprendizado tambem separa conhecimento por essas 22 fases: cada aprendizado aceito passa a informar fase, worker/agente, ferramentas, tecnicas, evidencia esperada e missao.

### Catálogo de ferramentas por fase técnica

| Fase | Node | Worker principal | Objetivo | Ferramentas Kali/profileadas |
| --- | --- | --- | --- | --- |
| `P01` | `asset_discovery` | `worker_recon` | Subdomain Enumeration | `subfinder`, `amass`, `dnsx`, `shuffledns`, `assetfinder`, `alterx` |
| `P02` | `asset_discovery` | `worker_recon` | Port & Service Scan | `naabu`, `nmap`, `masscan`, `httpx` |
| `P03` | `asset_discovery` | `worker_recon` | Web Crawling & JS Extraction | `katana`, `hakrawler`, `gau`, `waybackurls`, `gospider` |
| `P04` | `asset_discovery` | `worker_recon` / `worker_delivery` | Parameter Discovery + GET fuzzing | `arjun`, `paramspider`, `ffuf-params`, `ffuf-values`, `wfuzz` |
| `P05` | `asset_discovery` | `worker_recon` | HTTP Security Headers & OWASP Top 10 Fingerprint | `httpx`, `whatweb`, `nikto`, `curl-headers`, `sslscan`, `wafw00f` |
| `P06` | `asset_discovery` | `worker_recon` | WAF Detection & Evasion Profile | `wafw00f`, `curl-headers` |
| `P07` | `threat_intel` | `worker_weaponization` | OSINT & Leak Intelligence | `shodan-cli`, `theHarvester`, `h8mail`, `trufflehog`, `gitleaks` |
| `P08` | `threat_intel` | `worker_weaponization` | Email Security Posture | `theHarvester` |
| `P09` | `threat_intel` | `worker_weaponization` | Subdomain Takeover | `subjack`, `nuclei` |
| `P10` | `threat_intel` | `worker_weaponization` | Cloud Asset Exposure | `nuclei`, `shodan-cli`, `trufflehog` |
| `P11` | `risk_assessment` | `worker_weaponization` / `worker_exploitation` | CVE & Misconfiguration Scan | `nuclei`, `nmap-vulscan` |
| `P12` | `risk_assessment` | `worker_exploitation` | Web Injection | `sqlmap`, `dalfox`, `wapiti`, `nikto` |
| `P13` | `risk_assessment` | `worker_exploitation` / `worker_c2` | SSRF & Open Redirect | `nuclei`, `interactsh-client` |
| `P14` | `risk_assessment` | `worker_installation` | Authentication Bypass & Brute Force | `hydra`, `medusa`, `jwt_tool`, `nuclei`, `crackmapexec` |
| `P15` | `risk_assessment` | `worker_delivery` | Directory & File Enumeration + fuzzing | `ffuf`, `ffuf-files`, `ffuf-params`, `gobuster`, `feroxbuster`, `dirsearch`, `wfuzz` |
| `P16` | `risk_assessment` | `worker_exploitation` | API Security + POST/form fuzzing | `nuclei`, `arjun`, `wapiti`, `ffuf-params`, `ffuf-post` |
| `P17` | `risk_assessment` | `worker_exploitation` | Upload & WebShell Bypass | `nuclei` |
| `P18` | `risk_assessment` | `worker_recon` / `worker_c2` | SSL/TLS Certificate, Protocol & Cipher Audit | `sslscan`, `testssl`, `nmap`, `curl-headers` |
| `P19` | `risk_assessment` | `worker_exploitation` / `worker_installation` | IDOR & Access Control Flaws | `nuclei`, `katana`, `arjun`, `curl-headers` |
| `P20` | `evidence_adjudication` | `worker_evidence` | Attack Path Correlation | correlação de findings, hipóteses, evidências e crown jewels |
| `P21` | `evidence_adjudication` | `worker_evidence` | Evidence Quality Review & Revalidation Wires | `manual_review` + validators específicos materializados por wire |
| `P22` | `executive_analyst` | `worker_reporting` | Campaign Reporting | `report-builder`, `manual_review` |

Este catálogo é intencionalmente o contrato operacional: se uma ferramenta aparece aqui, ela deve existir como profile no `kali_runner`, ser executada dentro do container Kali e aparecer no `Phase Monitor` como `executed`, `skipped` com motivo, ou `attempted_failed` com erro rastreável.

### 7. Ferramentas sao selecionadas e disparadas

Cada node escolhe uma lista de ferramentas esperadas para o alvo atual. A execucao ocorre por `_run_tools_and_collect()`:

1. Monta `run_id = step|target|tool`.
2. Evita repetir ferramenta ja executada no mesmo passo.
3. Consulta `ExecutedToolRun` para evitar duplicidade ja persistida.
4. Dispara ferramentas pendentes em paralelo com `ThreadPoolExecutor(max_workers=6)`.
5. Para cada resultado, registra acao de autonomia.
6. Normaliza stdout/stderr/return code.
7. Atualiza metricas de missao.
8. Persiste execucao em `ExecutedToolRun`.

Importante: o worker nao executa CLI local. Ele chama `execute_tool_with_workers()`, que chama `execute_via_kali()`.

Visibilidade:

- `ExecutedToolRun`
- `ScanLog` com source `graph`, `worker`, `worker.progress_detail`, `validation`
- `Phase Monitor` em `tool_inventory`, `phases[]`, `issues[]`
- `Workers` em heartbeats e grupos

### 8. O Kali Runner executa a ferramenta

O `kali_runner` e uma API FastAPI dentro do container Kali.

Fluxo HTTP:

```text
worker/backend
  -> POST http://kali_runner:8088/jobs
       { profile, target, scan_id, tool }
  <- { job_id, status, profile, tool, target }

worker/backend
  -> GET /jobs/{job_id}
       ate status terminal

worker/backend
  -> GET /jobs/{job_id}/result
       stdout, stderr, parsed, command, return_code, workdir
```

Estados de job no runner:

- `queued`
- `running`
- `done`
- `failed`
- `timeout`
- `skipped`

O runner:

1. Carrega perfis YAML de `kali-runner/profiles/*.yaml`.
2. Valida alvo contra guardrails basicos.
3. Materializa comando com placeholders como `{host}`, `{url}`, `{https_url}`.
4. Aplica `requires_env` quando a ferramenta depende de segredo ou credencial.
5. Executa o argv dentro do container Kali, sem shell string.
6. Escreve evidencias no volume.
7. Persiste o job em `/workspace/.runner_jobs/{job_id}.json`.
8. Mantem resultado consultavel apos restart do runner.

Estrutura de evidencia:

```text
/workspace/{scan_id}/{tool}/{job_id}/
  command.txt
  stdout.txt
  stderr.txt
  exit_code.txt
  parsed.json        # quando o parser do perfil conseguir extrair JSON/JSONL

/workspace/.runner_jobs/{job_id}.json
  estado operacional do job
```

Visibilidade:

- `GET /api/kali-runner/health`
- `GET /api/kali-runner/catalog`
- `GET /api/kali-runner/profiles`
- `GET /api/kali-runner/tools`
- `curl http://localhost:8088/healthz`
- `curl http://localhost:8088/jobs/{job_id}`
- Volume Docker `kali_workspace`
- Badge `Kali ativo/offline` no topo do frontend

### 9. Resultados voltam ao grafo

O backend normaliza o resultado do Kali para o formato legado esperado pelo workflow:

```json
{
  "tool": "nuclei",
  "target": "example.com",
  "status": "executed",
  "command": "nuclei ...",
  "return_code": 0,
  "stdout": "...",
  "stderr": "",
  "parsed": [],
  "source_agent_id": "kali_runner",
  "dispatch_task_id": "uuid-do-job",
  "evidence_path": "/workspace/27/nuclei/uuid-do-job",
  "duration_seconds": 12.3
}
```

Falhas tambem voltam estruturadas:

```json
{
  "status": "error",
  "dispatch_error": "runner_lost_job:uuid-do-job",
  "source_agent_id": "kali_runner",
  "dispatch_task_id": "uuid-do-job"
}
```

Isso permite que o grafo marque ferramenta como `attempted_failed`, registre o erro e continue a missao sem travar indefinidamente.

### 10. Achados sao normalizados e persistidos

Ao final do grafo, o worker percorre `vulnerabilidades_encontradas` e cria registros em:

- `Finding`
- `Asset`
- `Vulnerability`
- `AssetRatingHistory`

O worker tambem:

- deduplica findings por titulo, severidade, worker, asset, porta, step e ferramenta;
- enriquece CVE quando detectado;
- calcula ou propaga CVSS;
- gera recomendacoes em portugues;
- preenche colunas estruturadas (`tool`, `domain`, `cve`, `cvss`, `recommendation`, `confidence_score`);
- preserva detalhes brutos em `Finding.details`.

Visibilidade:

- Pagina `Vulnerabilities`
- Pagina `Dashboard`
- Pagina `Attack Evolution`
- Relatorios por scan ou por target
- `GET /api/findings/page`
- `GET /api/dashboard/assets`
- `GET /api/dashboard/vulnerabilities`
- `GET /api/dashboard/trends/{asset_id}`

### 11. Rating, governanca e relatorio sao gerados

Os nodes `governance` e `executive_analyst` consolidam:

- `fair_decomposition`
- `rating de vulnerabilidade`
- `executive_summary`
- `agent_validation`
- `confidence_state`
- `evidence_contract`
- `report_v2`

O rating considera pilares FAIR/AGE:

- `perimeter_resilience`
- `patching_hygiene`
- `osint_exposure`

O relatorio pode ser gerado por scan ou por target, com persona tecnica por padrao no frontend atual.

Visibilidade:

- Pagina `Reports`
- `GET /api/scans/{scan_id}/report`
- `GET /api/scans/{scan_id}/report`
- `GET /api/reports/by-target`
- `GET /api/reports/by-target/latest`

### 12. Aprendizado de vulnerabilidades com aceite humano

A página `Aprendizado` permite enviar uma ou várias URLs públicas separadas por ponto e vírgula (`;`), quebra de linha ou espaço, por exemplo:

```text
https://hackerone.com/reports/2586641; https://hackerone.com/reports/...
```

O backend busca as páginas com guardrails contra SSRF. Para reports do HackerOne, a plataforma tenta primeiro o endpoint JSON publico do report (`/reports/{id}.json`) e extrai especificamente `Steps to reproduce`, `Impact` e `Remediation`/`Suggested Mitigation`. O HTML da página fica como fallback.

O registro `vulnerability_learnings` guarda esses três blocos em colunas próprias:

- `steps_to_reproduce`: playbook aprendido de exploração/reprodução defensiva;
- `impact`: impacto original preservado para o relatório;
- `remediation`: orientação de correção preservada para o relatório.

Depois disso, o conjunto é enviado para a LLM local para gerar missão, prompt e técnicas operacionais, criando o aprendizado com status `pending_review`.

Além de URLs, a tela permite ensino manual: o operador escolhe uma classe de ataque/skill, escolhe a fase `P01` a `P22`, escreve como a técnica deve ser reproduzida e opcionalmente anexa URLs de apoio. A LLM transforma esse texto em proposta de aprendizado; somente após `Aceitar aprendizado` a técnica passa a contar para aquela fase e para os workers responsáveis.

O índice de aprendizado é exibido em duas visões:

- por ataque/skill, para agrupar famílias como XSS, CSRF, SQLi, IDOR, SSRF, XXE, Information Exposure etc.;
- por fase `P01` a `P22`, para mostrar conhecimento separado, workers responsáveis, ferramentas Kali, aprendizados aceitos/pendentes e técnicas disponíveis naquela etapa.

Fuzzing é tratado como aprendizado essencial e transversal. A plataforma separa as técnicas em: descoberta de subdiretórios, arquivos não indexados, nomes de variáveis na URL, valores de variáveis, campos de formulários/caixas de diálogo e fuzzing controlado de credenciais. Os perfis principais são `ffuf`, `ffuf-files`, `ffuf-params`, `ffuf-values`, `ffuf-post`, `wfuzz` e `hydra`.

Cabeçalhos HTTP e SSL/TLS também são skills explícitas. `curl-headers` avalia headers alinhados ao OWASP Top 10/A05 Security Misconfiguration, incluindo HSTS, CSP, X-Frame-Options ou `frame-ancestors`, X-Content-Type-Options, Referrer-Policy, Permissions-Policy e políticas Cross-Origin. `sslscan` e `testssl` validam certificado, cadeia, validade, trust, protocolos legados e cipher suites fracos; os achados entram em P18 e no relatório com evidência e remediação.

Para acelerar a maturidade inicial, a tela também tem `Antecipar catálogo`. Essa ação cria aprendizados pendentes, sem depender de download externo, para as famílias:

- SQL Injection, Resource Injection, Remote File Inclusion, Path Traversal;
- NULL Pointer Dereference, Information Exposure/Disclosure;
- Improper Authorization, IDOR, User Enumeration;
- XSS, CSRF, Code Injection, CRLF Injection;
- Brute Force, SSRF, Unprotected Transport of Credentials;
- Weak Password Recovery, Weak Cryptography for Passwords;
- XML Entity Expansion, XXE e Clickjacking.

URLs de diretórios conhecidos do repositório `aldaor/HackerOneReports` e listas públicas de disclosed reports são mapeadas para esse catálogo curado quando a rede do container não consegue baixar o conteúdo. Isso evita que a aprendizagem fique travada por egress/proxy, mantendo o aceite humano antes de influenciar agentes.

O operador vê antes do aceite:

- resumo da vulnerabilidade aprendida;
- quantidade de técnicas recebidas;
- fases, skills e ferramentas sugeridas;
- conhecimento por fase `P01` a `P22` e por worker/agente;
- `steps_to_reproduce`, usado como aprendizado de exploração/reprodução;
- `impact`, que será levado para o relatório;
- `remediation`, que será levado para o relatório;
- `learned_mission`, que descreve como a missão deve se adaptar;
- `learned_prompt`, que é o trecho proposto para orientar os agentes;
- lista de técnicas com sinais de evidência e passos seguros de validação.

Somente registros com status `accepted` entram no prompt do supervisor em `ACCEPTED VULNERABILITY LEARNING`. Registros pendentes ou rejeitados ficam armazenados para auditoria, mas não alteram o comportamento dos agentes. A tela permite aceite individual e aceite/rejeição em lote: selecione os aprendizados pendentes no histórico e use `Aceitar selecionados` ou `Rejeitar selecionados`. O endpoint usado é `POST /api/learning/vulnerabilities/bulk-review`.

Quando um agente identifica uma possível vulnerabilidade, os aprendizados aceitos são comparados com o finding por tipo de vulnerabilidade, título, ferramenta, fase, skill e evidência observada. Se houver correspondência, o finding recebe em `details`:

- `learning_match`: qual aprendizado aceito foi aplicado;
- `reproduction_playbook`: missão, prompt delta, técnicas, ferramentas Kali recomendadas, passos seguros de validação e critérios de aceite;
- `learned_steps_to_reproduce`, `learned_impact` e `learned_remediation`: campos preservados para enriquecer o relatório;
- `repro_steps`: passos que o agente deve tentar reproduzir;
- `technical_evidence_expected`: sinais que precisam aparecer na evidência;
- `proof_pack_required=true`.

Esse enriquecimento é usado em `risk_assessment` e `evidence_adjudication`. Se um achado crítico/alto não tiver prova suficiente, ele entra em `validation_backlog` com o playbook aprendido para que o próximo ciclo priorize as ferramentas e passos corretos. O relatório preserva esses campos em `Finding.details`, permitindo mostrar não só o achado, mas também como ele foi reproduzido ou o que faltou para comprovação.

## Captura de Sessão Autenticada (CDP)

Muitos achados críticos (escalação de privilégio, BOLA/BFLA cross-tenant, autorização quebrada)
só são testáveis com uma sessão autenticada real — e alvos com SSO/MFA (Keycloak, Microsoft,
Google) não podem ser automatizados com usuário/senha estático. A plataforma resolve isso com um
browser real, do lado do servidor, cuja tela é transmitida ao vivo para dentro da própria página
do ScriptKidd.o via CDP (Chrome DevTools Protocol) — o operador nunca sai da aba do produto, não
instala nada, não confia em nenhum certificado de proxy.

### Como funciona

1. No painel de detalhe de um scan, o operador clica em **"Capturar sessão autenticada"** e
   informa um identificador (`identity_key`, ex.: `org_admin`) e opcionalmente um papel (`role`).
2. O backend conecta em `ws://browser_runner:9222/playwright` (Playwright remoto), abre um
   contexto/página nova e uma sessão CDP (`context.new_cdp_session`).
3. O frontend abre um WebSocket (`/ws/scans/{id}/identities/capture/{capture_session_id}`) que
   recebe frames JPEG (`Page.screencastFrame`) e os desenha num `<canvas>`; cliques/teclas do
   operador são reenviados pelo mesmo socket como `Input.dispatchMouseEvent`/`dispatchKeyEvent`.
4. O operador completa o login — incluindo qualquer redirecionamento de MFA/SSO para um IdP de
   terceiros — normalmente, como se estivesse na tela real.
5. A cada request/response observada, o backend testa o host contra o escopo autorizado do scan
   (`is_host_in_scope`). Tráfego de um IdP de terceiros (`login.microsoftonline.com`,
   `accounts.google.com` etc.) é descartado no ato — nunca é armazenado nem logado.
6. Ao clicar em **"Confirmar e salvar sessão"**, o backend lê os cookies do contexto, filtra pelo
   mesmo critério de escopo, monta o material de autenticação (`AuthMaterial`) e grava em
   `ScanIdentity`/`ScanAuthSession` — **headers e cookies são criptografados em repouso** (Fernet,
   `EncryptedJSON`, chave em `CREDENTIAL_ENCRYPTION_KEY`).
7. O browser/contexto real é encerrado (`cancel` também encerra, sem gravar nada no banco).

### Reintegração automática no scan

Confirmar uma captura (`POST .../confirm`) dispara, no mesmo request:

- `generate_hypotheses_for_scan`: reprocessa o inventário de endpoints já catalogado com o novo
  fato "existe identidade autenticada válida".
- `requeue_evidence_ready_work_items`: reabre itens de lógica de negócio que ficaram bloqueados
  por falta de parâmetro/evidência observável.
- `requeue_authenticated_crawl_items`: reenfileira as ferramentas de crawling e descoberta de
  conteúdo que suportam header de autenticação (`katana`, `gospider`, `hakrawler`, `ffuf`,
  `feroxbuster`, `dirsearch`, `dirsearch-api`, `dirsearch-api-post`) para rodar de novo **com a
  sessão real** — o resultado anterior, sem autenticação, fica preservado em
  `item_metadata.previous_unauthenticated_result` em vez de ser descartado. `gau`/`waybackurls`
  ficam de fora de propósito: consultam arquivo público (web.archive.org), não o alvo ao vivo.
- Se o scan já estava em status terminal (`completed`/`completed_with_gaps`), o status volta para
  `running` só quando há de fato algo reenfileirado, e `dispatch_scan_work_items` é disparado —
  sem isso, os itens reenfileirados ficariam presos em `queued` para sempre, porque o dispatcher
  ignora scans terminais.

Na prática, isso significa que a fase P03 (Web Crawling & JS Extraction) e a descoberta de
conteúdo em P15 rodam uma segunda vez, agora autenticadas, assim que uma sessão é confirmada — sem
qualquer intervenção manual.

### Como os headers chegam na ferramenta

O header/cookie de autenticação percorre: `AuthSessionManager` → `worker_dispatcher.
_resolve_auth_context` (ou o caminho genérico de `execute_scan_work_item` no MCP, que resolve o
mesmo jeito para qualquer ferramenta) → `kali_executor._auth_headers_from_skill_context` →
payload `auth_headers` do job → `kali-runner/runner.py:_inject_auth_headers`, que injeta na
sintaxe correta de cada ferramenta (`-H "Key: Value"` para a maioria; `katana`/`gospider` incluídos
no mesmo grupo; `hakrawler` usa um único `-h` com pares unidos por `;;`, sintaxe própria dele).

### Segurança

- Zero proxy MITM neste caminho: o Playwright *é* o navegador, não observa de fora — não há
  certificado para o operador confiar.
- Filtragem por escopo acontece em tempo real, request a request, antes de qualquer coisa ser
  guardada — não é uma limpeza posterior.
- `headers`/`cookies` de `ScanAuthSession` são criptografados em repouso (`EncryptedJSON`); dados
  legados em texto puro continuam sendo lidos sem quebrar (compatibilidade), mas nada novo é
  gravado sem criptografia.
- Contextos de captura vivem em memória do processo backend (`_ACTIVE_CAPTURES`) — não há
  replicação entre múltiplos workers do backend nesta versão.
- `IDLE_TIMEOUT_SECONDS` (15 min) é aplicado por um reaper assíncrono (`run_idle_capture_reaper_loop`,
  iniciado no startup do backend) que roda em-processo — capturas abandonadas (sem confirm/cancel
  explícito) são encerradas automaticamente, liberando o contexto de browser no `browser_runner`.
  Corrigido 2026-08-07 (antes disso o timeout estava só declarado, sem enforcement).
- Sessões confirmadas também têm um TTL "soft" (`ScanAuthSession.expires_at`, 30 min) revalidado
  periodicamente por uma task Celery-beat (`auth_session.revalidate`) — uma sessão que caiu no meio
  do scan (logout, expiração no servidor, token revogado) é detectada e marcada `expired`, em vez de
  continuar sendo usada silenciosamente por ferramentas downstream.

### Arquivos relevantes

```text
backend/app/services/credential_capture_service.py  # ciclo de vida da captura (start/confirm/cancel)
backend/app/api/routes_ws.py                        # WS bidirecional de screencast + input
backend/app/api/routes_identities.py                # REST: start/status/confirm/cancel/list
backend/app/models/encrypted_json.py                # TypeDecorator Fernet para headers/cookies
backend/app/services/auth_session_manager.py        # leitura/escrita de ScanIdentity/ScanAuthSession
backend/app/services/scan_work_queue.py             # requeue_authenticated_crawl_items
backend/app/workers/tasks.py                         # resolucao generica de auth_headers no dispatch MCP
kali-runner/runner.py                                # _inject_auth_headers (sintaxe por ferramenta)
frontend/src/components/CredentialCaptureModal.jsx   # canvas + WS, UI do operador
```

## Base de Conhecimento de Bug Bounty

Alem do aprendizado manual e por URL, a plataforma inclui uma base pre-carregada de 32 tecnicas extraidas de dois repositorios publicos de bug bounty:

- **KingOfBugBountyTips** (github.com/KingOfBugbounty/KingOfBugBountyTips)
- **AllAboutBugBounty** (github.com/daffainfo/AllAboutBugBounty)

Todos os registros foram inseridos com `status="accepted"` e `source_kind="bug_bounty_repository"`, ou seja, passam imediatamente a influenciar o prompt do supervisor sem necessitar de revisao humana.

Tecnicas cobertas:

| Categoria | Fases |
| --- | --- |
| Subdomain Enumeration | P01 |
| Port & Service Scan | P02 |
| Web Crawling & JS Extraction | P03 |
| Parameter & GET Fuzzing | P04 |
| XSS (Reflected, Stored, DOM, Blind) | P04, P12 |
| SQL Injection | P12 |
| SSRF | P13 |
| Open Redirect | P13 |
| IDOR & Access Control | P19 |
| JWT Attacks | P14 |
| 2FA/MFA Bypass | P14 |
| Directory & File Enumeration | P15 |
| File Upload & WebShell Bypass | P17 |
| OSINT & Google Dorks | P07 |
| API Key & Secret Exposure | P07, P21 |
| Subdomain Takeover | P09 |
| CSRF | P12, P16 |
| OAuth Security | P14 |
| Host Header Injection | P12 |
| LFI/RFI | P15 |
| WordPress Scan | P20 |
| Jenkins Exposure | P11 |
| Mass Assignment & Business Logic | P16, P19 |
| SSL/TLS & Certificate Audit | P18 |
| API Security & POST Fuzzing | P16 |
| Cloud Assets (S3, Firebase, Azure) | P10 |
| CRLF Injection | P12 |
| Nuclei Automation Pipeline | P11 |
| Email Security (SPF/DMARC) | P08 |
| Account Takeover | P14 |
| Web Cache Poisoning | P12 |
| SSTI | P12 |
| Supply Chain & Dependencies | P22 |

O script de ingestao e idempotente: `backend/scripts/seed_bugrepo_learnings.py`. Para reinserir apos limpeza:

```bash
docker exec scriptkiddo_backend python3 scripts/seed_bugrepo_learnings.py
```

## Workers e Filas

Os workers sao especializados por fase, mas todos chamam o mesmo executor Kali. Cada grupo tem contrato próprio em `backend/app/workers/worker_groups.py`:

- `mission`: objetivo operacional do agente;
- `techniques`: técnicas que o agente deve aplicar;
- `phases`: fases Cyber Kill Chain/Pxx sob responsabilidade;
- `evidence_focus`: quais evidências precisa produzir;
- `decision_rules`: regras de promoção, skip e prova;
- `tools`: ferramentas Kali permitidas/esperadas para aquele grupo.

Esses contratos aparecem em `GET /api/worker-manager/groups`, em `GET /api/worker-manager/pipeline`, no prompt do supervisor em `WORKER / AGENT MISSIONS` e no resultado de execução como `agent_profile`.

| Worker | Filas principais | Ferramentas esperadas |
| --- | --- | --- |
| `worker_scope` | `scan.unit`, `scan.scheduled`, `worker.*.scope_validation` | Sem tools ofensivas; escopo e entrada |
| `worker_recon` | `worker.*.reconnaissance` | subfinder, amass, dnsx, shuffledns, assetfinder, alterx, naabu, nmap, masscan, httpx, whatweb, wafw00f, curl-headers, sslscan, testssl, katana, hakrawler, gau, waybackurls, gospider, arjun, paramspider, ffuf-params, wfuzz |
| `worker_weaponization` | `worker.*.weaponization` | nuclei, nmap-vulscan, shodan-cli, theHarvester, h8mail, trufflehog, gitleaks, subjack |
| `worker_delivery` | `worker.*.delivery` | ffuf, ffuf-files, ffuf-params, ffuf-values, ffuf-post, wfuzz, gobuster, feroxbuster, dirsearch, arjun, paramspider |
| `worker_exploitation` | `worker.*.exploitation` | nuclei, sqlmap, dalfox, wapiti, wpscan, nikto, interactsh-client, katana, arjun, curl-headers, ffuf-params, ffuf-post |
| `worker_installation` | `worker.*.installation` | hydra, medusa, crackmapexec, jwt_tool, nuclei, curl-headers, arjun |
| `worker_c2` | `worker.*.command_control` | nuclei, interactsh-client, testssl |
| `worker_actions` | `worker.*.actions_on_objectives` | semgrep, bandit, trufflehog, gitleaks, retire, trivy |
| `worker_reporting` | `worker.*.reporting` | Sem CLI ofensiva; consolidacao |

`backend/app/workers/worker_groups.py` e a fonte canonica dos grupos, prioridades e aliases legados.

## Perfis Kali

Cada ferramenta executavel pelo runner precisa de um profile YAML. Os perfis atuais ficam em:

```text
kali-runner/profiles/reconnaissance.yaml
kali-runner/profiles/weaponization.yaml
kali-runner/profiles/delivery_exploitation.yaml
kali-runner/profiles/post_exploitation.yaml
kali-runner/profiles/exploit_intel.yaml
kali-runner/profiles/operational.yaml
kali-runner/profiles/web_scanner.yaml
```

Cada profile define:

```yaml
nuclei_cves:
  tool: nuclei
  category: vuln
  phase: WEAPONIZATION_SIMULATION
  description: "CVE & misconfiguration template-driven scan."
  cmd: ["nuclei", "-u", "{url}", "-silent", "-jsonl"]
  timeout: 900
  parser: jsonl
```

Campos relevantes:

| Campo | Funcao |
| --- | --- |
| `tool` | Nome humano/canonico da ferramenta |
| `category` | Recon, vuln, osint, exploit, code etc. |
| `phase` | Fase Cyber Kill Chain |
| `description` | Explicacao usada para operacao e catalogo |
| `cmd` | Array de argv, sem shell string |
| `timeout` | Timeout por ferramenta |
| `parser` | `raw`, `lines`, `json` ou `jsonl` |
| `requires_env` | Variaveis obrigatorias; se ausentes, o job vira `skipped` |
| `stdin_template` | Entrada padronizada quando a ferramenta exige stdin |
| `allowed_return_codes` | Codigos que ainda contam como sucesso |
| `skip_if_output_contains` | Marcadores que transformam falha em skip explicado |

## Modelo de Dados e Visibilidade

| Entidade | Onde nasce | O que guarda | Onde aparece |
| --- | --- | --- | --- |
| `ScanJob` | `POST /api/scans` | alvo, status, progresso, estado LangGraph, report_v2 | Scans, Jobs Registry, Phase Monitor, Reports |
| `ScanLog` | worker/grafo/validacao | logs temporais por scan | Scans, Targets, WebSocket, Worker Logs |
| `ExecutedToolRun` | `_run_tools_and_collect()` | ferramenta, alvo, status, erro, tempo | Phase Monitor, Workers, auditoria tecnica |
| `Finding` | pos-processamento do grafo | vulnerabilidade normalizada | Vulnerabilities, Dashboard, Reports |
| `Asset` | persistencia de findings/ativos | host, porta, protocolo, criticidade, last_seen | Dashboard, Targets, Trends |
| `Vulnerability` | upsert por finding | CVE, severidade, CVSS, age, FAIR pillar | Dashboard, Evolution, Reports |
| `AssetRatingHistory` | final do scan | rating temporal por asset | Attack Evolution, Trends |
| `WorkerHeartbeat` | inicio/pulse de worker | worker online, scan atual, fase | Workers |
| `ScanAuditLog` | autonomia/execucao | notas, acoes, observacoes, erros | `/api/scans/{id}/autonomy` |
| `agent_trace_events` | `tracer.py` (emit_trace) | evento de fluxo: from_node, to_node, skill_id, tool_name, capability, status, duration_ms, payload | `/ws/scans/{id}/trace`, `/api/scans/{id}/trace` |
| `skill_scores` | `tracer.py` (save_skill_score) | pontuacao por skill: library_hits, tool_attempts/successes/failures, findings, efficiency_score, productivity_score | `/api/scans/{id}/trace` |
| `scan_goals` | exploration: seed/materializacao | objetivos auditaveis com aceitacao quantitativa e win_conditions | `/api/exploration/scans/{id}/graph`, Findings (aba Exploracao) |
| `scan_intents` | exploration: planner/materializador | intents com estados ricos (done/exhausted/blocked), assinatura e mecanismo | graph + endpoint-map overlay |
| `scan_facts` | exploration: hooks de findings/proofs | descobertas observed/inferred, negativas rechecaveis | graph, endpoint-map overlay |
| `scan_planner_todos` | exploration: planner | cadeia serial entre rodadas (depends_on_fact_ids) | graph |
| `scan_planner_events` | exploration: hooks/executor | gatilhos com conteudo que acordam o planner | graph |
| Kali job JSON | `kali_runner` | status, comando, stdout/stderr, workdir | `/jobs/{id}`, volume `kali_workspace` |

## Telas e o que cada uma mostra

| Tela | Rota | Visibilidade principal |
| --- | --- | --- |
| Dashboard | `/` | rating consolidado, tendencia, top riscos, ativos, alertas e resumo executivo |
| Targets | `/targets` | alvos sob escopo, scans por target, logs e status |
| Scans | `/scan` | criacao de scan, allowlist, status, progresso, WebSocket e logs |
| Phase Monitor | `/phase-monitor` | cobertura por 22 fases, tools usadas, falhas, skips, gaps e nodes visitados |
| Vulnerabilities | `/vulnerabilidades` | findings filtrados por severidade, target e periodo |
| Attack Evolution | `/evolucao` | evolucao temporal, comparacao, lifecycle e tendencia |
| Reports | `/relatorios` | relatorio por scan/target, persona, severidade minima e comparacao |
| Workers | `/workers` | heartbeats, agentes, filas, workers ao vivo e fase atual |
| Jobs Registry | `/jobs` | scans recentes, status, duracao, findings e audit events |
| Worker Logs | `/worker-logs` | logs administrativos agregados |
| Settings | `/configuracao` | runtime, IA, workers e parametros operacionais |
| Kali Catalog | `/workers` | profiles Kali, binario executavel, worker, skills e fases |
| Fluxo de Agentes | `/agent-flow` | diagrama SVG Supervisor→Agente→Biblioteca/MCP→Kali, feed de eventos em tempo real via WebSocket e scores de skills por fase (admin only) |

## Fluxo de Agentes (Agent Flow)

A pagina `/agent-flow` (sidebar: Security → Fluxo de Agentes, visivel apenas para admin) exibe em tempo real a comunicacao interna do ciclo de decisao do LangGraph.

### Diagrama SVG

Quatro nos conectados por arestas animadas:

```
Supervisor (verde) ──► Agente (azul) ──► Biblioteca/MCP (roxo) ──► Kali (laranja)
```

Cada no acende quando um evento de trace passa por ele. As arestas iluminam conforme o evento percorre o caminho `from_node → to_node`.

### Eventos de trace instrumentados

| event_type | De | Para | Significado |
| --- | --- | --- | --- |
| `supervisor_dispatch` | supervisor | agent | supervisor selecionou uma skill |
| `skill_lookup` | agent | library | agente consultou biblioteca MCP |
| `skill_found` | library | agent | biblioteca retornou skill |
| `tool_usage_lookup` | agent | library | agente consultou uso de ferramenta |
| `tool_select` | agent | library | agente selecionou ferramenta |
| `tool_usage_found` | library | agent | biblioteca confirmou ferramenta |
| `tool_execute` | agent | kali | agente disparou ferramenta no Kali |
| `result_return` | kali | agent | resultado retornou do Kali |

### Skill Scores

Apos cada skill executada, `tracer.save_skill_score()` persiste:

| Campo | Descricao |
| --- | --- |
| `library_hits` | consultas respondidas pela biblioteca |
| `tool_attempts` | tentativas de execucao no Kali |
| `tool_successes` | execucoes com sucesso |
| `tool_failures` | execucoes com falha |
| `findings_raw` | achados brutos produzidos |
| `findings_promoted` | achados promovidos com evidencia |
| `efficiency_score` | sucessos / tentativas |
| `productivity_score` | promovidos / tentativas |

### Arquivos relevantes

```text
backend/app/graph/tracer.py            # emit_trace() e save_skill_score()
backend/app/graph/nodes/supervisor.py  # emite supervisor_dispatch apos selecao de skill
backend/app/graph/nodes/skill_pipeline.py # emite todos os eventos skill_* e tool_*
backend/app/api/routes_ws.py           # WS /ws/scans/{id}/trace e REST /api/scans/{id}/trace
frontend/src/pages/AgentFlowPage.jsx   # pagina React com SVG, feed de eventos e tabela de scores
```

### DB tables

- `agent_trace_events`: scan_id, iteration, event_type, from_node, to_node, skill_id, tool_name, capability, status, duration_ms, payload (JSONB), created_at
- `skill_scores`: scan_id, iteration, skill_id, capability, library_hits, tool_attempts, tool_successes, tool_failures, findings_raw, findings_promoted, duration_ms, efficiency_score, productivity_score, created_at

Migration: `backend/app/migrations/versions/0011_agent_trace_events.py`

## Phase Monitor: como interpretar

O `Phase Monitor` cruza quatro fontes:

1. `ScanJob.state_data`
2. `ExecutedToolRun`
3. `Finding`
4. catalogo de fases/ferramentas

Campos importantes:

| Campo | Significado |
| --- | --- |
| `tools_expected` | Ferramentas esperadas para a fase |
| `tools_installed` | Alias legado para ferramentas prontas no Kali Runner |
| `tools_uninstalled` | Alias legado para ferramentas sem profile/binario no Kali Runner |
| `tools_available` | Ferramentas esperadas com profile e executavel vivo no Kali |
| `tools_unavailable` | Ferramentas esperadas sem profile ou sem binario no Kali |
| `tools_used` | Ferramentas com pelo menos uma tentativa |
| `tools_success` | Ferramentas com sucesso |
| `tools_failed` | Ferramentas tentadas que falharam em todas as tentativas |
| `tools_skipped` | Ferramentas puladas com explicacao, por exemplo falta de env |
| `tools_missing_unused` | Ferramentas prontas no Kali mas nao tentadas |
| `tools_missing_uninstalled` | Ferramentas esperadas sem profile/binario no Kali |

Quando a coluna de ferramentas aparece em vermelho, normalmente significa uma destas condicoes:

- a ferramenta foi tentada e falhou (`tools_failed`);
- o node foi visitado, mas uma ferramenta pronta no Kali nao foi executada (`tools_missing_unused`);
- uma capability critica nao foi visitada;
- a cobertura das ferramentas prontas no Kali ficou abaixo do alvo.

Isso nao significa que a ferramenta esta no backend. Pode significar erro de profile Kali, timeout, falta de credencial, target sem contexto adequado ou regra de roteamento do agente que encerrou antes de varrer tudo.

## Logs e Auditoria

Fontes principais de logs:

| Source | Conteudo |
| --- | --- |
| `worker` | inicio/fim da execucao, status geral |
| `worker.plan` | plano de execucao apresentado no inicio |
| `worker.trace` | `trace_id` do scan |
| `worker.batch` | lotes de targets |
| `worker.progress_detail` | pulso periodico de progresso |
| `graph` | linhas produzidas pelo LangGraph e execucao das ferramentas |
| `validation` | avaliacao Cyber AutoAgent |
| `llm-risk` | execucao de teste LLM Risk, quando habilitado |
| `ia` | recomendacoes em portugues |

Consultas uteis:

```bash
# Logs de um scan pela API
curl -H "Authorization: Bearer <JWT>" \
  http://localhost:${BACKEND_HOST_PORT:-8000}/api/scans/27/logs

# Logs do container Kali
docker compose --profile dev logs --tail 200 kali_runner

# Logs dos workers
docker compose --profile dev logs --tail 200 worker_recon worker_exploitation
```

## Endpoints Operacionais

| Endpoint | Funcao |
| --- | --- |
| `POST /api/scans` | cria scan |
| `GET /api/scans` | lista scans autorizados |
| `GET /api/scans/{id}/status` | status resumido e progresso |
| `GET /api/scans/{id}/logs` | logs do scan |
| `GET /api/scans/{id}/autonomy` | memoria/autonomia do agente |
| `GET /api/scans/{id}/phase-monitor` | cobertura por fases e tools |
| `POST /api/scans/{id}/stop` | interrompe scan |
| `DELETE /api/scans/{id}` | remove scan |
| `GET /api/jobs/registry` | registro operacional de scans/jobs |
| `GET /api/kali-runner/health` | saude do Kali e mappings |
| `GET /api/kali-runner/catalog` | mapeamento tool -> profile -> worker -> skill/fase |
| `GET /api/kali-runner/profiles` | profiles YAML expostos pelo runner |
| `GET /api/kali-runner/tools` | catalogo vivo do PATH dentro do Kali |
| `GET /api/worker-manager/health` | workers online/offline e scan atual |
| `GET /api/worker-manager/pipeline` | grupos/agentes e pipeline |
| `GET /api/findings/page` | findings paginados |
| `GET /api/dashboard/insights` | dados agregados do dashboard |
| `GET /api/vulnerability-management/dashboard` | evolucao e gestao de vulnerabilidades |
| `GET /api/scans/{id}/report` | relatorio tecnico/executivo |
| `WS /ws/scans/{id}/trace` | stream em tempo real de eventos de trace do agente (poll 0.5s) |
| `GET /api/scans/{id}/trace` | historico completo de eventos de trace e skill scores |
| `POST /api/scans/{id}/identities/capture/start` | inicia captura de sessao autenticada (abre browser real no `browser_runner`) |
| `WS /ws/scans/{id}/identities/capture/{capture_session_id}` | stream bidirecional CDP: frames de tela para o operador, mouse/teclado de volta |
| `GET /api/scans/{id}/identities/capture/{capture_session_id}/status` | status da captura em andamento (headers capturados, url atual) |
| `POST /api/scans/{id}/identities/capture/{capture_session_id}/confirm` | persiste a sessao (criptografada) e reintegra no scan |
| `POST /api/scans/{id}/identities/capture/{capture_session_id}/cancel` | cancela a captura sem gravar nada |
| `GET /api/scans/{id}/identities` | lista identidades autenticadas ja capturadas para o scan |

## Operacao Local

### 1. Preparar `.env`

```bash
cp .env.example .env
```

Variaveis importantes:

| Variavel | Funcao |
| --- | --- |
| `SECRET_KEY` | assinatura JWT |
| `FRONTEND_ORIGIN` / `FRONTEND_ORIGINS` | CORS |
| `VITE_API_URL` | URL publica do backend para o frontend |
| `KALI_RUNNER_URL` | URL interna do runner para backend/workers |
| `SHODAN_API_KEY` | habilita `shodan-cli` |
| `SCAN_AUTH_USERNAME` / `SCAN_AUTH_PASSWORD` | habilitam perfis que exigem credencial |
| `SCAN_AUTH_USERLIST` / `SCAN_AUTH_PASSLIST` / `SCAN_AUTH_PROTOCOL` | habilitam `hydra_wordlist_auth` dentro do Kali runner (`hydra -L users.txt -P passlist.txt <target> <protocol>`) |
| `SCAN_FUZZ_PARAM` | habilita fuzzing de valores com `ffuf-values` para um parâmetro conhecido |
| `SCAN_FUZZ_POST_DATA` / `SCAN_FUZZ_CONTENT_TYPE` | habilitam fuzzing de caixas/formulários/API bodies com `ffuf-post`; o body deve conter `FUZZ` |

### 2. Subir stack

```bash
docker compose --profile dev up --build -d
```

### 3. Aplicar migracoes

O backend executa `alembic upgrade head` no startup. Para rodar manualmente:

```bash
docker compose --profile dev exec backend alembic -c alembic.ini upgrade head
```

### 4. Validar saude

```bash
docker compose --profile dev ps
curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/healthz | jq
curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/profiles | jq '.count'
curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/tools | jq '.count'
```

### 5. Executar um job direto no Kali Runner

```bash
JOB_ID=$(
  curl -fsS -X POST http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/jobs \
    -H "Content-Type: application/json" \
    -d '{"profile":"curl_headers","target":"https://example.com","scan_id":0,"tool":"curl-headers"}' \
  | jq -r .job_id
)

curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/jobs/$JOB_ID | jq
curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/jobs/$JOB_ID/result | jq
```

### 6. Rebuild seletivo

```bash
# Runner Kali
docker compose --profile dev build kali_runner
docker compose --profile dev up -d --no-deps --force-recreate kali_runner

# Backend e workers
docker compose --profile dev build backend worker_scope worker_recon worker_weaponization worker_delivery worker_exploitation worker_installation worker_c2 worker_actions worker_reporting celery_beat
docker compose --profile dev restart backend worker_scope worker_recon worker_weaponization worker_delivery worker_exploitation worker_installation worker_c2 worker_actions worker_reporting celery_beat
```

### 7. Validar que o backend nao tem ferramentas de analise

A imagem final do backend e dos workers deve conter apenas runtime Python. Nao devem existir `curl`, `wget`, `jq`, `dnsutils`, `nmap`, `nuclei`, `sqlmap` ou scanners equivalentes:

```bash
docker compose --profile dev run --rm backend sh -lc \
  'for t in curl wget jq dig nslookup nmap nuclei sqlmap ffuf nikto; do command -v "$t" >/dev/null && echo "FOUND $t"; done'
```

Saida esperada: nenhuma linha `FOUND`.

## Falhas comuns e como ler

### `GET /jobs/{uuid} 404 Not Found` no Kali

Significa que alguem consultou um job que o runner nao conhece. Hoje o runner persiste jobs em `/workspace/.runner_jobs`, entao isso deve acontecer apenas para IDs realmente antigos/inexistentes.

No backend, dois 404 consecutivos viram:

```text
dispatch_error=runner_lost_job:<uuid>
```

O scan nao deve ficar em polling infinito.

### Ferramenta em vermelho no Phase Monitor

Verifique:

1. `tools_failed`: ferramenta executou e falhou.
2. `last_error`: erro persistido em `ExecutedToolRun`.
3. `evidence_path`: path no Kali com `stdout.txt` e `stderr.txt`.
4. `tools_missing_unused`: pronta no Kali, mas nao tentada pelo agente.
5. `tools_missing_uninstalled`: esperada, mas sem profile/binario no Kali.
6. `requires_env`: profile pode ter virado `skipped` por falta de variavel.

### Runner online, mas ferramenta falha

Investigue:

```bash
docker compose --profile dev logs --tail 200 kali_runner
docker compose --profile dev exec kali_runner which nuclei
docker compose --profile dev exec kali_runner sh -lc 'ls -la /workspace/.runner_jobs | tail'
```

Depois consulte o `workdir` retornado pelo job.

### Worker aparece stale/offline

Verifique:

```bash
docker compose --profile dev ps
docker compose --profile dev logs --tail 200 worker_recon
curl -H "Authorization: Bearer <JWT>" \
  http://localhost:${BACKEND_HOST_PORT:-8000}/api/worker-manager/health
```

Se houver scan `running` sem task ativa, use a reconciliacao/orphan requeue pelo endpoint administrativo ou pela tela de workers/settings.

## Estrutura relevante do repositorio

```text
backend/
  app/api/routes_scans.py          # scans, status, logs, reports, phase-monitor
  app/api/routes_management.py     # users, settings, workers, kali health/profiles/tools/catalog
  app/graph/workflow.py            # LangGraph supervisor e nodes
  app/graph/mission.py             # 9 mission items + 22 fases tecnicas
  app/graph/kill_chain.py          # mapeamento Cyber Kill Chain para UI
  app/services/kali_executor.py    # cliente HTTP do Kali Runner
  app/services/kali_catalog.py     # catalogo vivo Kali -> profile -> worker -> skill
  app/services/worker_dispatcher.py# unica rota de execucao: Kali
  app/services/phase_monitor.py    # cruzamento state_data + runs + findings
  app/services/tool_catalog.py     # catalogo narrativo usado pelos agentes
  app/workers/tasks.py             # execucao Celery do scan
  app/workers/worker_groups.py     # grupos, filas, ferramentas e prioridades

kali-runner/
  Dockerfile
  runner.py                        # API FastAPI que executa CLI no Kali
  profiles/*.yaml                  # profiles de ferramentas

frontend/src/
  components/Navbar.jsx            # badge de saude do Kali
  components/Sidebar.jsx           # navegacao
  pages/DashboardPage.jsx
  pages/ScansPage.jsx
  pages/PhaseMonitorPage.jsx
  pages/WorkersPage.jsx
  pages/JobsRegistryPage.jsx
  pages/VulnerabilitiesPage.jsx
  pages/AttackEvolutionPage.jsx
  pages/ReportsPage.jsx
```

## Comandos de verificacao

```bash
# Sintaxe Python dos pontos centrais
python3 -m py_compile \
  backend/app/services/kali_executor.py \
  backend/app/services/kali_catalog.py \
  backend/app/services/worker_dispatcher.py \
  backend/app/services/phase_monitor.py \
  backend/app/graph/workflow.py \
  kali-runner/runner.py

# Config final do compose
docker compose --profile dev config --services

# Saude runtime
docker compose --profile dev ps
curl -fsS http://localhost:${KALI_RUNNER_HOST_PORT:-8088}/healthz | jq
```

## Documentacao complementar

- `docs/RUNBOOK.md`: rotinas de operacao e troubleshooting.
- `docs/SENIOR_ANALYST_FRAMEWORK.md`: contrato do analista senior e evidencia.
- `docs/CYBER_AUTOAGENT_ALIGNMENT.md`: alinhamento com modelo Cyber AutoAgent.
- `docs/KALI_EXECUTOR_PROPOSAL.md`: contexto da migracao para executor Kali.

## Status atual da plataforma

Validado em scan **#34** contra `http://juice-shop:3000` (OWASP Juice Shop):

| Metrica | Valor |
| --- | --- |
| Containers ativos | 16/16 healthy |
| Kali runner | reachable - 4 077 tools detected - 54 profiles |
| Backend image | 4.06 GB (sem qualquer ferramenta de analise) |
| Workers (9) | 0 ferramentas de analise cada |
| Tools executadas no scan | 43 (25 success - 18 fail por DNS/timeout esperado) |
| Findings persistidos | 20 (11 medium - 7 low - 2 info) |
| Capabilities concluidas | 8/8 |
| Cyber Kill Chain | 9/9 fases visitadas |
| Evidencia arquivada | `/workspace/34/{tool}/{job_id}/` no volume `kali_workspace` |

### Como provar que a refatoracao Kali-only esta ativa

```bash
# Backend NAO tem tools de analise:
docker compose --profile dev exec backend bash -c \
  'for t in subfinder nuclei nmap hydra sqlmap; do printf "%-12s " $t; command -v $t >/dev/null && echo INSTALLED || echo MISSING; done'
# subfinder    MISSING
# nuclei       MISSING
# nmap         MISSING
# hydra        MISSING
# sqlmap       MISSING

# Workers NAO tem tools de analise:
docker compose --profile dev exec worker_recon bash -c 'command -v subfinder || echo MISSING'
# MISSING

# Kali runner tem TUDO:
curl -fsS http://localhost:8088/healthz | jq
# { "status": "ok", "profiles_loaded": 48, "kali_tools_detected": 4077, ... }

docker compose --profile dev exec kali_runner bash -c \
  'for t in subfinder nuclei nmap hydra sqlmap nikto httpx katana paramspider; do printf "%-12s " $t; command -v $t >/dev/null && echo INSTALLED || echo MISSING; done'
# subfinder    INSTALLED
# nuclei       INSTALLED
# nmap         INSTALLED
# ... (10/10)
```
