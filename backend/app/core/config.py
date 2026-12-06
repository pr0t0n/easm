from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "ScriptKidd.o"
    app_env: str = "development"
    secret_key: str = "change_me"
    # Token de acesso: 24h por padrao.
    # Scans longos nao sao afetados — a execucao ocorre inteiramente nos workers
    # Celery, sem validacao JWT. O token so e necessario nas chamadas HTTP do frontend.
    access_token_expire_minutes: int = 1440
    # Token de refresh: 7 dias. Usado pelo frontend para reemitir access tokens
    # silenciosamente sem forcar re-login durante sessoes longas de monitoramento.
    refresh_token_expire_days: int = 7
    # Token de agente BAS: 365 dias. Emitido uma vez no enroll, persistido pelo
    # agente (bas_agent_stub hoje, agente Rust real depois) — diferente do
    # access_token de usuario humano, nao ha refresh flow para isso ainda.
    bas_agent_token_expire_days: int = 365
    # Internal BAS PKI: root CA + server cert live on a persistent volume so
    # they survive container recreates (agents' issued client certs must
    # keep validating against the SAME CA). Enrollment stays on the plain
    # HTTP port (bootstrap, no cert yet); heartbeat and onward run on the
    # separate mTLS-required listener below. See bas_ca.py.
    bas_ca_dir: str = "/app/bas_ca"
    # Internal container port the mTLS listener actually binds to (see
    # backend/start.sh) -- reachable directly by anything on the same
    # docker network (e.g. bas_agent_stub).
    bas_mtls_port: int = 8443
    # Port a REAL agent (installed on an actual customer/dev machine,
    # outside docker) must dial instead -- the docker-compose host port
    # mapping onto bas_mtls_port (see BAS_MTLS_HOST_PORT in
    # docker-compose.yml). This is what enroll/install-config hand back,
    # since a real downloadable agent is always external by definition.
    bas_mtls_external_port: int = 8444
    # bas-relay's agent-registration port (see bas-relay/main.go). A real
    # agent dials OUT to this (from wherever it's actually installed --
    # solves NAT/firewall for a genuinely remote customer network) and stays
    # connected; kali_runner then reaches that agent through bas-relay's
    # internal per-agent forwarding port, never by dialing the agent
    # directly. This is what makes a real agent NOT need to be on the same
    # host as the dev stack, unlike the old host.docker.internal shortcut.
    bas_relay_external_port: int = 8446
    # docker-compose's BACKEND_HOST_PORT -- the plain-HTTP port a REAL agent
    # (or anything outside docker) dials for /api/bas/agents/enroll, as
    # opposed to the container-internal port 8000 the app actually listens
    # on. Only knowable via this env var (see docker-compose.yml's `backend`
    # service `environment:` block, mirrored from its own `ports:` mapping)
    # -- GET /api/bas/install-config hands this back as the default
    # callback_port instead of the unreachable internal port.
    backend_host_port: int = 8001
    # Extra hostnames the mTLS server cert must also cover (comma-separated),
    # beyond the always-included "backend"/"localhost". A real remote agent
    # reaches the platform by whatever public DNS name/IP it's actually
    # configured with -- confirmed live that a plain Docker Desktop dev
    # agent reaching in via host.docker.internal fails TLS hostname
    # verification without this. Set this to the platform's real external
    # hostname/IP for an actual deployment.
    bas_mtls_extra_sans: str = "host.docker.internal"
    bas_agent_cert_valid_days: int = 365
    admin_email: str = "admin@example.com"
    admin_password: str = "admin123"

    database_url: str
    redis_url: str
    celery_broker_url: str
    celery_result_backend: str
    langgraph_checkpointer_dsn: str | None = None
    # Fernet key protecting captured session material (ScanAuthSession.headers/
    # .cookies) at rest — no default on purpose, this must be explicitly
    # configured. Generate with: python -c "from cryptography.fernet import
    # Fernet; print(Fernet.generate_key().decode())"
    credential_encryption_key: str

    ollama_base_url: str = "http://ollama:11434"
    llm_primary_provider: str = "ollama"
    llm_primary_model: str = "llama3.2:3b"
    ollama_model: str = "llama3.2:3b"
    ollama_qwen_model: str = "llama3.2:3b"
    ollama_cloudcode_model: str = "llama3.2:3b"
    llm_evaluation_model: str = "llama3.2:3b"
    agent_orchestrator_enabled: bool = True
    llm_reasoning_enabled: bool = True
    llm_operator_enabled: bool = True
    enforce_scan_authorization_for_public_targets: bool = True
    llm_risk_enabled: bool = False
    llm_risk_provider: str = "ollama"
    llm_risk_ollama_model: str = "llama3.2:3b"
    llm_risk_strategy_profile: str = "balanced"
    llm_risk_strategies: str = "prompt-injection,jailbreak,jailbreak:composite"
    llm_risk_num_tests: int = 5
    llm_risk_timeout_seconds: int = 60
    llm_deterministic_seed: int = 424242
    ai_recommendations_use_ollama: bool = True
    ai_recommendations_timeout_seconds: int = 60
    # P21 finding adjudication is deterministic at the promotion gate.  The
    # LLM only proposes a verdict/action from a closed catalog and can be
    # disabled independently without disabling the evidence/wire lifecycle.
    finding_adjudication_enabled: bool = True
    finding_adjudication_use_ollama: bool = True
    finding_adjudication_timeout_seconds: int = 60
    # Porta de decisão (decision_port) — Fase 3 do plano de candidates.
    # "jev" = JEV decide acima do limiar (cai no rule abaixo/indisponível);
    # "rule" = determinístico puro (default seguro para dev/offline).
    jev_decision_backend: str = "jev"
    jev_decision_threshold: float = 0.6
    # Limiares por question_id (calibrados ao vivo no Skill Factory, scan #7):
    # Choice sobre muitas opções (24 famílias) nunca concentra P>0.6 — limiar
    # de pluralidade calibrada; score binário de qualidade fica no global.
    jev_decision_thresholds: dict = {
        "h1_family": 0.35,
        "h1_quality": 0.5,
    }
    jev_shadow_mode: bool = False
    finding_adjudication_shadow_mode: bool = True
    frontend_origin: str = "http://localhost:5173"
    frontend_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174"
    frontend_origin_regex: str | None = None

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_sender_email: str = ""
    smtp_sender_name: str = "ScriptKidd.o"
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False

    # ── Kali runner (centralized tool executor) ────────────────────────────
    # SINGLE source of truth for offensive tools. All workers dispatch HTTP
    # jobs to this sidecar; backend/worker images carry NO tools themselves.
    use_kali_executor: bool = True
    kali_runner_url: str = "http://kali_runner:8088"
    kali_executor_tools: str = ""  # legacy canary list; ignored when use_kali_executor=true
    mcp_server_url: str = "http://mcp_server:3000"
    mcp_internal_token: str = "scriptkiddo-mcp-internal"
    mcp_rag_enabled: bool = True
    mcp_execute_tools_via_mcp: bool = True
    # Despacho async via MCP (submit+poll no worker): evita o congelamento de
    # nó do grafo em ferramentas lentas (sync segurava HTTP por até 15 min —
    # diagnóstico via faulthandler, scan 1/www.example.com 2026-11-05).
    mcp_async_dispatch: bool = True
    mcp_default_top_k: int = 5
    mcp_request_timeout_seconds: int = 1800
    offensive_operator_enabled: bool = True
    offensive_operator_phase_queue_enabled: bool = True
    offensive_operator_phase_task_budget: int = 4
    # Engine de decisão do scan: "exploration" é o único motor de scans web —
    # o pipeline faseado P01–P22 foi removido. O valor "operator" só sobrevive
    # para o fluxo BAS interno (execution_plan=internal_then_external), que
    # roda por work items do agente, não por fases P.
    scan_engine: str = "exploration"
    scan_parallelize_default: bool = True
    scan_parallel_target_batch_size: int = 1024
    scan_explicit_inventory_batch_size: int = 10
    scan_parallel_wait_seconds: int = 60
    scan_work_queue_enabled: bool = True
    scan_work_queue_dispatch_limit: int = 300
    scan_work_queue_lease_seconds: int = 1800
    # Exploration Layer (grafo de exploração estilo ARTEX): planner event-driven
    # que emite intents a partir de goals/facts. Desligado por padrão — quando
    # False, o materializador determinístico de cobertura ainda roda no tick.
    exploration_planner_enabled: bool = False
    exploration_planner_max_intents_per_round: int = 4
    exploration_planner_model: str = "qwen2.5:7b-instruct"
    # Budget de execução do exploration layer (ARTEX "exhausted"): um intent
    # nunca pode segurar o tick por mais que isto — sem o cap, 1 validator lento
    # (dalfox contra alvo externo lento) × N superfícies × max_wait padrão de
    # 1200s travava o tick por dezenas de minutos e bloqueava o planner loop.
    exploration_kali_max_wait_seconds: int = 240
    exploration_intent_budget_seconds: int = 600
    # Capacidade do loop: quantos intents a fronteira drena por tick e com
    # quanta concorrência. A execução é I/O-bound (HTTP poll ao kali-runner,
    # que já tem lanes fast/slow próprias) — dreno serial de 2 intents/tick
    # era o gargalo de throughput do grafo.
    exploration_drain_limit: int = 6
    exploration_parallel_executions: int = 3
    # Toolset com visão de RAG: o situational do planner passa a carregar, por
    # ferramenta, as famílias que ela serve, técnicas rankeadas H1, sinal de
    # prova e o histórico de provas da plataforma — conhecimento, não contrato.
    exploration_tool_rag_enabled: bool = True
    # Capacidade por classe de recurso — alinhadas com KALI_MAX_PARALLEL=100.
    # cap_light=60: httpx/whatweb/subfinder — leves, I/O-bound, escalam bem.
    # cap_medium=40: nuclei/ffuf/dalfox — CPU+net moderado.
    # cap_heavy=24: nmap/wapiti/sqlmap — CPU pesado; 24 = ~4 ondas para 50 targets.
    # cap_oob=8:   interactsh — callbacks externos, limitado por upstream.
    # Reduzidos p/ varredura EDUCADA: caps antigos (60/40/24) somavam ~132 tools
    # concorrentes → saturavam o link do operador (internet caía) e geravam os
    # próprios timeouts. Alinhados ao KALI_MAX_PARALLEL=10 (chokepoint real).
    scan_work_queue_cap_light: int = 16
    scan_work_queue_cap_medium: int = 8
    scan_work_queue_cap_heavy: int = 4
    scan_work_queue_cap_oob: int = 3

    # Vulnerability testing catalog exposed by docker-compose. The list uses
    # the markdown filename slugs from skills/vulnerability_testing/*.md.
    vulnerability_catalog_enabled: bool = True
    vulnerability_catalog_dir: str = "/app/skills/vulnerability_testing"
    vulnerability_catalog_skills: str = ""

    # Blocks "full" scans when the latest tool_health_snapshot shows required
    # tools missing_profile/missing_binary. Fail-open when no snapshot exists yet
    # (see refresh_tool_health_snapshot beat task, which keeps the snapshot fresh).
    enforce_tool_health_precheck: bool = True

    # Pentest automation infrastructure. Services are declared in docker-compose
    # and may be disabled by env in lightweight/dev runs.
    evidence_storage_path: str = "/evidence"
    browser_runner_url: str = "http://browser_runner:9222"
    enable_browser_capture: bool = True
    browser_capture_har: bool = True
    browser_capture_screenshots: bool = True
    browser_max_duration_seconds: int = 180
    enable_artifact_replay: bool = True
    enable_oob_validation: bool = False
    enable_browser_request_harvester: bool = True


settings = Settings()
