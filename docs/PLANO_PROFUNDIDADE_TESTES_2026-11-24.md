# Plano de Melhoria de Profundidade e Qualidade de Teste

**Data**: 2026-11-24
**Base empírica**: scans #16 e #17 (21 alvos `*.anac.gov.br`, aggressive, external_only, exploit autorizado), análise comparativa do Rook (pdparchitect/noodle `Incubator/Rook`), incidentes reais do dia (FP de WAF F5, parser tcpwrapped, gate de superfície HTTP, lock contention).
**Objetivo**: elevar o teste ao padrão de um especialista em pentest — cobertura garantida E sagacidade de perseguição — tornando a plataforma "o melhor dos dois mundos": seguir o plano **e** o cheiro.

---

## 1. Diagnóstico — o que os dados mostram

### 1.1 Comparativo #16 → #17

| Métrica | #16 | #17 | Leitura |
|---|---|---|---|
| Score geral (scan_quality) | 60.0 | 57.4 | estável (ruído de fases parciais) |
| Findings totais | 70 | 113 | +61% de superfície observada |
| Findings com evidência | 70/70 | 113/113 | 100% em ambos |
| Findings com reprodução | 0 | 33 | salto de qualidade |
| **Confirmed (verificados)** | **0** | **7** | o circuito de verificação passou a fechar |
| Refuted (FP suprimido) | 9 | 10 | FP control funcionando |
| Candidate | 61 | 92 | backlog de verificação cresceu |
| Skills executadas (de 36 aplicáveis) | 10 | 11 | gargalo NÃO é cobertura de fase, é atribuição + superfície |
| Fases healthy/partial | — | 11/8 | 8 fases parciais |

### 1.2 Gargalos reais identificados (por evidência, não suposição)

1. **Atribuição quebrada de família**: `nosql-probe` completou 7×, `prototype-pollution-probe` e `websocket-probe` completaram — mas `skill.family.nosql_injection`, `prototype_pollution` e `websocket` constam como *missing*. Os pós-processadores não gravam `skill_context` nos findings nem registram execução da família. Resultado: o quality gate acusa gaps falsos e o aprendizado não credita o que funcionou.
2. **Probes gated por estado vazio**: `type-juggling`, `user-enum`, `smuggling` ficaram `pending` porque `discovered_parameterized_requests`/`discovered_urls` vieram vazios — o WAF/rate-limit da borda ANAC estrangulou o crawl a montante. Sem superfície descoberta, as famílias dependentes não exercitam NADA (nem o passivo).
3. **Zero identidades autenticadas**: `identities=0`, `valid_sessions=0` → `bola-bfla` pending ×7, IDOR/BFLA intocáveis. Toda a classe Broken Access Control autenticada está cega sem credenciais de teste.
4. **Pipeline segue o plano, não o cheiro**: o caso tcpwrapped provou — 7 hosts com porta 2000 aberta no MESMO IP de borda (177.15.70.178) e nenhum raciocínio correlacionou "borda compartilhada → provável serviço de voz/SCCP → probe específico". Só corrigimos porque o usuário apontou.
5. **Infraestrutura derruba qualidade**: `state_data` JSONB de ~665 KB reescrito por update com 14 workers → lock timeouts/deadlocks que comeram pós-processamentos (poc_outcome perdido 3×). 185 itens `blocked`, 158 skipped por `dependency_gate_drained_at_finalization`.
6. **Egress intermitente** para a borda ANAC (WAF rate-limits o IP do scanner): 7 itens failed; retry precisa distinguir falha de rede de resultado.

---

## 2. Pilares de evolução

### Pilar 1 — Motor de Oportunidade ("seguir o plano E o cheiro")

Hoje: fases P01→P21 executam o plano; findings geram follow-ups apenas por regras pontuais (seed_param_fuzzing, nc_probe). Um especialista faz o oposto: cada observação gera hipóteses e a próxima ação é escolhida pelo *valor esperado da informação*.

**Design — `opportunity_engine.py` (novo serviço)**:
- **Smell rules declarativas**: padrão sobre finding (regex em título/evidência/details) → ação (profile de follow-up, alvo derivado, fase). Exemplos:
  - `tcpwrapped` → nc-probe (já existe — generalizar)
  - porta 5060/SIP → `sip-options` probe (sipvicious/swmap)
  - mesmo IP de borda em N hosts → nota de cluster + prioriza fingerprint da borda
  - `RedirectLocation` em header → open_redirect probe naquele endpoint
  - stack ASP.NET (`AspxAutoDetectCookieSupport`) → probes de viewstate, padding oracle, Telerik
  - cert mismatch → subdomain_takeover verification
- **Execução**: pós-processador por fase (fila reporting) que lê findings novos e emite work items fora do grafo fixo de fases — a fase deixa de ser o limite do que pode ser tentado.
- **Guarda-chuva**: mesmas regras de scope guard, dedup de fila e applicability gate (com isenções conscientes, vide fix RAW_TCP_PROBE_TOOLS).

### Pilar 2 — Raciocínio semântico de contexto

Um especialista lê o *significado* da superfície, não só sua presença.

1. **Mapa serviço→probe** (`service_probe_map`): porta/serviço detectado → probes passivos específicos (SIP OPTIONS, SCCP, Redis INFO, Mongo handshake, banner grab com payload mínimo por protocolo). tcpwrapped vira *prompt de investigação*, não fim de linha.
2. **Clustering de borda**: agrupar hosts por IP/ASN/cert SAN; um achado na borda vale para o cluster; uma sonda por cluster, não por host (economiza egress sob rate-limit).
3. **Semântica de JS/SPA**: linkfinder já extrai endpoints; evoluir para extrair *chamadas autenticadas*, nomes de papéis (admin/operador) e vazar para `discovered_parameterized_requests` mesmo quando o crawler falha — destrava os probes gated do item 1.2.2.
4. **WAF-aware execution**: detectado WAF/rate-limit → reduzir concorrência, trocar UA/Origin, espaçar retries, e registrar "coverage sob WAF" no quality gate (hoje o gate não distingue "não testado" de "testado e bloqueado").

### Pilar 3 — Custo marginal de adaptação ≈ zero

Hoje uma técnica nova exige: skill .md + probe .py + profile yaml + wiring em tasks.py + testes. Objetivo: **editar markdown virar execução**.

1. **Family-doc-driven probes**: as seções `manual_next_steps` / técnicas das `skills/families/*.md` passam a ser *parseadas* em work items candidatos (comando templated + expectativa) quando a família é aplicável mas nenhuma tool a cobriu. Documentação vira execução.
2. **H1 learning → smell rules**: o pipeline HackerOne já alimenta famílias; estender para gerar *smell rules* candidatas (padrão → probe) com revisão humana.
3. **LLM draft em shadow**: para findings `candidate` sem validator, um drafter LLM propõe o próximo comando read-only (como o Rook faz com o lead operator); executa em shadow, registra concordância com o caminho determinístico, e só promove a ativo após taxa de acerto calibrada (mesmo padrão do JEV shadow). Sagacidade do agentic com o piso do determinístico.

### Pilar 4 — Profundidade de especialista

1. **Multi-identidade**: suporte a N identidades por escopo (já existe parcial); seeding automático de segunda conta de teste quando a aplicação permite registro; sem 2 identidades, BOLA/BFLA/IDOR ficam em `blocked` com ação clara para o operador (hoje ficam pending silenciosos).
2. **Evidence bar por família endurecido**: request/response pair obrigatório para confirmed (hoje 33/113 têm reprodução; meta ≥80% dos candidates resolvidos — confirmed ou refuted).
3. **Attack chains tipadas**: adotar o modelo do Rook — arestas com relação (`unlocks`, `pivoted-to`, `exfiltrated-from`) — sobre o `persist_attack_paths` existente.
4. **Integridade referencial na escrita** (lição Rook): finding que cita evidência inexistente é recusado na criação, não detectado depois.
5. **Depth requirements**: hoje 2/9 unmet com blocking em `p10_injection_request_response_controls` — toda família de injeção precisa de par de controle (payload inócuo vs ativo) antes de qualquer confirmed.

### Pilar 5 — Qualidade, FP e infraestrutura

1. **FP control** (entregue hoje): WAF block page com 200 (11 assinaturas + canário) e tcpwrapped→sonda RAW. Estender: soft-404 por similaridade em todas as tools de content discovery.
2. **state_data sharding**: quebrar o JSONB de 665 KB em chaves por domínio (recon_state, surface_state, quality_state) gravadas por quem as produz — elimina a hot row e os deadlocks que comem pós-processamento.
3. **Falha de rede ≠ resultado**: retry com backoff + classificação `infrastructure_failure` já existe no quality; estender ao dispatch (requeue automático 1× para LockNotAvailable/timeouts de egress).
4. **Atribuição de família em pós-processadores**: todo probe/processor grava `skill_context.skill_ids` nos findings e marca a família como executada no quality gate — corrige o falso gap de 25 famílias.

---

## 3. Roadmap

| # | Entrega | Arquivos-alvo | Métrica de sucesso |
|---|---------|--------------|--------------------|
| M1 | Motor de Oportunidade v1 (smell rules declarativas + emissor de follow-ups) | `services/opportunity_engine.py`, wiring pós-fase em `workers/tasks.py` | finding tcpwrapped/SIP/redirect gera follow-up sem intervenção |
| M2 | Correção de atribuição de família nos pós-processadores | `services/*_probe.py`, `scan_quality.py` | skills executed reflete o que rodou (meta: 36/36 aplicáveis ou gap justificado) |
| M3 | Family-doc-driven probes (markdown → work item) | `services/family_probe_compiler.py`, `skills/families/*.md` | técnica nova entra em campo editando 1 arquivo .md |
| M4 | Clustering de borda + mapa serviço→probe | `services/edge_clustering.py`, `service_probe_map` | 1 sonda por cluster; tcpwrapped sempre vira investigação |
| M5 | Multi-identidade e destrave de BOLA/BFLA/IDOR | `identity_service`, gates em `scan_work_queue.py` | bola-bfla sai de pending: executado ou blocked com ação explícita |
| M6 | state_data sharding + retry de infra | `scan_jobs` state accessors | zero LockNotAvailable em scan de 20+ alvos |
| M7 | LLM drafter shadow para candidates sem validator | `services/opportunity_drafter.py` (JEV pattern) | concordância shadow ≥85% antes de ativar |
| M8 | Attack chains tipadas + integridade referencial na escrita | `persist_attack_paths`, `findings_extractor` | grafo com relações; finding sem evidência recusado |

## 4. O que já foi entregue hoje (base do plano)

- Unificação: 46 famílias canônicas `skill.family.*`, `skills/families/*.md` (34 enriquecidas), contratos/bindings derivados do registry.
- FP WAF: `waf_block_detector.py` + revalidação pós-P04/P05 + 8 testes + seção em `fuzzing.md`.
- tcpwrapped: parser corrigido (bug `\s+` engolia portas), classificação inconclusiva, sonda RAW automática (`nc-probe`), gate `no_http_surface` isentado para RAW, 12 testes, seção em `recon.md` — **7/7 portas confirmadas ao vivo** no scan #17.
- Scan #17: 0→7 confirmed, 0→33 com reprodução, 10 FP suprimidos.

### Status do roadmap (atualizado nesta sessão)

| # | Status | Evidência |
|---|--------|-----------|
| M1 | ✅ entregue | `opportunity_engine.py` + wiring em `findings_extractor.persist_findings_from_work_item`; 10 testes; scan #17 dedupou 100% dos follow-ups (sondas T1 já cobriam) |
| M2 | ✅ entregue | `PROCESSOR_FAMILY_ATTRIBUTION` + `_skill_processor_attribution` em `scan_quality.py` + conector `vuln_family→skill_context` no persist; scan #17: 11→15 skills executadas, missing 25→21; api-probe credita as 2 famílias que exercita (mass_assignment + excessive_data_exposure) |
| M3 | ✅ parcial (regras de pack) | `smell_rules` no contrato do family pack (builtin + coluna `family_skill_packs.smell_rules`, migração 0047); `_pack_smell_rules()` valida tool contra `TOOL_TO_PROFILE`; packs sqli/ssrf com regras ativas ao vivo. Falta: compilador de seções técnicas do .md → work item completo |
| M4 | ✅ lite | `_cluster_ip_map` deduplica sondas host_port por IP de borda resolvido (caso real: 7 hosts → 177.15.70.178) |
| Feedback loop | ✅ entregue | outcome PoC de item com `_meta.opportunity.rule_id` retroalimenta `record_outcome(dimension="opportunity_rule")` — a precisão de cada regra (incl. as aprendidas) passa a ser medida |
| M5 | ✅ entregue | `block_processor_checkpoint` + `resolve_stale_pending_processor_checkpoints` (execution_context_service) chamados pelo quality gate: pending nunca é terminal — bola-bfla & cia. viram blocked com razão + ação explícita, expostos em `test_depth.processor_blocked` |
| M6 | ✅ entregue | `scan_state.py`: `run_with_lock_retry` + `patch_scan_state_with_retry` + **shards físicos** (`scan_state_shards`, migração 0048): o ledger de postprocessors e os done markers vivem em uma linha por chave (`put_postprocessor_status`/`get_postprocessor_ledger` — shard sobrepõe legado do state_data, sem backfill); TODOS os writers/readers migrados (`_set/_finish_scan_postprocessor_status`, `_schedule`, `_reconcile_from_logs`, `_reconcile_orphaned`, `_scan_postprocessors_pending`, routes_identities) — flip de status não toca mais a hot row scan_jobs |
| M7 | ✅ entregue | `opportunity_drafter.py`: shadow (rascunho via decision_port, nunca age) + concordância em `jev_question_calibration` + **ativação calibrada** (`seed_drafted_work_items`): com concordância ≥0.85 e ≥20 amostras, drafts executáveis viram work items P09 com `rule_id=draft:<id>` — outcome PoC continua medindo a precisão |
| M8 | ✅ entregue | arestas tipadas (`enables/escalates_to/pivots_to/leads_to/achieves_impact/corroborates`) em todo attack path + integridade referencial na escrita: `build_attack_paths` roda com `enforce_evidence_integrity=True` — passo "confirmed" sem evidência é rebaixado e marcado (`integrity_demoted`) |
