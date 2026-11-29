# Plano de Aprofundamento Ofensivo — 2026-11-27

Premissa: o scan #24 cobriu 100% da superfície (523/523 endpoints, zero dead
ends) — o problema não é cobertura, é **profundidade**: o pipeline mapeia,
sonda e cataloga, mas raramente **explora**. Um scanner enumera; um pentest
tem objetivo, encadeia passos e prova impacto. Este plano é sobre fechar essa
distância. Métricas e mapa não são itens de trabalho — são a **régua** que
vai mostrar o resultado.

## O que "raso" significa hoje (evidências do #24)

- Auth/IDOR "exercitados" **sem uma única sessão autenticada** (`scan_identities` vazia).
- Findings ficam em "candidate/inconclusive": 534 fios de validação, 3 vereditos.
- Testes são **single-request**: um payload, um status code, um template match.
  Ninguém registra conta, loga, coloca produto no carrinho e fecha compra por R$ 0.
- Exploração é por template (nuclei/dalfox): se não há template, não há teste —
  ninguém raciocina sobre a classe de vulnerabilidade naquele endpoint específico.
- JS analysis extrai `eval_sinks` e params, mas **ninguém encadeia source→sink**
  para construir um DOM XSS real.

---

## P0 — Profundidade ofensiva real

### 1. Operar autenticado o tempo inteiro
Não é "criar identidade" — é **viver na aplicação como usuário**:
registrar → logar → manter sessão (refresh, re-login em 401) → operar com 2+
usuários e roles distintos em paralelo.

- Por que falhou no #24: investigar o ciclo `multi_identity_tester` →
  `ScanIdentity` → sessão (o `_auth_context` do `business_logic_analyzer` ficou
  vazio — registro falhou? login falhou? ninguém gravou o motivo).
- JWT de verdade: extrair claims, testar `alg=none`, segredo fraco (brute force
  com wordlist), tampering de `role`/`email`, reuso pós-logout, `kid` injection.
- Toda fase P10–P16 roda em 3 contextos: anônimo, usuário A, usuário B (e admin
  quando obtido). A diferença de resposta entre contextos É o teste de authz.

**Prova:** mapa mostrando fluxos auth/IDOR "exercitados **com sessão válida**",
identidades A/B ativas e pelo menos um acesso cruzado demonstrado (A lê recurso de B).

### 2. Teste orientado a objetivo (win conditions por fluxo)
Cada fluxo de lógica deixa de ser "lista de checks" e vira **missão com condição
de vitória**, igual a um pentester:

| Fluxo | Win condition |
|---|---|
| Autenticação | login sem credencial válida (SQLi/NoSQLi bypass, default creds, token forjado) |
| Criação de usuário | conta com `role=admin` criada **e login efetuado com ela** |
| Recuperação de senha | resetar senha de conta alheia (token previsível, reuso, race, enum) |
| IDOR/BOLA | ler/modificar dado de outro usuário (cesta, pedido, PII) com prova do conteúdo |
| Pagamentos | fechar pedido pagando R$ 0 / quantidade negativa / cupom 99% / sem pagar |
| Upload | arquivo executável/webshell aceito, path traversal na gravação, XXE via documento |
| Admin | acessar `/administration` sem role e executar ação administrativa |

Cada win condition vira work item com `expected_signals` (o contrato já existe)
e só fecha com evidência do objetivo atingido — não com "status 200".

### 3. Exploração por classe, não por template
Para endpoints de alto risco, sair do nuclei e **construir o exploit**:

- **SQLi**: detecção → error-based → boolean-blind → time-based → **extração de
  dados** (linhas reais da tabela de usuários como prova). sqlmap com `--tamper`
  quando WAF bloqueia; segunda ordem quando o payload é armazenado.
- **NoSQLi / bypass de login**: payloads operador (`$ne`, `$gt`), type juggling
  (JSON body vs form), autenticação como admin sem senha.
- **SSTI**: detecção poliglota → identificação de engine → RCE ou leitura de arquivo.
- **XXE**: em upload/import de documentos; exfiltração via OOB (`generate_oob_payload`
  já existe) quando cego.
- **SSRF**: de "parâmetro suspeito" a callback confirmado + varredura de metadata
  interno (169.254.169.254, localhost, rede do compose).
- **Desserialização / prototype pollution**: conforme tech stack detectada em P07.
- **Race/TOCTOU**: rajadas paralelas (N requests simultâneos) em cupom, saldo,
  estoque, voto, reset — medindo quantas transações passaram vs. esperado.

**Prova:** cada classe com finding "candidate" tem ao menos uma tentativa de
exploração manual (não-template) registrada, com payload e resposta.

### 4. Máquina de estados da aplicação
O app não é uma lista de URLs — é um grafo de estados. Modelar os workflows
registro → login → cesta → checkout → pagamento → pedido → suporte, e testar as
**transições**: pular etapas, reordenar, repetir (replay), adulterar parâmetros
no meio do fluxo, abortar e retomar, concorrer duas sessões no mesmo recurso.
O `browser_runner` + `observed_requests` já capturam o tráfego real — falta
usar isso como *roteiro de ataque*, não só como inventário.

### 5. Cadeias de ataque com prova elo a elo (P20 de verdade)
Exemplo que o #24 tinha material para montar e não montou:
segredo em JS (`exposes_secret`) → credencial → login → sessão → IDOR na cesta
→ PII de outro usuário → **cadeia crítica**. Cada elo já existe como nó no
grafo do endpoint-map; o P20 deve correlacionar e emitir **finding composto**
com a evidência de cada hop, não achados isolados por severidade.

### 6. Client-side: encadear source → sink
O JS analysis já extrai `params` e `eval_sinks`. O passo que falta: cruzar
entrada controlada (query/hash/postMessage) com sink (`innerHTML`, `eval`,
`document.write`) e **construir o payload do DOM XSS** validado no browser
(headless), não só marcar "sink perigoso".

### 7. Prova de impacto como padrão de evidência
Todo finding high/critical só fecha com **impacto demonstrado**: amostra de
dados extraídos, screenshot do admin logado, pedido confirmado por R$ 0,
arquivo lido do servidor. O `evidence_gate` e a P21 já existem — endurecer o
contrato: sem prova de impacto, o finding não sai de "candidate".

---

## Como executar (estratégia)

- **Depth-first nas joias da coroa**: auth, pagamento e dados de usuário primeiro
  (o app já tem conceito de crown jewels); breadth-first só depois.
- **Loop adaptativo**: bloqueado por WAF → mutar vetor (encoding, fragmentação,
  content-type alternativo, tamper) antes de desistir; o JEV decide a próxima
  tentativa com base no bloqueio, não em retry idêntico.
- **Auto-validação adversarial**: toda "prova" passa por uma tentativa de
  refutação (reexecutar sem payload, em contexto anônimo, com dado de controle)
  antes de virar veredito — mata falso positivo na origem.
- **Proving ground**: Juice Shop como régua contínua — meta: resolver via
  exploit automatizado os desafios críticos que hoje ficam em "candidate"
  (login admin via SQLi, admin section, mass assignment → admin, negative order,
  DOM XSS, forged review, Payback/race).

## O resultado (a régua, não o trabalho)

O antigo "P3" deixa de ser plano e vira **consequência visível**:
- `/achados/mapa`: findings `✓ validado ≈ ligados`, fluxos exercitados com
  sessão, cadeias compostas aparecendo como findings multi-elo.
- Depth score por fluxo (descoberto → exercitado → explorado → provado) no
  cockpit e no relatório executivo: "quão fundo fomos", não "quantos achamos".
- Retest dirigido pelo mapa: reexecutar só o que mudou.

## Sequência

1. **(1) Sessão viva** — sem ela nada do resto é real. Inclui diagnosticar o
   #24 e o JWT depth.
2. **(2) Win conditions** nos 4 fluxos centrais do Juice Shop (login, registro,
   IDOR, checkout) — é onde a prova de impacto aparece mais rápido.
3. **(3) SQLi até extração** no login — exploit clássico, valida toda a
   infraestrutura de exploração por classe.
4. (4)–(7) em ondas, com a régua do mapa medindo cada entrega.
