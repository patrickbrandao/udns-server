---
id: "188"
status: em-andamento
responsavel: agy/api-188
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/014-logs-e-metricas.md
depende-de: ["187"]
arquivos:
  - internal/api/api.go
  - internal/api/logs.go
  - internal/api/router.go
  - internal/api/helpers_test.go
  - internal/api/logs_test.go
  - cmd/udns-server/api.go
  - cmd/udns-server/f4.go
  - cmd/udns-server/f4_test.go
---

# Desacoplar gravação de `access_log` e cachear switch `debug` no caminho quente da API

## Contexto

No `make check-full` de fechamento da F4 (`9b2784e`), `make load` (`zones500-1g-mixed`) detectou regressão real nas leituras da API (`api_read_ratio=93.08 > max 65.00`, `p50=4.37ms`, antes `<= 2ms`):
1. `internal/api/router.go:206` chama `a.recordAccess(ctx, r, status)` sincronamente dentro de `ServeHTTP` antes de concluir a resposta HTTP, fazendo um `INSERT INTO access_log` com `synchronous=FULL` (`fsync`) em cada `GET` e competindo pelo write-lock do SQLite com edições concorrentes.
2. `internal/api/logs.go:545` chama `a.Store.GetSwitch(ctx, store.SwitchDebug)` em toda requisição HTTP mesmo com o modo `debug` desligado.

## O que fazer

1. **Buffer assíncrono em lote para `access_log` em `internal/api/`:**
   - Adicionar `RecordAccessBatch(ctx context.Context, entries []store.AccessEntry) error` à interface `Database` em `internal/api/api.go` (e implementar em `failingStore` em `internal/api/helpers_test.go` e em `trackedDatabase` em `cmd/udns-server/`).
   - Substituir a escrita síncrona em `recordAccess` por enfileiramento não-bloqueante em fila limitada em memória (ex.: capacidade 4096 entradas) com **worker lazy auto-encerrável**:
     - O worker só sobe sob mutex quando entra o primeiro item na fila, agrupa em lotes (até 64 itens ou flush após ~25 ms) e grava via `a.Store.RecordAccessBatch(ctx, batch)`.
     - Quando a fila esvazia e passa um intervalo ocioso sem novos itens (ou ao ser drenada por `FlushAccess`), o worker encerra sozinho — **zero vazamento de goroutine** mesmo em testes que instanciam `&api.API{}` sem `Close()`.
     - Se a fila estiver cheia, descartar o item excedente com aviso logado (rate-limited ou debug) sem jamais bloquear ou falhar a resposta HTTP (`specs/014:32` — caminho próprio no banco, independente das filas de `internal/log`).
   - Expor `func (a *API) FlushAccess(ctx context.Context)` que drena sincronamente todos os itens pendentes (e espera qualquer lote em voo concluir ou respeitar `ctx.Done()`):
     - Chamar `a.FlushAccess(r)` no início de `listAccesses` (`GET /api/v1/accesses`), garantindo consistência read-your-own-writes imediata para a UI e para todos os clientes/testes HTTP.
     - Em `cmd/udns-server/api.go`, chamar `apiSrv.FlushAccess(stopCtx)` durante o desligamento do servidor HTTP (depois que o HTTP parar de aceitar requisições e **antes** de fechar o banco), preservando todos os registros recentes no `SIGTERM` (inclusive para `make retention` leak-scan).
2. **Cache leve do switch `debug` em `internal/api/`:**
   - Evitar `SELECT` SQLite em `a.Store.GetSwitch(ctx, store.SwitchDebug)` em toda requisição HTTP mantendo um cache curto (ex.: TTL 1 s + verificação de `Until` em tempo real) atualizado imediatamente em `setDebug` e exposto via `func (a *API) NotifySwitch(name store.SwitchName, st store.SwitchState)` chamado por `onSwitchChange` em `cmd/udns-server/f4.go`.
   - Garantir que ligar ou desligar `debug` pela API ou pelo soquete local (CLI) tenha efeito imediato na próxima requisição HTTP sem atraso de 1 s.
3. **Testes e comprovação de desempenho:**
   - Atualizar e adicionar testes `-race` em `internal/api/logs_test.go` e `cmd/udns-server/f4_test.go` cobrindo: lote assíncrono + `FlushAccess` em `GET /accesses`, fila cheia sem bloquear resposta HTTP, erro em `RecordAccessBatch` nunca falhando resposta HTTP, shutdown drenando `access_log` pendente antes do fechamento do banco, e cache/invalidação imediata de `debug` via `setDebug` e `NotifySwitch`.
   - Rodar `make load`, `make roles`, `make retention` e `make check` comprovando que `zones500-1g-mixed` e `zone49k-256m-mixed` passam com folga (`api_read_ratio` bem abaixo de `65.00`).

## Critérios de aceite

- [ ] `make load` passa 100% (`zones500-1g-mixed` com `api_read_ratio` bem abaixo de `65.00`).
- [ ] `make roles` e `make retention` passam 100% (0 vazamento, `access_log` íntegro).
- [ ] Zero vazamento de goroutines em testes que instanciam `&api.API{}`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
