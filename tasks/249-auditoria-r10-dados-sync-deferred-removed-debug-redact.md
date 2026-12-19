# 249 — Auditoria R10 (dados): `retryDeferredBatches`, `isPeerRemoved` somente em `ErrNotFound` e redação de tokens `udns_` em debug

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/sync_test.go`
  - `internal/log/debug.go`
  - `internal/log/query_debug_test.go`

## Contexto

Achados Médios (`10A M-01`, `10A M-02`) + Baixo (`10B B-1`) da Rodada 10 (`D-0052`) sobre `v0.3.8` (`71d0912`):

1. **[MÉDIO — 10A M-01] `retryDeferredBatches` (`internal/sync/engine.go:1927-1961`) descarta lotes silenciosamente em qualquer erro != `ErrTooFarAhead`:**
   - Erros transitórios (`store.ErrFull`, `store.ErrIO`, `store.ErrWritesStopped`, `context.DeadlineExceeded`) fazem o lote sumir de `e.deferred` sem log nem retentativa, enquanto o peer já avançou `sentSeq`.
   - Erros definitivos/de segurança (`store.ErrDuplicateServerID`, `store.ErrIdentity`, `store.ErrSequence`, `*store.InvalidError`) não incrementam `invalidBatches`, não registram aviso/log e não fecham a conexão do peer defeituoso (como faz `handleApplyError` em `peer.go:761-795`).
2. **[MÉDIO — 10A M-02] `isPeerRemoved` (`internal/sync/engine.go:1560-1570`) trata qualquer erro de `store.Item` != `nil` como `ErrNotFound`:**
   - Se `store.Item` falhar por erro transitório (`store.ErrIO`, `context.DeadlineExceeded`, `context.Canceled`, `store.ErrClosed`), o código cai no ramo "removido" e marca `rec.removed = true` para um peer saudável, bloqueando suas reconexões até mudança de servidores ou reinício.
3. **[BAIXO — 10B B-1] `sanitizePlainText` (`internal/log/debug.go:194-198`):**
   - Endurecimento defensivo: mascarar tokens literais no formato `udns_<hex>_<hex>` caso enviados por engano em corpo de texto plano fora de rotas sensíveis com `debug` ativo.

## O que fazer

1. **Corrigir `retryDeferredBatches` (`internal/sync/engine.go`, `sync_test.go`):**
   - Ao tentar `e.store.Apply(ctx, d.batch)`:
     - `err == nil`: mantém fluxo de sucesso (aplica, `refreshAfterApply`, limpa aviso de clock skew se `!p.clockSkewed`).
     - `errors.Is(err, store.ErrTooFarAhead)`: mantém em `remaining` (comportamento atual).
     - Erros transitórios (`errors.Is(err, store.ErrFull)`, `errors.Is(err, store.ErrIO)`, `errors.Is(err, store.ErrWritesStopped)`, `errors.Is(err, context.DeadlineExceeded)`, `errors.Is(err, context.Canceled)`): **manter o lote em `remaining`** para nova tentativa no próximo ciclo (sem apagar `WarningClockSkew` se ainda houver lotes deferidos daquele peer), emitindo `e.logWarn` descritivo (sem segredos).
     - Erros definitivos/protocolo (`store.ErrDuplicateServerID`, `store.ErrIdentity`, `store.ErrSequence`, `*store.InvalidError`, etc.): descartar de `remaining`, incrementar `e.invalidBatches.Add(1)`, emitir log `Warn`/`Security` e aplicar tratamento equivalente a `handleApplyError` (ex.: `setDuplicateIdentityWarningLocked` para `ErrDuplicateServerID`, e fechar a conexão ativa do peer se `p.conn != nil`).
   - Escrever teste dedicado em `internal/sync/sync_test.go` cobrindo ambos os caminhos em `retryDeferredBatches`:
     1. Erro transitório (`store.ErrIO` / `store.ErrFull`) retém o lote em `e.deferred` e aplica com sucesso quando o erro cessa!
     2. Erro definitivo (`store.ErrDuplicateServerID` / `store.ErrSequence`) remove de `e.deferred`, incrementa `invalidBatches` e registra o aviso / fecha a conexão do peer!
2. **Corrigir `isPeerRemoved` (`internal/sync/engine.go`, `sync_test.go`):**
   - Em `isPeerRemoved`, verificar `if err != nil && !errors.Is(err, store.ErrNotFound)` retornando `false` (fail-safe: erro transitório de leitura NUNCA marca peer saudável como `removed = true` nem altera `rec.registered`/`rec.removed`).
   - Escrever teste dedicado em `internal/sync/sync_test.go` injetando erro transitório (`store.ErrIO` / `context.DeadlineExceeded`) em `store.Item` e comprovando que `isPeerRemoved` retorna `false` e mantém `p.removed == false` e `p.registered` intacto, enquanto `store.ErrNotFound` continua marcando peer removido quando aplicável!
3. **Mascarar tokens `udns_` em `sanitizePlainText` (`internal/log/debug.go`, `query_debug_test.go`):**
   - Adicionar regexp/substituição em `sanitizePlainText` mascarando tokens `udns_[0-9a-fA-F]{16}_[0-9a-fA-F]{64}` (ou `udns_[A-Za-z0-9_-]{8,}_[A-Za-z0-9_-]{16,}`) para `udns_[redacted]` (ou `[redacted]`), com teste em `internal/log/query_debug_test.go`.

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/... ./internal/log/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
