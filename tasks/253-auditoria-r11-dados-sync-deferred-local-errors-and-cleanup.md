# 253 — Auditoria R11 (dados): erros locais em `retryDeferredBatches`, limpeza de `WarningClockSkew`, zeroing no sync e `LogDebugDNS`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/sync_test.go`
  - `internal/store/snapshot.go`
  - `internal/store/batch.go`
  - `internal/log/debug.go`
  - `internal/log/query_debug_test.go`

## Contexto

Achado Médio (`11A M-1`) + Baixos (`11A #3`, `11C B1`, `11B B-04`) da Rodada 11 (`D-0052`) sobre `v0.3.9` (`e57d687`):

1. **[MÉDIO — 11A M-1] `retryDeferredBatches` / `handleDeferredApplyError` (`internal/sync/engine.go:1914-2057`):**
   - `isTransientDeferredApplyError` omite `store.ErrCommitUnknown` (que `Store.commit` retorna para erros de `tx.Commit()` fora de `SQLITE_FULL`/`SQLITE_CONSTRAINT`).
   - O ramo `else` de `handleDeferredApplyError` (`engine.go:2044-2055`) classifica qualquer erro local de banco que não seja `*store.InvalidError` (ex.: `store.ErrCommitUnknown`, `store.ErrCorrupt`) como lote inválido do par: incrementa `e.invalidBatches`, chama `e.recordInvalidBatch` (emitindo falso aviso `WarningIncompatibleVersion`), remove o lote e fecha a conexão do par saudável — divergindo de `handleApplyError` em `internal/sync/peer.go:761-805`.
2. **[BAIXO — 11A #3] `retryDeferredBatches` (`internal/sync/engine.go:1960-1989`):**
   - Se outro par Y reenviar o mesmo `(origin, seq)` via `deferAheadBatch` enquanto `e.mu` está solto durante `applyDeferredBatch`, `e.deferred[key].peerID` é sobrescrito para Y e `Y.warnings[WarningClockSkew]` é ativado; ao concluir o retry e apagar `key`, apenas `d.peerID` (X) tem o aviso limpo.
3. **[BAIXO — 11C B1] `internal/store/snapshot.go` e `internal/store/batch.go`:**
   - Cópias `bytes.Clone(Private.Reveal())` criadas para serialização de snapshot/batch no sync não são zeradas com `clear(...)` após codificação JSON.
4. **[BAIXO — 11B B-04] `internal/log/debug.go`:**
   - Defesa em profundidade: aplicar `sanitizePlainText` nos textos de `Question`/`Answers`/`Authority`/`Additional` em `LogDebugDNS` caso algum registro TXT contenha acidentalmente token `udns_`, `Bearer` ou bloco PEM.

## O que fazer

1. **Corrigir `isTransientDeferredApplyError` e `handleDeferredApplyError` (`internal/sync/engine.go`, `sync_test.go`):**
   - Incluir `errors.Is(err, store.ErrCommitUnknown)` em `isTransientDeferredApplyError` (retendo o lote em `e.deferred`, sem incrementar `invalidBatches` nem desconectar o par).
   - Alinhar `retryDeferredBatches` + `handleDeferredApplyError` ao contrato de `peer.go:761-805`:
     - Somente erros atribuíveis ao par/protocolo (`store.ErrDuplicateServerID`, `store.ErrIdentity`, `store.ErrSequence`, `*store.InvalidError`) descartam o lote, incrementam `e.invalidBatches`, registram `recordDuplicateIdentity`/`recordInvalidBatch` e fecham a conexão do par.
     - Erros locais de banco não transitórios (ex.: `store.ErrCorrupt` ou outro erro local que não case com os acima): emitir `e.logWarn`, **NÃO** incrementar `invalidBatches`, **NÃO** chamar `recordInvalidBatch` (sem falso `WarningIncompatibleVersion`), **NÃO** fechar a conexão do par saudável (e reter em `e.deferred` ou interromper o loop sem perder dados nem culpar o par).
   - Em `retryDeferredBatches`, ao remover `cur, existed := e.deferred[key]`, limpar `WarningClockSkew` tanto para `d.peerID` quanto para `cur.peerID` (se diferente de `d.peerID` e sem mais lotes deferidos para aquele par e `!p.clockSkewed`).
   - Escrever testes dedicados em `internal/sync/sync_test.go` comprovando:
     1. `store.ErrCommitUnknown` retém o lote em `e.deferred`, mantém `invalidBatches == 0`, não gera `WarningIncompatibleVersion`, não fecha a conexão do par, e aplica o lote quando o erro cessa!
     2. `store.ErrCorrupt` (e erro local genérico != `*store.InvalidError`) não incrementa `invalidBatches`, não gera `WarningIncompatibleVersion` e não fecha a conexão do par!
     3. Sobrescrita de `e.deferred[key].peerID` por um segundo par Y durante o retry limpa `WarningClockSkew` também de Y!
2. **Zerar cópias temporárias de `Private.Reveal()` (`internal/store/snapshot.go`, `internal/store/batch.go`):**
   - Garantir `defer clear(...)` (ou loop limpando os slices `Private` dos itens temporários) após `json.Marshal` nos caminhos de serialização de snapshot/batch.
3. **Aplicar `sanitizePlainText` em `LogDebugDNS` (`internal/log/debug.go`, `query_debug_test.go`):**
   - Sanitizar os campos textuais de `Question`/`Answers`/`Authority`/`Additional` em `LogDebugDNS` e adicionar teste em `internal/log/query_debug_test.go` comprovando redação de token `udns_` em registro TXT de debug DNS.

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/... ./internal/store/... ./internal/log/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
