# 241 — Estabilizar corrida de teste em `TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates` (`cmd/udns-server/sync_test.go`)

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `cmd/udns-server/sync.go` (se optar por sincronização/deduplicação leve)
  - `cmd/udns-server/sync_test.go`

## Contexto

Durante o `make check-full` de preparação da `v0.3.6` (`760e965`) — e também observado incidentalmente durante a tarefa `240` — o teste `TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates` falhou de forma intermitente em `cmd/udns-server/sync_test.go:1106`:

```
sync_test.go:1106: LookupTSIGKey after Commit touched SQLite: items=1 private=0
```

**Causa raiz:** `srv.db.Commit(...)` (`sync_test.go:1093`) atualiza o cache `tsigKeyLookup` de forma síncrona via `srv.onStoreChange` **e** também dispara de forma assíncrona o evento de `Store.Subscribe` na goroutine `lookup.watch()`. Ao zerar `counted.itemsCalls` logo após `Commit` (`sync_test.go:1100`) e chamar `lookup.LookupTSIGKey(betaName)` (`sync_test.go:1102`), a goroutine `watch()` pode acordar nesse exato instante para processar o evento do próprio `Commit` e chamar `Refresh()`, incrementando `counted.itemsCalls` de `0` para `1` sem que `LookupTSIGKey` tenha tocado no SQLite.

## O que fazer

1. Eliminar a corrida determinística em `TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates` (preservando integralmente as garantias testadas: (a) `LookupTSIGKey` faz `0` leituras no SQLite em qualquer cenário — incluindo após `Commit`; (b) `trackedDatabase.Commit` atualiza o snapshot de forma síncrona e imediata; (c) escrita direta em `st` atualiza o cache via `Store.Subscribe`).
   - Exemplos limpos de solução (escolher o mais simples e robusto):
     - No `tsigKeyLookup` (`sync.go`) ou no teste (`sync_test.go`), garantir sincronização determinística antes de zerar `counted` (por exemplo: contador/hook de conclusão de refresh no `watch`, ou em `tsigKeyLookup` registrar o `lastRefreshedVersion` / aguardar o refresh assíncrono do evento já enfileirado antes de zerar `counted`, ou verificar `itemsCalls` de `LookupTSIGKey` sem corrida com o `watch` do commit anterior).
     - Atenção: não usar `time.Sleep` arbitrário como "fix"! Deve ser 100% determinístico sob carga e `-race`.
2. Validar com `go test -race -count=50 -run TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates ./cmd/udns-server` (e `-count=1 ./cmd/udns-server/...`).

## Critérios de aceite

- `go test -race -count=50 -run TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates ./cmd/udns-server` passando 50/50 vezes.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
