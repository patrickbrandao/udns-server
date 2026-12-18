---
id: "227"
status: em-andamento
responsavel: agy/dados-227
reservada-em: 2026-12-18
papel: dados
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/backup/restore.go
  - internal/backup/restore_test.go
  - internal/backup/format.go
  - internal/backup/format_test.go
  - internal/backup/s3.go
  - internal/backup/s3_test.go
  - internal/sync/engine.go
  - internal/sync/sync_test.go
  - internal/log/query.go
  - internal/log/query_debug_test.go
---

# Auditoria Pós-F7 (Rodada 4 — `dados`): fatiamento de `commitExistingZoneDiff`, endurecimentos backup/S3/sync e cancelamento em `ReadQueryLogContext`

## Contexto

Correções da Rodada 4 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.3` (`89fa33f`) pertencentes ao papel `dados`.

## O que fazer

1. **[Médio — 4B #1] Corrigir falha `store.ErrBatchSize` em `commitExistingZoneDiff` (`internal/backup/restore.go:728-796`):**
   - Hoje `commitExistingZoneDiff` agrupa todas as alterações de um mesmo `ownerName` (view padrão + até 32 views nomeadas) em um único `editGroup` indivisível. Quando o diff combinado de um `ownerName` excede `store.MaxBatchSize` (`1 MiB`), `liveStore.Commit` falha com `store.ErrBatchSize` deixando a restauração parcialmente aplicada.
   - Agrupar por `(view, ownerName)` (a exclusividade de `CNAME` vale por `(view, ownerName)`, nunca entre views distintas!).
   - Além disso, se um único grupo `(view, ownerName)` ainda exceder `maxRestoreBatchBytes` (ou `maxRestoreBatchItems`), fatiá-lo de forma segura: aplicar exclusões (`OpDelete`) primeiro em lotes que caibam em `maxRestoreBatchBytes`, e depois gravações (`OpPut`) em lotes que caibam em `maxRestoreBatchBytes` (garantindo que transições envolvendo `CNAME` removam os tipos conflitantes antes de gravar o novo tipo e nunca excedam `store.MaxBatchSize`).
   - Adicionar teste unitário em `internal/backup/restore_test.go` restaurando uma zona existente cujo mesmo `ownerName` possui 3+ RRsets grandes (ex.: 3 views × ~400 KiB `TXT`, excedendo `1 MiB` no mesmo `ownerName`, e também transição com `CNAME`) e provando que `RestoreZone` conclui sem `store.ErrBatchSize` e com estado exato!

2. **[Baixo — 4B #3 e 4C #5] Endurecimentos em `internal/backup/restore.go`:**
   - Em `RestoreNewGroup`: reavaliar `targetHasStoreData(targetAbs)` **após** adquirir `lockDirectory(targetAbs)` quando `!force`, eliminando a janela TOCTOU antes do lock.
   - Em `copyExistingFile`: ler `io.LimitReader(in, (1<<20)+1)` e retornar erro explícito caso exceda `1 MiB` (sem truncamento silencioso), com teste unitário.

3. **[Baixo — 4C #2 e rev-224 #1] Endurecimento de `decodeChunks` (`internal/backup/format.go:197-200`):**
   - Limitar a capacidade inicial de pré-alocação para `make([]store.SnapshotChunk, 0, min(count, 1024))` (crescendo naturalmente conforme os chunks são decodificados, eliminando a pré-alocação de ~168 MiB para um payload de 4 MiB).
   - Endurecer `TestDecodeChunksRejectsOversizedCountBeforeAllocation` em `format_test.go` verificando a mensagem `"exceeds remaining payload size"` para matar também a mutação `M9`.

4. **[Baixo — 4C #6c] Endurecimento de `ListObjectsV2` (`internal/backup/s3.go:228,240-248`):**
   - Ler até `(16<<20)+1` bytes detectando resposta XML truncada acima de `16 MiB` e aplicar teto de objetos acumulados (`maxS3ListObjects = 100_000`), com teste em `s3_test.go`.

5. **[Baixo — 4A B1 & B2] Limpeza de `incompatAddrs` em `internal/sync/engine.go:1215-1217, 1770-1778`:**
   - Em `refreshServerList`: ao remover um peer da lista do grupo, limpar também entradas de `e.incompatAddrs` mapeadas em `e.addrToPeer[addr] == removedID` (além de `p.addresses`), evitando aviso preso em `/status`.
   - Em `recordIncompatibleVersion`: nunca gravar `peerIDStr` arbitrário/vazio/próprio em `incompatAddrs` (usar apenas o endereço remoto real quando o `peerID` não é um peer válido da lista), com teste em `sync_test.go`.

6. **[Baixo — 4B #4] Cancelamento por contexto em `ReadQueryLogContext` (`internal/log/query.go`):**
   - Adicionar `ReadQueryLogContext(ctx context.Context, dir string, filter QueryFilter) (QueryPage, error)` verificando `ctx.Err()` nos laços de arquivos e linhas (mantendo `ReadQueryLog` chamando `ReadQueryLogContext(context.Background(), ...)`), com teste em `query_debug_test.go`.

## Critérios de aceite

- [ ] `commitExistingZoneDiff` agrupa por `(view, ownerName)` e fatia grupos grandes sem jamais falhar com `store.ErrBatchSize`, coberto por teste > 1 MiB.
- [ ] Todos os endurecimentos baixos (`RestoreNewGroup` TOCTOU/1 MiB, `decodeChunks` cap 1024 + assertiva, S3 truncamento/teto, `incompatAddrs` cleanup, `ReadQueryLogContext`) implementados e testados.
- [ ] Cobertura Linux `>= 90%` em `internal/sync`, `>= 70%` em `internal/backup` e `internal/log`, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
