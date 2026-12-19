# 258 — Auditoria R12 (dados): zeroing de `Private` no sync/snapshot e `SameFile`/`Lstat` em `geoip`/`backup`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/store/snapshot.go`
  - `internal/store/batch.go`
  - `internal/sync/peer.go`
  - `internal/geoip/mmdb.go`
  - `internal/backup/format.go`
  - `internal/backup/format_test.go`

## Contexto

Achados Baixos (`12A A-2`, `12C B-1`, `12C B-2`) da Rodada 12 (`D-0052`) sobre `v0.3.10` (`dabe726`):

1. **`internal/store/snapshot.go` (`UnmarshalWireSnapshot`):**
   - Não executa `defer clearWireSnapshotPrivate(&wc)` em caminhos de erro nem limpa `wc.Batches` após cópia via `fromWireBatch` (ao fazer `defer clearWireSnapshotPrivate(&wc)`, clonar `wi.Private` / `wr.Private` com `bytes.Clone` ao construir `SnapshotChunk` para não zerar o `Private` retornado ao chamador!).
2. **`internal/store/batch.go` (`fromWireBatch`):**
   - Se uma mudança posterior falhar após clonar `b.Changes[i].Private`, zerar os slices `Private` já clonados em `b.Changes` antes de retornar erro.
3. **`internal/sync/peer.go:919-943`:**
   - Zerar `raw` (de `marshalWireBatch`) após `encodeWireFrame` (`defer clear(raw)`) e zerar `frame` em caso de erro de `c.enqueue` (sem zerar `frame` quando enfileirado com sucesso para o writer!).
4. **`internal/geoip/mmdb.go` (`Open`) e `internal/backup/format.go` (`readBackupFile`, `readBackupHeader`):**
   - Em `geoip.Open`: adicionar verificação `os.SameFile(preInfo, info)` após `os.Open` + `f.Stat()`.
   - Em `backup/format.go`: adicionar pré-checagem `os.Lstat(path)` -> `!pre.Mode().IsRegular()` antes de `openNoFollow(path)` em `readBackupFile` e `readBackupHeader` (para nunca bloquear em FIFO mantendo `O_NOFOLLOW` e `f.Stat().IsRegular()` + `os.SameFile`), com teste em `internal/backup/format_test.go` cobrindo FIFO/symlink sem travar.

## Critérios de aceite

- `go test -race -count=1 ./internal/store/... ./internal/sync/... ./internal/geoip/... ./internal/backup/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
