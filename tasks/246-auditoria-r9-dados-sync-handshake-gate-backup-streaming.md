# 246 — Auditoria R9 (dados): `handshakeGate` por origem em `sync.listen`, streaming gzip + teto `128 MiB` em `backup`, e polimentos `sync`/`store`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/types.go`
  - `internal/sync/sync_test.go`
  - `internal/backup/format.go`
  - `internal/backup/format_test.go`
  - `internal/backup/s3.go`
  - `internal/store/migrate.go`

## Contexto

Achados Médios + Baixos da Rodada 9 (`D-0052`) sobre `v0.3.7` (`23a35e3`):

1. **[MÉDIO — 9C M2] `sync.listen` sem cota por origem no semáforo de handshakes (`internal/sync/engine.go:895-926`, `types.go:124`):**
   Um único IP abrindo 64 conexões TCP silenciosas por 10 s satura todos os 64 slots globais de `sem` e impede novos handshakes de todos os peers legítimos.
2. **[MÉDIO — 9C M3] Pico de RAM 3–4× e teto `512 MiB` em `internal/backup/format.go` (`44-45, 295-314, 332-392, 409-475`):**
   `sealBackup` e `decodeBackupBytes` materializam o payload descomprimido `plain` inteiro em memória além de `chunks`, `gzBuf`/`compressed` e `out`/`data`, e `defaultMaxFileSize`/`defaultMaxDecompressedSize` estão em `512 MiB` (2× a RAM de 256 MB).
3. **[BAIXO — 9C B5] `readBackupHeader` (`internal/backup/format.go:533-551`) sem `f.Stat().Mode().IsRegular()` pós-abertura.**
4. **[BAIXO — 9A Low #1] `copyDatabase` (`internal/store/migrate.go:167-169`) não remove `tmp` se `syncFile` falhar.**
5. **[BAIXO — 9C B7 + rev-242 Low + 9A Low #4] `internal/sync/engine.go`:**
   - Chamar `pausePeerServedLocked(p)` incondicionalmente em `attachConn`.
   - Limitar a `20` endereços (`maxPeerAddresses = 20`) armazenados de `hello.Addresses` em `e.addrToPeer`.
   - Em `retryDeferredBatches` (`engine.go:1833-1837`), não apagar `WarningClockSkew` se o skew tiver sido detectado pelo relógio do peer (`checkClockSkew`) — ou só limpar quando não há skew ativo.

## O que fazer

1. **`handshakeGate` por origem + global em `sync.listen` (`internal/sync/engine.go`, `types.go`, `sync_test.go`):**
   - Substituir `sem := make(chan struct{}, maxHS)` por um `handshakeGate` thread-safe (padrão `dohGate`) impondo `defaultMaxConcurrentHandshakes = 64` globais e `defaultMaxHandshakesPerSource = 8` por rede de origem (`/32` IPv4 unmapped, `/56` IPv6 via `netip.Addr`), limpando a chave do mapa quando chegar a `0` e logando rejeições via `e.logPreAuthWarn`.
   - Escrever teste em `internal/sync/sync_test.go` com **literais explícitos `8` e `64`** comprovando que 1 único IP ocupando `8` slots de handshake tem a `9ª` conexão rejeitada imediatamente enquanto um segundo IP distinto (ou endereço diferente) consegue autenticar e sincronizar normalmente, e preservando o teto global `64` em `TestAcceptLoopHandshakeLimitWarnRateLimit`!
2. **Redução de pico de memória e teto `128 MiB` em `internal/backup/format.go` (`format_test.go`):**
   - Manter 100% compatível com o formato em disco `UDNSBAK\x00` v1 (`AES-256-GCM` + `gzip` + `AAD`), sem quebrar nenhum teste ou backup existente!
   - Em `sealBackup`: escrever `encodeChunks` **diretamente em streaming no `gzip.Writer`** (via `encodeChunksTo(w io.Writer, chunks [][]byte)`), eliminando completamente a cópia integral `plain` em RAM!
   - Em `decodeBackupBytes`: ler `decodeChunks` **diretamente em streaming do `gzip.NewReader`** envolvido por `limitedReader` (`maxBackupDecompressedSize + 1`, retornando `ErrPayloadTooLarge` se exceder e checando EOF/trailer gzip), eliminando completamente a cópia integral `plain` em RAM, e zerar/liberar `compressed = nil` após decodificar!
   - Alinhar `defaultMaxFileSize` e `defaultMaxDecompressedSize` para `128 << 20` (`128 MiB`, igual a `sync.maxSnapshotBytes`), atualizando comentários.
   - Em `readBackupHeader`, adicionar validação pós-abertura `f.Stat()` -> `info.Mode().IsRegular()` (igual a `readBackupFile`).
   - Adicionar testes em `internal/backup/format_test.go` cobrindo round-trip streaming, limite `maxBackupDecompressedSize` exato e excedido (`+1 byte` -> `ErrPayloadTooLarge`), e `readBackupHeader` rejeitando diretório/não-regular.
3. **Polimentos pontuais `store` e `sync`:**
   - `internal/store/migrate.go:167-169`: chamar `_ = s.dir.remove(tmp)` se `s.dir.syncFile(tmp)` retornar erro.
   - `internal/sync/engine.go`: chamar `e.pausePeerServedLocked(p)` incondicionalmente em `attachConn`; limitar `hello.Addresses` indexados em `e.addrToPeer` a `20` (com constante `maxPeerAddresses = 20`); em `retryDeferredBatches`, preservar `WarningClockSkew` se o último skew medido do peer exceder o limiar (ex.: rastrear `clockSkewed bool` ou só limpar quando `!p.clockSkewed`).

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/... ./internal/backup/... ./internal/store/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
