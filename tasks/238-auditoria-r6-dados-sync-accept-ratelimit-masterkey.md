# 238 — Auditoria R6 (dados): rate-limit em `acceptLoop`, guarda `RemoteAddr`, `authFailures` completo e `clear()` em `masterkey`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/peer.go`
  - `internal/sync/sync_test.go`
  - `internal/store/masterkey.go`
  - `internal/store/masterkey_test.go`

## Contexto

Achados da Rodada 6 de auditoria pós-F7 (`D-0052`) sobre `v0.3.5` (`1a61bff`):

1. **[MÉDIO — 6C #2 / 6A Low #1] `acceptLoop` em `internal/sync/engine.go:906-914` emite `e.logWarn` sem rate-limit ao atingir o limite de 64 handshakes simultâneos:**
   Um atacante não autenticado mantendo 64 conexões TCP abertas na porta `sync.listen` faz cada conexão adicional emitir 1 `LevelWarn` em `service.log` sem qualquer rate-limit, podendo inundar a fila geral e rotacionar arquivos `service-*.log` (expulsando registros de `TypeSecurity`).
2. **[BAIXO — 6A Low #2 / 6C Low #3] `RemoteAddr().String()` sem guarda `nil` em `internal/sync/engine.go:910`, `peer.go:1139` e `peer.go:1157`.**
3. **[BAIXO — 6C Low #6] Erros de `readFrameMax` em `peer.go:1110-1125` distintos de `errFrameTooLarge` (ex.: `errFrameEmpty`, `errFrameNotUTF8`) não incrementam `e.authFailures`.**
4. **[BAIXO — 6C Low #4] Higiene de memória (`clear()`) em `internal/store/masterkey.go:41-63, 152-160` para buffers temporários de chave/hex.**

## O que fazer

1. **Rate-limit em `acceptLoop` (`internal/sync/engine.go`):**
   - Adicionar helper `e.logPreAuthWarn(msg string, fields ...ulog.Field)` (ou aplicar `e.preAuthLog.allow(e.now())`) ao aviso `"sync listener handshake limit reached; rejecting connection"` em `acceptLoop` (`engine.go:906-914`), compartilhando o bucket `e.preAuthLog` (`burst = 64`, `rate = 16/s`).
   - Adicionar teste em `internal/sync/sync_test.go` usando **literais explícitos `64` e `16`** (NUNCA constantes de produção!) comprovando que, com os 64 slots de handshake ocupados, uma rajada > 150 conexões TCP adicionais é rejeitada imediatamente e emite no máximo `64` avisos `LevelWarn` no logger (e `+16` após avanço de `+1s` no relógio).
2. **Guarda `nil` em `RemoteAddr()` (`internal/sync/engine.go`, `internal/sync/peer.go`):**
   - Criar helper `remoteAddrString(c net.Conn) string` retornando `""` se `c == nil || c.RemoteAddr() == nil` e usá-lo em `engine.go:910` e `peer.go:1115,1139,1157`.
3. **Contabilização completa de `e.authFailures` (`internal/sync/peer.go`):**
   - Em `peer.go:1110-1125`, incrementar `e.authFailures.Add(1)` também em erros de framing inválidos no passo pré-auth (ex.: `errFrameEmpty`, `errFrameNotUTF8`, além de `errFrameTooLarge`), sem duplicar contagem em EOF limpo se aplicável — ou para qualquer erro de `readFrameMax` na fase `msgAuth` antes de `verifyAuth`. Cobrir em teste em `internal/sync/sync_test.go`.
4. **Higiene de memória em `internal/store/masterkey.go`:**
   - Garantir `defer clear(...)` nos buffers temporários de bytes da chave/hex em `masterkey.go` (`deriveSecretsKey`, `loadMasterKey`, `writeMasterKey`, etc.) onde seguro (sem limpar a slice retornada ao chamador antes do retorno!). Conferir que `go test -race ./internal/store/...` continua 100% verde.

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/... ./internal/store/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
