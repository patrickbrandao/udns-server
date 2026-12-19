# 236 — Auditoria R5 (dados): rate-limit nos logs de segurança pré-autenticação de `sync.handshake`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/peer.go`
  - `internal/sync/sync_test.go`

## Contexto

Achado preventivo (Baixo #1 e Baixo #2) da revisão independente da tarefa `232` (`rev-232`):

1. Em `internal/sync/peer.go` (`handshake`, linhas ~1118, 1137, 1156), os logs de segurança emitidos para falhas pré-autenticação (`sync peer sent oversized pre-auth frame`, `sync auth handshake failed`, `sync peer authentication failed` / falha de `verifyAuth`) não possuem rate-limit. Um atacante sem `group_secret` abrindo conexões em rajada na porta `sync.listen` poderia encher a fila de eventos de segurança (`service.log`, capacidade `4096`), derrubando eventos legítimos.
2. Em `TestPreAuthMsgAuthFrameSizeCap` (`internal/sync/sync_test.go`), afirmar explicitamente que `maxAuthFrameSize == 4096` para impedir regressão silenciosa caso a constante seja aumentada.

## O que fazer

1. Adicionar um token-bucket dedicado e thread-safe em `Engine` (ex.: `preAuthLog`, `burst = 64`, `rate = 16/s`, usando `e.now()` / relógio do engine) e aplicá-lo antes de emitir `e.logSecurity(...)` para falhas pré-autenticação no `handshake` em `internal/sync/peer.go` (frame pré-auth gigante, falha de leitura/unmarshal de `msgAuth`, falha de `verifyAuth`).
2. Manter a contabilização de métricas (`e.authFailures.Add(1)`) e o encerramento imediato da conexão em 100% das tentativas (apenas o log de segurança é limitado em taxa).
3. Adicionar teste dedicado em `internal/sync/sync_test.go` comprovando que rajada > 200 tentativas pré-auth inválidas limita os eventos de segurança emitidos ao teto do burst (`<= 64`) e volta a registrar após avanço do relógio, sem afetar a contagem de `authFailures`.
4. Em `TestPreAuthMsgAuthFrameSizeCap`, afirmar explicitamente `maxAuthFrameSize == 4096`.

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
