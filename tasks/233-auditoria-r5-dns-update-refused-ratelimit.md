# 233 — Auditoria R5 (dns): rate-limit em `logUpdateRefused` para `DNS UPDATE` sem TSIG

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/respond.go`
  - `internal/server/update_test.go`

## Contexto

Achado da Rodada 5 de auditoria pós-F7 (`D-0052`) sobre `v0.3.4` (`9198946`):

- **[MÉDIO — 5C #2] `logUpdateRefused` sem rate-limit (`internal/server/respond.go:316-320, 719-739`):**
  Pacotes `DNS UPDATE` recebidos por UDP ou TCP **sem TSIG** entram em `respondUpdate`, não passam por `logTSIGFailure` (protegido pelo token-bucket `tsigFailLog`) e chamam diretamente `logUpdateRefused(...)` sem qualquer limitação de taxa. Uma rajada não autenticada de pacotes UDP forjados de `DNS UPDATE` pode saturar a fila de `4096` eventos de `service.log`, causando descarte de logs legítimos de segurança e operação.

## O que fazer

1. Adicionar um token-bucket dedicado `updateRefusedLog` (reaproveitando o tipo `logTokenBucket` já existente em `internal/server/respond.go`, com `burst = 64` e `rate = 16/s` — mesmo padrão de `tsigFailLog`, inicializado via `newLogTokenBucket` ou no `NewResponder`) e aplicá-lo em `logUpdateRefused`.
2. Garantir que cenários normais e de teste (incluindo todos os eventos de `TestTSIGAndUpdateSecurityLogging`) continuem registrando integralmente dentro do burst inicial (`64`), enquanto rajadas sustentadas acima do burst sejam contidas sem bloquear o caminho quente nem saturar `service.log`.
3. Adicionar teste dedicado em `internal/server/update_test.go` comprovando que uma rajada de > 200 pacotes `DNS UPDATE` sem TSIG (UDP e/ou TCP) limita os eventos emitidos em `log.TypeSecurity` ao teto do burst (`<= 64`), preservando o registro dos primeiros eventos e voltando a registrar após reposição do balde.

## Critérios de aceite

- `go test -race ./internal/server/...` passando integralmente (incluindo `TestTSIGAndUpdateSecurityLogging` e o novo teste de rajada).
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
