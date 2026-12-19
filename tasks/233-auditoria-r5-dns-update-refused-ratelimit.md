# 233 — Auditoria R5 (dns): rate-limit em `logUpdateRefused` para `DNS UPDATE` sem TSIG (v2)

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

## Achados da revisão da tentativa 1 (`6cd4a9d`, revertida conforme `specs/002`)

1. **[MÉDIO — bloqueante] Mutante `updateRefusedLogRate: 16 -> 32` sobreviveu em `TestUpdateRefusedSecurityLogRateLimit` (`internal/server/update_test.go`):**
   O teste comparava os contadores contra as constantes de produção (`updateRefusedLogBurst`, `updateRefusedLogRate`) em vez dos valores literais esperados (`64` e `16`). Ao mutar `updateRefusedLogRate` de `16` para `32`, o teste continuou passando; ao mutar `updateRefusedLogBurst` de `64` para `128`, os passos 1–3 e os subtestes concorrente e zero-value passaram silenciosamente.
2. **[BAIXO #1] Acoplamento nominal no fallback zero-value de `logTokenBucket.allow` (`internal/server/respond.go`):**
   Usar constantes genéricas de default (ex.: `defaultSecurityLogBurst = 64`, `defaultSecurityLogRate = 16`) no fallback de `logTokenBucket.allow` em vez de referenciar `updateRefusedLogRate`/`updateRefusedLogBurst` dentro do helper compartilhado com `tsigFailLog`.
3. **[BAIXO #2] Leitura de `firstLevel`/`firstMsg` sem mutex em `countingSecurityLogger` (`internal/server/update_test.go`):**
   Proteger leituras sob `secLog.mu` (ex.: método `first()`) e verificar também campos básicos do evento preservado.
4. **[BAIXO #3] Separação entre recusas não autenticadas (`missing TSIG`) e recusas autenticadas:**
   Usar baldes separados (ex.: `updateRefusedLog` para recusas sem TSIG / não autenticadas e `authUpdateRefusedLog` para recusas com TSIG válido, ou separar o caminho sem TSIG) de modo que uma rajada UDP não autenticada (`missing TSIG`) **não** consiga suprimir logs de segurança de recusas autenticadas (`zone outside key scope`, `insufficient permission`, etc.) enquanto durar o flood!

## O que fazer (v2)

1. Aplicar rate-limit (`burst = 64`, `rate = 16/s`) em `logUpdateRefused`, mantendo balde separado para recusas não autenticadas (`missing TSIG`, ex. `reason == "missing TSIG"` ou método/parâmetro explícito) frente a recusas de clientes já autenticados por TSIG (ambos limitados a `64` burst / `16/s`, porém independentes — flood UDP não autenticado não suprime logs de chaves autenticadas).
2. Usar constantes genéricas (`defaultSecurityLogBurst = 64`, `defaultSecurityLogRate = 16`) no fallback zero-value de `logTokenBucket.allow` e manter `r.currentTime()` seguro para `r.now == nil`.
3. Em `TestUpdateRefusedSecurityLogRateLimit` (e também em `TestTSIGFailureSecurityLogRateLimit` no mesmo arquivo `update_test.go`, se ainda usar constantes de produção!), usar **literais explícitos `64` e `16`** nas expectativas (e enviar pacotes suficientes no passo de reposição, ex.: 40 pacotes após `+1s`, exigindo exatamente `64 + 16 = 80`), de modo que mutações em `burst` (`64 -> 128`) **e** em `rate` (`16 -> 32`) falhem imediatamente nos passos diretos!
4. Adicionar asserção em `TestUpdateRefusedSecurityLogRateLimit` comprovando que, mesmo após saturar o balde não autenticado com 240 pacotes `missing TSIG`, uma recusa autenticada com TSIG válido ainda registra seu evento de segurança (baldes isolados).
5. Proteger leituras em `countingSecurityLogger` sob `mu.Lock()`.
6. Garantir que `TestTSIGAndUpdateSecurityLogging` continua passando integralmente.

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- Mutação manual mental/local confirmando que alterar `burst` (`64 -> 128`), `rate` (`16 -> 32`), desabilitar `allow(...)`, ou quebrar o fallback zero-value faz o teste falhar.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
