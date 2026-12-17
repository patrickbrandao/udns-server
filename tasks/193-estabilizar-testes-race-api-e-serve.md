---
id: "193"
status: em-andamento
responsavel: agy/api-193
reservada-em: 2026-12-17
papel: api
fase: F5
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["188"]
arquivos:
  - cmd/udns-server/f4_test.go
  - internal/api/logs_test.go
---

# Estabilizar prazos de testes sob contenção Linux `-race` em `cmd/udns-server` e `internal/api`

## Contexto

Durante múltiplos `pre-push` paralelos em Linux `-race` (35 pacotes concorrentes), dois testes unitários mostraram sensibilidade a pausas de escalonamento de ~25–300 ms:
1. `cmd/udns-server/f4_test.go` (`TestRetentionOptionsAndStop`): usa `PingInterval: 100 * time.Millisecond` (`ReconnectMin: 50ms`), o que faz o motor de sincronização encerrar a conexão por timeout de ping durante uma pausa breve sob `-race` entre `waitFor` e `s.retentionOptions(ctx)`.
2. `internal/api/logs_test.go:876` (`TestAccessLogAsyncBatchAndFlush/batches_writes_and_flushes_on_GET_/access-log`): espera exatamente `RecordAccessBatch calls == 1` antes do `GET /access-log`, o que falha se o loop de 15 requisições levar mais que `accessFlushDelay` (`25 ms`) sob alta carga de CPU `-race`, disparando o timer de 25 ms no meio do loop e resultando em `2` lotes.

## O que fazer

1. Em `cmd/udns-server/f4_test.go` (`TestRetentionOptionsAndStop`):
   - Usar um `PingInterval` confortável para `-race` (ex.: `2 * time.Second`, evitando timeout espúrio de ping em 200–300 ms sob CPU saturada, mantendo `ReconnectMin: 50ms`/`ReconnectMax: 200ms` para boot rápido).
   - Manter 100% das asserções (`PeerConfirmed`, `ProtectedBatches`, `eng2.Stop` desconectado) intactas.
2. Em `internal/api/logs_test.go` (`TestAccessLogAsyncBatchAndFlush/batches_writes_and_flushes_on_GET_/access-log`):
   - Garantir que o teste comprove agrupamento real (ex.: `calls >= 1 && calls < 15`, ou usar um `accessFlushDelay` controlado/mais folgado no subteste se houver gancho interno em `internal/api`, mantendo a prova de que múltiplas requisições são agrupadas em muito menos transações SQLite do que o número de requisições e que `GET /access-log` drena tudo antes de responder!).
3. Provar estabilidade rodando `go test -race -count=20 -run '^TestRetentionOptionsAndStop$' ./cmd/udns-server` e `go test -race -count=20 -run '^TestAccessLogAsyncBatchAndFlush$' ./internal/api` + `make check`.

## Critérios de aceite

- [ ] `TestRetentionOptionsAndStop` e `TestAccessLogAsyncBatchAndFlush` passam 20/20 sob `-race`.
- [ ] Nenhuma asserção funcional ou mutação é afrouxada.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
