# 257 — Auditoria R11 (dns): somar `tcpUpdateLimiter.dropped` em `Listener.Stats()` e endurecer teste de pré-enfileiramento DoT

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/stats.go`
  - `internal/server/update_test.go`
  - `internal/server/dot_doh_test.go`

## Contexto

Achados de acompanhamento da revisão independente da tarefa 254 (`ddb33f6`):

1. `internal/server/stats.go:162-170`: `Listener.Stats()` soma `l.limiter.dropped` e `l.dotLimiter.dropped` em `s.AnswersDropped`, omitindo `l.tcpUpdateLimiter.dropped` (deixando descartes de `UPDATE` em TCP simples invisíveis em `Stats()` / `udns_dns_rate_limited_total`).
2. `internal/server/dot_doh_test.go`: reforçar `TestDoTUpdatePreEnqueueRateLimitAndPerSourceCap` pausando os workers de `l.updates` (ou saturando o canal) para provar que um `UPDATE` DoT rate-limited é rejeitado **antes** de adquirir slot em `updateGate` / entrar em `l.updates` (matando a mutação de remover `preAllow` em `conn.serve` para DoT!).

## O que fazer

1. Em `internal/server/stats.go:165-168`: somar `if l.tcpUpdateLimiter != nil { s.AnswersDropped += l.tcpUpdateLimiter.dropped.Load() }`.
2. Em `internal/server/update_test.go`: garantir que o teste de `UPDATE` TCP rate-limited também verifique `l.Stats().AnswersDropped` (além de `l.tcpUpdateLimiter.dropped`).
3. Em `internal/server/dot_doh_test.go`: adicionar/reforçar subteste bloqueando os workers de `l.updates` (com 4 jobs travados) e comprovando que um `UPDATE` DoT de origem sob rate-limit é recusado imediatamente sem incrementar `updateGate.total` nem enfileirar em `l.updates`.

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
