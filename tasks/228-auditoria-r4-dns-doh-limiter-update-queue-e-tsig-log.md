---
id: "228"
status: em-andamento
responsavel: agy/dns-228
reservada-em: 2026-12-18
papel: dns
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/server/respond.go
  - internal/server/respond_test.go
  - internal/server/update_test.go
  - internal/server/dot_doh_test.go
---

# Auditoria Pós-F7 (Rodada 4 — `dns`): pré-checagem do `dohLimiter`, fila limitada de `UPDATE` em DoH e limitação de taxa em `logTSIGFailure`

## Contexto

Correções da Rodada 4 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.3` (`89fa33f`) pertencentes ao papel `dns` (achados `4C #1` Médio e `4C Baixo #1`).

## O que fazer

1. **[Médio — 4C #1a] Pré-checagem do `dohLimiter` e fila limitada para `DNS UPDATE` em `Responder.RespondDoH` (`internal/server/respond.go`):**
   - Hoje `RespondDoH` executa todo o `r.respondContext` (incluindo `Unpack`, verificação TSIG / HMAC-SHA-512 sobre até 64 KiB, consulta DNSSEC e `emitQueryLog`/`emitDebug`) **antes** de checar `r.dohLimiter.allow(src, &rep)`.
   - Antes de executar `r.respondContext` em `RespondDoH`: realizar pré-verificação no `r.dohLimiter` (custo base `1` para `src`) quando `r.dohLimiter != nil`. Se o cliente já estiver acima do limite, contabilizar a limitação e retornar imediatamente `limited = true` (`HTTP 429` no caller) **sem** rodar `Unpack`, HMAC-SHA-512, DNSSEC ou query/debug log! (Quando permitido na pré-checagem, cobrar apenas eventual custo adicional se o custo final da resposta for > 1, preservando exatamente a cota configurada em `dns.rate_limit` / `dns.rate_limit_network` — conferir compatibilidade 100% com `TestDoHRateLimit` e `make dot-doh`!)
   - Para `OpcodeUpdate` chegando via `RespondDoH`: limitar a concorrência e fila de updates em DoH com semáforo/fila dedicada (ex.: `4` execuções simultâneas + teto de `64` aguardando, espelhando `updateWorkers = 4` e `updateQueue = 64` de TCP/DoT em `listen.go`), respeitando `ctx.Done()` durante a espera e retornando `RCodeServFail` limpo caso a fila esteja saturada (sem travar todas as goroutines HTTP!).
   - Adicionar testes em `internal/server/dot_doh_test.go` comprovando:
     - cliente DoH rate-limited retorna `limited = true` sem executar query-log/TSIG/handler de update;
     - saturação de `DNS UPDATE` via DoH respeita o limite de concorrência/fila sem bloquear indefinidamente e retorna `SERVFAIL` quando a fila enche.

2. **[Baixo — 4C Baixo #1] Limitar taxa de `logTSIGFailure` (`internal/server/respond.go`):**
   - Proteger `logTSIGFailure` com um limitador token-bucket leve por responder (ex.: rajada `64`, reposição `16/s`, usando relógio do responder) para que uma enxurrada não autenticada de pacotes com TSIG inválido não sature a fila `log.TypeSecurity` (`4096`), preservando integralmente o registro de todos os 22 eventos de `TestTSIGAndUpdateSecurityLogging` (`update_test.go`)!
   - Adicionar teste em `internal/server/update_test.go` provando que uma rajada intensa (ex.: 200 falhas TSIG seguidas no mesmo instante) é contida pelo limitador sem despejar 200 linhas, e que volta a registrar após o tempo avançar.

## Critérios de aceite

- [ ] `RespondDoH` faz pré-checagem do `dohLimiter` antes de `respondContext` e limita concorrência/fila de `OpcodeUpdate` em DoH (4/64), com testes.
- [ ] `logTSIGFailure` limitado por taxa (burst 64 / 16/s) preservando todos os testes existentes e com teste dedicado de contenção de rajada.
- [ ] Cobertura Linux `>= 90%` em `internal/server`, zero biblioteca DNS externa (`D-0024`), `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
