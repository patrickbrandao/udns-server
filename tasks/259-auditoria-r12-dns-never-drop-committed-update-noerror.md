# 259 — Auditoria R12 (dns): nunca descartar/fechar/429 resposta `NOERROR` de DNS `UPDATE` já gravado (`12A A-1`)

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/respond.go`
  - `internal/server/limit.go`
  - `internal/server/listen.go`
  - `internal/server/tcp.go`
  - `internal/server/update_test.go`
  - `internal/server/dot_doh_test.go`

## Contexto

Achado Médio `12A A-1` da Rodada 12 (`D-0052`) sobre `v0.3.10` (`dabe726`):

- Em `internal/server/respond.go:708,903-909,320`, `respondUpdate` grava o `UPDATE` no SQLite e retorna `RCode = NOERROR, Name = ""` com `tsigBytes = len(q.Message)` (`tsigCost >= 2`).
- Em seguida, `postAllow` (TCP/DoT em `tcp.go:380-392`, DoH em `respond.go:402-417`) e `checkPreCharged` (UDP em `listen.go:721-722`) consultam o balde `equal` (`RateLimit = 20`, chave `(rede, NOERROR, "")`), que agrupa todas as zonas e dispara já no **11º** `UPDATE` válido/s (ou **6º** se `>= 1024 B`).
- Quando `equal` rejeita **após o commit no SQLite**, o servidor descarta o `NOERROR` e fecha a conexão (TCP/DoT), devolve `HTTP 429` (DoH) ou descarta/trunca (UDP) — violando diretamente `specs/013-acme-e-dns-update.md:40` (`| Aceito | NOERROR, depois de gravado |`).

## O que fazer

1. Adicionar um campo booleano em `Reply` (ex.: `committedUpdate bool`) preenchido como `true` **somente** em `respondUpdate` quando a gravação no banco for aceita e concluída com `NOERROR` (nunca em `REFUSED`, `NOTAUTH`, `FORMERR`, `SERVFAIL` ou qualquer erro/recusa!).
2. Em `limiter.postAllow` (`internal/server/respond.go` / `limit.go`) e `limiter.checkPreCharged` (`internal/server/limit.go`):
   - Quando `r.committedUpdate` for `true`:
     - **NUNCA** descartar, truncar, fechar a conexão nem retornar `429`!
     - Continuar cobrando o custo extra de TSIG (`cost - 1` se `preCharged`, ou `cost` se `!preCharged`) no balde `l.all` (para que `preAllow` limite mensagens **subsequentes** dessa rede **antes** do commit no SQLite!).
     - Retornar sempre `true` (em `postAllow`) / `send` (em `checkPreCharged`), garantindo que todo `UPDATE` já gravado receba fielmente seu `NOERROR` (`specs/013:40`)!
   - Quando `r.committedUpdate` for `false` (consultas normais e `UPDATE`s recusados/inválidos/`NOTAUTH`/`REFUSED`): preservar integralmente a lógica atual de `equal` + `all` + `tsigCost`!
3. Escrever testes dedicados e resistentes a mutação em `internal/server/update_test.go` e `internal/server/dot_doh_test.go` comprovando:
   - Enviar `15` `UPDATE`s válidos assinados com TSIG (com `RateLimit = 4` ou `RateLimit = 20` e `RateLimitNetwork = 200`, ou pacote `>= 1024 B` com `tsigCost >= 4`) em rajada sobre **TCP, DoT, DoH e UDP**: **todos os `15/15`** (enquanto abaixo de `RateLimitNetwork`) recebem `NOERROR` sem queda de conexão TCP/DoT, sem `HTTP 429` em DoH e sem truncamento/drop em UDP!
   - O custo extra de TSIG de `UPDATE`s gravados continua sendo debitado em `l.all`, de modo que ultrapassar `RateLimitNetwork` ainda é bloqueado em `preAllow` **antes** de gravar no SQLite (zero gravação para mensagens bloqueadas!).
   - `UPDATE`s recusados (`REFUSED`/`NOTAUTH`) continuam sendo limitados por `equal` + `all` exatamente como antes (sem regressão em nenhum teste existente).

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
