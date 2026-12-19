# 254 — Auditoria R11 (dns): rate-limit pré-enfileiramento e cota por origem na fila `l.updates` + `finishedZones` em `tend()`

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/listen.go`
  - `internal/server/tcp.go`
  - `internal/server/limit.go`
  - `internal/server/waits.go`
  - `internal/server/update_test.go`
  - `internal/server/dot_doh_test.go`

## Contexto

Achado Médio (`11C M1`) + Baixo (`11A #4`) da Rodada 11 (`D-0052`) sobre `v0.3.9` (`e57d687`):

1. **[MÉDIO — 11C M1] Fila global `l.updates` populada antes do rate-limit por origem (UDP e DoT), sem cota por origem na fila, e TCP simples sem pré-checagem/custo TSIG em `UPDATE`:**
   - Em `internal/server/listen.go:548-554, 588-627`, `readUDP` chama `enqueueUDPUpdate` (com `bytes.Clone`) antes de qualquer checagem em `l.limiter`, permitindo que uma origem já sob rate-limit ocupe slots globais de `l.updates` (`updateQueue = 64`), aloque cópias e execute `Unpack` + `VerifyTSIG` HMAC.
   - Em `internal/server/tcp.go:233-245`, DoT enfileira `UPDATE` em `l.updates` antes de `l.dotLimiter.preAllow`, e TCP simples não aplica `preAllow`/`tsigCost` para `UPDATE`s.
   - Sem cota por origem (`/32` IPv4 unmapped / `/56` IPv6) na ocupação de `l.updates`, 1–2 origens conseguem preencher `64/64` slots e provocar `SERVFAIL` imediato em `UPDATE`s legítimos (ex.: ACME DNS-01) de outros clientes.
2. **[BAIXO — 11A #4] `tend()` em `internal/server/waits.go:266-288`:**
   - Guarda apenas uma `finishedZone string` em vez de um conjunto `map[string]struct{}`, fazendo views nomeadas da primeira zona executarem um `s.resign` redundante quando duas zonas padrão terminam na mesma passagem.

## O que fazer

1. **Cota por origem em `l.updates` (`updateQueueGate` ou contabilidade equivalente em `internal/server/listen.go` / `tcp.go`):**
   - Impor limite por rede de origem `updateQueuePerSource = 8` (`/32` IPv4 unmapped, `/56` IPv6 via `connSource(plainAddr(source))`) dentro do teto global `updateQueue = 64`, com função `release` idempotente (`sync.Once`) que remove a chave do mapa quando o contador chega a `0` (zero leak), liberada sempre no término do job no worker (ou se o envio ao canal falhar / encerrar).
2. **Pré-checagem de rate-limit antes de enfileirar `UPDATE` (`internal/server/listen.go`, `tcp.go`, `limit.go`):**
   - **UDP (`readUDP`):** antes de `enqueueUDPUpdate` (e antes de `bytes.Clone`!), verificar taxa da origem no limitador UDP (contabilizando custo mínimo/TSIG apropriado ou `preAllow` de UDP sem interferir em consultas `QUERY` normais nem duplicar débito em `sendUDPReply`!).
   - **DoT (`conn.serve` / `enqueueTCPUpdate`):** executar `l.dotLimiter.preAllow(c.source, ...)` antes de enfileirar em `l.updates` (evitando duplo débito quando `workUpdates` chamar `answerConn` — passar flag/estado ou ajustar `answerConn` para que `UPDATE`s já pré-checados apliquem apenas `refund`/`postAllow` conforme o custo real de TSIG!).
   - **TCP simples (`conn.serve` / `enqueueTCPUpdate`):** adicionar limitador dedicado de `UPDATE` em TCP (ou `tcpUpdateLimiter` com mesma configuração de taxa/custo TSIG `tsigCost`) checado via `preAllow` antes de enfileirar em `l.updates` (e `refund`/`postAllow` após `respond`), **sem** penalizar nem limitar consultas `QUERY` de TCP simples (preservando `make load` e `make dot-doh`!).
   - Atenção ao comportamento de resposta quando pré-rejeitado:
     - UDP limitado: descartar silenciosamente (ou conforme contrato `specs/005` de rate-limit UDP, contabilizando a métrica de drop).
     - DoT limitado: fechar leitura/conexão conforme `dotLimiter` existente (e contabilizando drop).
     - TCP limitado ou fila `perSource` cheia: responder `SERVFAIL` (ou encerrar em rate-limit consistente) sem entrar em `l.updates` nem rodar `Unpack`/`VerifyTSIG`.
3. **Conjunto `finishedZones` em `tend()` (`internal/server/waits.go:266-288`):**
   - Trocar `finishedZone string` por `finishedZones map[string]struct{}` evitando `s.resign` redundante quando múltiplas zonas padrão finalizam no mesmo ciclo.
4. **Testes resistentes a mutação (`internal/server/update_test.go` e/ou `dot_doh_test.go`):**
   - **Usar literais numéricos explícitos `8` e `64` nas asserções** (`updateQueuePerSource == 8`, `updateQueue == 64`).
   - Comprovar:
     1. 1 origem (e dois IPs no mesmo `/56` IPv6) saturando `8` slots em `l.updates` tem o `9º` recusado imediatamente enquanto uma segunda origem distinta ainda enfileira e conclui `UPDATE` normalmente (zero starvation global!).
     2. Origem sob rate-limit em UDP, DoT e TCP tem `UPDATE` bloqueado **antes** de entrar em `l.updates` (worker não é acionado para ela, sem bloquear outra origem legítima).
     3. Mapa por origem volta a `0` entradas após drenagem dos workers (zero leak) e `release` é idempotente.
     4. Cobertura da troca de `finishedZones` em `waits.go` sem regressão em `TestSixtyDays` / `TestSignedAnswers`.

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
