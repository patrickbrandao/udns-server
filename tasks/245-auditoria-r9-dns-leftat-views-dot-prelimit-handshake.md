# 245 — Auditoria R9 (dns): `Signer.leftAt` multi-view em peers, pré-checagem `dotLimiter` antes de `respond` e semáforo de handshakes TLS em DoT

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/waits.go`
  - `internal/server/waits_test.go`
  - `internal/server/respond.go`
  - `internal/server/tcp.go`
  - `internal/server/listen.go`
  - `internal/server/dot_doh_test.go`

## Contexto

Achados Médios + Baixo da Rodada 9 (`D-0052`) sobre `v0.3.7` (`23a35e3`):

1. **[MÉDIO — 9A M-1] `Signer.leftAt` ignora views nomeadas nos peers remotos ao consultar `Group.Served` (`internal/server/waits.go:412-433`):**
   Localmente `allViewsSignWith` exige a view padrão e todas as views nomeadas assinadas com `k`, e `Engine.Served` já rastreia o tempo por `(Zone, View, Key)`. Porém `leftAt` descarta `s.store.SecureZones()` e checa apenas `s.group.Served(def, k.ID)` (`View == ""`), podendo encerrar `wait_zone_ttl` e expor/confirmar o DS prematuramente enquanto uma view nomeada em um peer remoto ainda está sendo assinada ou retida (`specs/006:54,65`).
2. **[MÉDIO — 9C M1] DoT aplica `dotLimiter.allow()` somente após `l.respond()` (`internal/server/tcp.go:318-328`, `internal/server/listen.go:603-613`):**
   Um cliente DoT já acima do limite de taxa ainda executa `Unpack`, HMAC TSIG, DNSSEC/lookup, logs e até **executa e grava `DNS UPDATE` no SQLite** antes de a resposta ser descartada, em assimetria direta com `preAllowDoH` (`internal/server/respond.go:469-482`).
3. **[BAIXO — 9C B1] DoT sem limite dedicado para handshakes TLS concorrentes (`internal/server/tcp.go`, `internal/server/listen.go`):**
   20 origens distintas (`perSource = 50`) podem manter até `conns = 1000` handshakes TLS simultâneos sobre 1 CPU.

## O que fazer

1. **Views nomeadas em `Signer.leftAt` (`internal/server/waits.go`, `waits_test.go`):**
   - Guardar `all := s.store.SecureZones()` em `leftAt`.
   - Aplicar `elapsed = min(elapsed, s.group.Served(def, k.ID))` e também iterar `for _, v := range all { if v.Key.Zone.Equal(def.Zone) { elapsed = min(elapsed, s.group.Served(v.Key, k.ID)) } }`.
   - Escrever teste em `internal/server/waits_test.go` (com mock `Group`) comprovando que, com a view padrão servida por `10m` nos peers mas uma view nomeada da mesma zona servida por apenas `1m` (ou `0`), `leftAt` usa o mínimo (`1m` ou `0`) e não conclui `wait_zone_ttl` prematuramente; e só conclui quando todas as views (padrão + nomeadas) atingem o `ZoneTTL`.
2. **Pré-checagem de `dotLimiter` antes de `l.respond(...)` (`internal/server/respond.go`, `tcp.go`, `listen.go`, `dot_doh_test.go`):**
   - Reaproveitar a mesma lógica de `preAllowDoH` / `refundDoH` / `postAllowDoH` (ex.: renomeando ou expondo internamente `preAllow` / `refund` / `postAllow` em `limiter` para uso simétrico por DoH e DoT).
   - Em `Listener.work` (`tcp.go`) e `Listener.workUpdates` (`listen.go`), quando `tr == DoT`:
     - Chamar `preCharged, allowed := l.dotLimiter.preAllow(j.conn.source)` **antes** de `l.respond(...)`.
     - Se `!allowed`: NÃO chamar `l.respond(...)`, deixar `reply = Reply{}` (acionando `c.stopReading()` e contabilizando `l.dotLimiter.dropped`!).
     - Se `allowed`: chamar `reply := l.respond(...)`; se `reply.Message == nil && preCharged`, chamar `l.dotLimiter.refund(j.conn.source)`; se `reply.Message != nil && !l.dotLimiter.postAllow(j.conn.source, &reply, preCharged)`, definir `reply = Reply{}`.
   - Adicionar testes em `internal/server/dot_doh_test.go` comprovando:
     1. Sob saturação do `dotLimiter`, um `DNS UPDATE` assinado com TSIG válido via DoT é barrado **antes** de executar/gravar a atualização (`0` alterações aplicadas no store/updater!).
     2. Consultas DoT acima do limite não disparam `query` log nem trabalho pós-parse do `Responder`, incrementam `DoTStats().AnswersDropped` e encerram a leitura.
3. **Semáforo de handshakes TLS em DoT (`internal/server/tcp.go`, `listen.go`):**
   - Adicionar um semáforo dedicado `dotHandshakeSem` (`dotMaxConcurrentHandshakes = 64`) para `tlsConn.HandshakeContext` em conexões DoT (rejeitando imediatamente se saturado, sem bloquear `accept` nem interferir em TCP plano ou em `make dot-doh`), com teste unitário em `internal/server/dot_doh_test.go`.

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
