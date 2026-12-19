# 250 — Auditoria R10 (dns): `dotHandshakeGate` por origem + global em DoT (`10C M-1`)

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/listen.go`
  - `internal/server/tcp.go`
  - `internal/server/dot_doh_test.go`

## Contexto

Achado Médio `10C M-1` da Rodada 10 (`D-0052`) sobre `v0.3.8` (`71d0912`):

- Em `internal/server/listen.go:39, 190-193` e `internal/server/tcp.go:135-161`, `dotHandshakeSem` impõe apenas o limite global `dotMaxConcurrentHandshakes = 64` sem limite por rede de origem. Como `perSource = 50` em `connTable`, apenas **2 origens** (`32 + 32` conexões TCP cruas sem enviar bytes) esgotam `64/64` slots de handshake DoT por `10s`, recusando novas conexões DoT de todos os clientes legítimos.

## O que fazer

1. Substituir `dotHandshakeSem chan struct{}` por um `dotHandshakeGate` thread-safe com `sync.Mutex` (mesmo padrão de `sync.handshakeGate` e `api.dohGate`) impondo simultaneamente:
   - limite global `dotMaxConcurrentHandshakes = 64` (configurável em `tuning.dotHandshakes`, default `64`);
   - limite por rede de origem `dotMaxHandshakesPerSource = 8` (configurável em `tuning.dotHandshakesPerSource`, default `8`), agrupando via `connSource(source)` (`/32` IPv4 unmapped, `/56` IPv6 — exatamente igual a `connTable`).
   - `acquire(source netip.Addr) (release func(), ok bool)` com `release` idempotente (`sync.Once`) removendo a chave do mapa quando a contagem chega a `0` (zero memory leak).
   - Manter a liberação correta tanto se `!added` em `l.conns.add(c)` quanto no `defer` de `conn.handshake()`.
2. Atualizar e expandir `TestDoTHandshakeConcurrencyLimit` em `internal/server/dot_doh_test.go` com **literais explícitos `8` e `64`** comprovando:
   - `dotMaxConcurrentHandshakes == 64` e `dotMaxHandshakesPerSource == 8`;
   - 1 única origem (e dois IPs no mesmo `/56` IPv6) saturando `8` handshakes concorrentes tem o `9º` recusado imediatamente enquanto uma segunda origem distinta ainda completa handshake e consulta DoT normalmente (sem starvation global!);
   - múltiplas origens saturando o limite global (`64`) têm a `65ª` recusada imediatamente sem afetar TCP plano nem conexões DoT já estabelecidas;
   - mapa `perSource` volta a `0` entradas após liberação (sem leak).

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
