# 242 — Auditoria R8 (dados): pausar `Engine.Served` quando peer desconecta (`specs/006`), `clear(master)`, `errFrameMissingType`, syslog sem eco e `geoip.Open` `IsRegular`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/engine.go`
  - `internal/sync/peer.go`
  - `internal/sync/protocol.go`
  - `internal/sync/sync_test.go`
  - `internal/store/store.go`
  - `internal/store/masterkey_test.go`
  - `internal/log/syslog.go`
  - `internal/log/syslog_test.go`
  - `internal/geoip/mmdb.go`
  - `internal/geoip/mmdb_test.go`

## Contexto

Achado Médio único da Rodada 8 (`8A #1`, violação real de `specs/006:65-66`) + 4 polimentos baixos de `dados` das Rodadas 7–8:

1. **[MÉDIO — 8A #1] `Engine.Served` contabiliza tempo desconectado/offline após reconexão do peer (`internal/sync/engine.go:673-678, 1045-1066, 1578-1592`):**
   - Enquanto `p.conn == nil`, `Engine.Served` congela em `tr.lastConfirmed - tr.since`; porém `detachConn` não acumula nem pausa `p.served`. Quando o peer reconecta após 50 min offline e anuncia a mesma chave no `have`, `recordPeerHave` preserva o `tr.since` antigo e `Engine.Served` salta imediatamente de `5m` para `55m` (`nowRun - tr.since`), contando tempo desconectado contra `specs/006:65-66` ("As esperas contam só o tempo com o servidor ligado, a partir de quando as respostas dele mudaram").
2. **[BAIXO — 7A B1] `useKey` em `internal/store/store.go:406-413`:** chamar `defer clear(master)` após `newKeyring(master)` para completar a higiene iniciada em `masterkey.go`.
3. **[BAIXO — 7A B3] `internal/sync/protocol.go:180` & `peer.go:1349`:** definir erro sentinela `errFrameMissingType` em `protocol.go` e usar `errors.Is(err, errFrameMissingType)` em `isPreAuthFrameError` em vez de `strings.Contains`.
4. **[BAIXO — 8B Low #3] `internal/log/syslog.go:287,295,301,306`:** remover `%q` com o endereço bruto das mensagens de erro em `parseRemoteAddress` (evitando eco de entrada arbitrária se chamado diretamente).
5. **[BAIXO — 8C Low #6] `internal/geoip/mmdb.go:106-124`:** verificar `os.Stat(path)` -> `IsRegular()` **antes** de `os.Open(path)` (seguindo symlinks intencionalmente para troca atômica, mas evitando bloqueio em FIFO/named pipe antes do `open`).

## O que fazer

1. **Corrigir `Engine.Served` em desconexões/reconexões (`internal/sync/engine.go`, `sync_test.go`):**
   - Evoluir `servedTracker` para acumular apenas tempo efetivamente conectado/confirmado:
     - Campos: `accumulated time.Duration`, `activeSince time.Duration`, `lastConfirmed time.Duration`, `active bool` (ou equivalente limpo).
     - Em `recordPeerHave` (`engine.go:1578-1592`):
       - Se `servedKey` já existe em `p.served`: se `!tr.active`, reativar `tr.active = true`, `tr.activeSince = nowRun`, `tr.lastConfirmed = nowRun` (NÃO somando o período offline!). Se já `tr.active`, apenas atualizar `tr.lastConfirmed = nowRun`.
       - Se `servedKey` é novo: `p.served[k] = servedTracker{activeSince: nowRun, lastConfirmed: nowRun, active: true}`.
       - Se um `servedKey` antigo deixou de constar em `have.Served`, remover de `p.served` (zera a contagem).
     - Em `detachConn` (`engine.go:1045-1066`): para cada entrada `k, tr` em `p.served`, se `tr.active`: somar `if tr.lastConfirmed > tr.activeSince { tr.accumulated += tr.lastConfirmed - tr.activeSince }`, marcar `tr.active = false` e atualizar `p.served[k] = tr`.
     - Em `Engine.Served()` (`engine.go:673-678`):
       - Se `p.conn != nil && tr.active`: `d = tr.accumulated + max(0, nowRun - tr.activeSince)`.
       - Caso contrário (`p.conn == nil` ou `!tr.active`): `d = tr.accumulated` (e se `tr.active`, somar `max(0, tr.lastConfirmed - tr.activeSince)`).
   - Escrever teste dedicado em `internal/sync/sync_test.go` (com relógio controlado e **literais explícitos**, sem `time.Sleep`):
     - Peer serve chave `K` conectado de `t0` até `t0+5m` (`recordPeerHave` em `t0` e `t0+5m`) -> `Served == 5m`.
     - Peer desconecta (`detachConn`) em `t0+5m` e fica offline por `50m` -> em `t0+30m` e `t0+55m`, `Served == 5m`.
     - Peer reconecta em `t0+55m` e anuncia `K` em `have` -> em `t0+55m`, `Served == 5m` (**NÃO** `55m`!).
     - Peer segue conectado até `t0+60m` -> em `t0+60m`, `Served == 10m` (**NÃO** `60m`!).
     - Peer desconecta novamente em `t0+60m` (com `lastConfirmed` em `t0+58m`) -> `Served == 8m` (apenas o confirmado em `t0+58m`, não `10m` sem confirmação se `detachConn` fecha no último `lastConfirmed`).
     - Peer reconecta sem anunciar `K` -> `Served == 0`.
2. **`useKey` `defer clear(master)` (`internal/store/store.go:406-413`):** garantir limpeza de `master` após `newKeyring(master)` sem quebrar nenhum teste de `internal/store`.
3. **`errFrameMissingType` (`internal/sync/protocol.go`, `peer.go`):** usar erro sentinela com `errors.Is` em `isPreAuthFrameError`.
4. **`parseRemoteAddress` (`internal/log/syslog.go`):** remover `%q` com o endereço literal nas mensagens de erro; conferir testes em `internal/log/syslog_test.go`.
5. **`geoip.Open` (`internal/geoip/mmdb.go`):** checar `os.Stat` + `IsRegular()` antes de `os.Open` (e manter checagem pós-open `f.Stat()` contra TOCTOU), cobrindo com teste em `internal/geoip/mmdb_test.go` (incluindo diretório/FIFO ou arquivo não regular + symlink para arquivo regular continuando válido).

## Critérios de aceite

- `go test -race -count=1 ./internal/sync/... ./internal/store/... ./internal/log/... ./internal/geoip/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
