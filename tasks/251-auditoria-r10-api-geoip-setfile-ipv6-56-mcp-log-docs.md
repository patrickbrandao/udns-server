# 251 — Auditoria R10 (api): `geoipHolder.Reload` via `SetFile`, agrupamento `/56` em `connections.peers`, log MCP, `API.find` e docs `0.3.9`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `cmd/udns-server/geoip.go`
  - `cmd/udns-server/f6_f7_test.go`
  - `internal/api/listen.go`
  - `internal/api/listen_test.go`
  - `internal/api/router.go`
  - `internal/mcp/mcp.go`
  - `internal/mcp/protocol.go`
  - `internal/mcp/mcp_test.go`
  - `README.md`
  - `docs/metrics.md`
  - `docs/mcp.md`
  - `docs/cli.md`
  - `docs/docker.md`
  - `docs/logging.md`
  - `deploy/systemd/README.md`
  - `deploy/examples/direct/.env.example`
  - `deploy/examples/direct/README.md`
  - `deploy/examples/direct/docker-compose.yml`
  - `deploy/examples/host-network/.env.example`
  - `deploy/examples/host-network/README.md`
  - `deploy/examples/host-network/docker-compose.yml`
  - `deploy/examples/traefik/.env.example`
  - `deploy/examples/traefik/README.md`
  - `deploy/examples/traefik/docker-compose.yml`

## Contexto

Achados Médios (`10B M-1`, `10C M-2`) + Baixos (`10B B-3`, `10C B-4`, `10D B-03`, `10D B-04`) da Rodada 10 (`D-0052`) sobre `v0.3.8` (`71d0912`):

1. **[MÉDIO — 10B M-1] `geoipHolder.Reload` (`cmd/udns-server/geoip.go:91-114`) descarta base GeoIP válida anterior ao trocar `geoip.file` via `SIGHUP` para caminho inválido/ausente:**
   Em vez de chamar `cur.SetFile(newFile)` (que foi implementado especificamente para preservar `w.db` em caso de erro!), `geoipHolder.Reload` cria um novo `geoip.NewWatcher` e substitui `h.current` imediatamente com `Loaded=false`.
2. **[MÉDIO — 10C M-2] `connections.peers` em `internal/api/listen.go:162-202` agrupa IPv6 por `/128` em vez de `/56`:**
   Um único prefixo IPv6 `/56` abrindo 256 endereços distintos consegue ocupar `256/256` conexões do listener HTTP/HTTPS (ex.: slow-read do asset JS), enquanto todos os demais limitadores do projeto (`addressKey`, `dohSourceKey`, `connSource`, `auth.limiter`, `handshakeGate`) agrupam IPv6 por `/56`.
3. **[BAIXO — 10B B-3] Falhas de ferramenta MCP (`isError: true`) não registram `p.code` no `logRequest` (`internal/mcp/protocol.go`, `mcp.go`).**
4. **[BAIXO — 10C B-4] `API.find()` (`internal/api/router.go:139-148`) verifica `CutPrefix` apenas após tentar o matcher em caminhos fora de `/api/`.**
5. **[BAIXO — 10D B-03, B-04 + exemplos `0.3.9`]:**
   - `docs/metrics.md:114`: esclarecer que `udns_tls_cert_renewal_failing` também fica ausente quando nenhum provedor de certificado TLS está configurado.
   - `docs/mcp.md:37`: esclarecer em `apply_changes` que `version` é por item dentro de `changes[]`.
   - Atualizar exemplos de versão `0.3.8` -> `0.3.9` em `README.md`, `docs/cli.md`, `docs/docker.md`, `docs/logging.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/{.env.example,README.md,docker-compose.yml}`.

## O que fazer

1. **Corrigir `geoipHolder.Reload` (`cmd/udns-server/geoip.go`, `f6_f7_test.go`):**
   - Quando `newFile == ""`: parar watcher atual e armazenar `nil` (comportamento atual).
   - Quando `newFile != ""` e `cur != nil`: reutilizar `cur` chamando `cur.SetFile(newFile)` (em vez de substituir por um novo `NewWatcher` vazio!), preservando a última base MMDB válida caso o novo arquivo esteja ausente ou corrompido! (Atualizar `h.file = newFile` e logar `Warn` se `SetFile` retornar erro.)
   - Quando `newFile != ""` e `cur == nil`: criar `next := geoip.NewWatcher(...)`, iniciar `Watch` e armazenar em `h.current`.
   - Adicionar teste em `cmd/udns-server/f6_f7_test.go` comprovando que trocar `geoip.file` via `Reload` para um arquivo inexistente ou corrompido preserva `Country(...)` da base anterior (`Loaded == true`), e depois trocar para outro MMDB válido atualiza corretamente para a nova base!
2. **Agrupar `connections.peers` por `/32` IPv4 / `/56` IPv6 (`internal/api/listen.go`, `listen_test.go`):**
   - Trocar `peers map[netip.Addr]int` por `peers map[netip.Prefix]int` usando helper `peerPrefix(addr netip.Addr) netip.Prefix` (`32` para IPv4 unmapped, `56` para IPv6, prefixo zero se `!addr.IsValid()`), e guardar `n.RemoteAddr() != nil` em `addressOf`.
   - Garantir que `TestPeerLimit` / novo teste em `internal/api/listen_test.go` comprove com literal `64` que múltiplos endereços IPv6 dentro do mesmo `/56` (ex.: `2001:db8::1` .. `2001:db8::65`) compartilham o mesmo teto de `64` conexões (65ª recusada), enquanto um segundo `/56` distinto (`2001:db8:0:100::1`) continua sendo aceito normalmente!
3. **Registrar código de erro de ferramenta no `logRequest` do MCP (`internal/mcp/protocol.go`, `mcp.go`, `mcp_test.go`):**
   - Armazenar `r.toolErrCode = p.code` (ou campo equivalente em `request`) quando `handleToolCall` retorna `isError: true`, e incluir `ulog.String("code", r.toolErrCode)` em `logRequest` quando `prob == nil && r.toolErrCode != ""`. Cobrir em `internal/mcp/mcp_test.go`.
4. **Curto-circuito em `API.find()` (`internal/api/router.go:139-148`):**
   - Verificar `if !ok { return nil, nil }` (ou `if !ok { continue }`) imediatamente após `CutPrefix` antes de invocar o matcher de rota.
5. **Docs e exemplos `0.3.9`:** atualizar `docs/metrics.md:114`, `docs/mcp.md:37` e exemplos de versão `0.3.8` -> `0.3.9` (100% em inglês).

## Critérios de aceite

- `go test -race -count=1 ./internal/api/... ./internal/mcp/... ./cmd/udns-server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
