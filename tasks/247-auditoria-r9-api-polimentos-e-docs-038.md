# 247 — Auditoria R9 (api): polimentos `checkSwitchExpiry` sem DNS, `RecordAccessBatch` `Warn`, `Dockerfile` e docs `0.3.8`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `cmd/udns-server/f4.go`
  - `cmd/udns-server/f4_test.go`
  - `internal/api/logs.go`
  - `Dockerfile`
  - `README.md`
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

Polimentos baixos da Rodada 9 no escopo `api` / docs / deploy (sem sobreposição com `245`, `246`, `248`):

1. **[BAIXO — 9B Low #1]** `cmd/udns-server/f4.go:313-316`: `checkSwitchExpiry` retorna cedo quando `s.responder == nil`, deixando de persistir `enabled = false` no SQLite quando o servidor roda sem listener DNS. Mover o guard `if s.responder != nil` para proteger apenas `s.applyResponderLoggingLocked()`, com teste em `cmd/udns-server/f4_test.go`.
2. **[BAIXO — 9B Low #2]** `internal/api/logs.go:736-738`: elevar o log de erro (diferente de `store.ErrClosed`) de `RecordAccessBatch` de `Debug` para `Warn`, alinhando com `internal/mcp/access_log.go:238`.
3. **[BAIXO — 9A Low #7]** `Dockerfile:33`: incluir `2853` no comentário junto a `2053, 2080 and 2443`.
4. **[BAIXO — 9D Low #2]** `docs/cli.md:75`: esclarecer que `healthcheck` tenta `udns.sock` primeiro e faz fallback para `/readyz` em `metrics.listen`.
5. **Exemplos `0.3.8`:** atualizar exemplos de versão `0.3.7` -> `0.3.8` em `README.md`, `docs/cli.md`, `docs/docker.md`, `docs/logging.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/{.env.example,README.md,docker-compose.yml}`.

## Critérios de aceite

- `go test -race -count=1 ./internal/api/... ./cmd/udns-server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
