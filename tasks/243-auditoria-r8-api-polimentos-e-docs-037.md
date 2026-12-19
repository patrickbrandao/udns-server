# 243 — Auditoria R8 (api): polimentos de `README`, `firstCopyDone`, `initLoggingSwitches`, DoH HTTP/1.1 `Connection: close`, `parseVerifier`, `knownWarningCodes`, `openapi.yaml` e exemplos `0.3.7`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `README.md`
  - `openapi.yaml`
  - `cmd/udns-server/api.go`
  - `cmd/udns-server/f4.go`
  - `cmd/udns-server/f4_test.go`
  - `internal/api/doh.go`
  - `internal/api/doh_test.go`
  - `internal/api/servers.go`
  - `internal/mcp/tools_ops.go`
  - `internal/auth/password.go`
  - `internal/auth/password_test.go`
  - `internal/metrics/cert.go`
  - `internal/metrics/api.go`
  - `internal/metrics/metrics_test.go` (se precisar atualizar expectativa de HELP)
  - `docs/logging.md`
  - `docs/cli.md`
  - `docs/docker.md`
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

Polimento consolidado dos achados baixos das Rodadas 7 e 8 no escopo `api` / docs / deploy (sem sobreposição com `242` e `244`):

1. **[BAIXO — 8D Low #1]** `README.md:13`: corrigir `RFC 7858 over TLS 1.3` para `RFC 7858 over TLS 1.2+` (mantendo `TLS 1.3` na linha 16 de sincronização).
2. **[BAIXO — 8A Low #2]** `cmd/udns-server/api.go:93-102` (`firstCopyDone`): registrar `Warn` em `s.logger` caso `s.db.MarkFirstCopyDone(ctx)` ou `k.Refresh(ctx)` retorne erro em vez de descartar silenciosamente.
3. **[BAIXO — 7B B5]** `cmd/udns-server/f4.go:253-266` (`initLoggingSwitches`): registrar `Warn` caso `s.db.GetSwitch` retorne erro (mantendo fail-closed `false`).
4. **[BAIXO — 7B B1]** `internal/api/doh.go:180-183`: restringir `hdr.Set("Connection", "close")` a `h.ProtoMajor == 1` (mantendo `SetReadDeadline(time.Now())` em `closeConn`), alinhando com `router.go:630` e `mcp.go:398`.
5. **[BAIXO — 8B Low #2]** `internal/auth/password.go:139` (`parseVerifier`): rejeitar `v.memory == 0 || v.memory < 8*uint32(v.threads)` além do teto superior `maxParams.memory`, com teste em `internal/auth/password_test.go`.
6. **[BAIXO — 8B Low #5]** Incluir `"geoip_unavailable": true` em `knownWarningCodes` em `internal/api/servers.go:103-112` e `internal/mcp/tools_ops.go:83-92`.
7. **[BAIXO — 7D Low #2]** `openapi.yaml:3326`: colocar aspas em `"about:blank"` (`type: { const: "about:blank" }`) para compatibilidade com parsers YAML 1.1; confirmar `make contract` verde sem alterar `internal/api/openapi.json`.
8. **[BAIXO — 8D Low #3, #4 + exemplos `0.3.7`]:**
   - `docs/logging.md:20`: atualizar `"version":"0.1.0"` para `"version":"0.3.7"`.
   - `internal/metrics/cert.go:12,16` e `internal/metrics/api.go:54`: ajustar texto `HELP` de `HTTPS TLS certificate` para `TLS certificate` (ou `HTTPS and DoT TLS certificate`) conferindo testes em `internal/metrics/` e `docs/metrics.md`.
   - Atualizar exemplos de versão `0.3.6` -> `0.3.7` em `README.md`, `docs/cli.md`, `docs/docker.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/{.env.example,README.md,docker-compose.yml}`.

## Critérios de aceite

- `go test -race -count=1 ./internal/api/... ./internal/mcp/... ./internal/auth/... ./internal/metrics/... ./cmd/udns-server/...` passando integralmente.
- `make contract` e `make check` completos passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
