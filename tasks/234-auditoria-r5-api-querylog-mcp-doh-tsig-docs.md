# 234 — Auditoria R5 (api): `ReadQueriesContext`, caminho exato `/mcp`, `503` DoH `Connection: close`, backoff TSIG, `acme_only` em batch e docs `0.3.5`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** `232` (concluída em `9d2875c`)
- **Arquivos:**
  - `internal/api/api.go`
  - `internal/api/logs.go`
  - `internal/api/logs_test.go`
  - `internal/api/helpers_test.go`
  - `internal/api/doh.go`
  - `internal/api/doh_test.go`
  - `internal/api/rrsets.go`
  - `internal/api/rrsets_test.go`
  - `internal/mcp/mcp.go`
  - `internal/mcp/mcp_test.go`
  - `cmd/udns-server/api.go`
  - `cmd/udns-server/sync.go`
  - `cmd/udns-server/sync_test.go`
  - `cmd/udns-server/mcp_test.go`
  - `docs/dot-doh.md`
  - `docs/configuration.md`
  - `docs/cli.md`
  - `docs/docker.md`
  - `README.md`
  - `deploy/examples/config.yaml`
  - `deploy/examples/compose.yaml`
  - `deploy/examples/compose-proxy.yaml`
  - `deploy/systemd/README.md`

## Contexto

Fechamento de todos os achados baixos de `api`/documentação da Rodada 5 de auditoria pós-F7 (`D-0052`) sobre `v0.3.4` (`9198946`):

1. **[BAIXO — 5B B-01 / 5C #3] Propagação de `r.Context()` em `GET /api/v1/query-log/entries`:**
   Atualizar `QueryLogReader` em `internal/api/api.go` (e `queryLogDirReader` em `internal/api/helpers_test.go`) para `ReadQueriesContext(ctx context.Context, filter ulog.QueryFilter) (ulog.QueryPage, error)`, usando `(*ulog.Logger).ReadQueriesContext` (entregue na tarefa 232) e chamando `reader.ReadQueriesContext(r, ...)` em `internal/api/logs.go:listQueries`. Adicionar teste cobrindo cancelamento de contexto.
2. **[BAIXO — 5B B-02] Validação de caminho exato `/mcp` (`cmd/udns-server/api.go`, `internal/mcp/mcp.go`):**
   `specs/012:19` define `/mcp` como o único endereço do servidor MCP.
   - Em `internal/mcp/mcp.go` (`serve`), validar que `r.http.URL.Path == "/mcp"` e que o caminho bruto (`r.http.URL.EscapedPath()` ou `r.http.RequestURI` sem query) não contém segmentos extras, barras duplas ou `..` (recusando caminhos como `/mcp/extra`, `//mcp`, `/x/../mcp` com `404` `not_found`, seguindo o mesmo padrão de `internal/api/router.go:136-138` e `188`).
   - Garantir que `siteHandler` em `cmd/udns-server/api.go` continue roteando `/mcp` (e variações `/mcp/...`, `//mcp`, `/x/../mcp` para não vazarem para a SPA HTML!) para `mcpHandler`, onde o `mcpHandler` devolve `404` JSON para qualquer caminho diferente do `/mcp` exato.
   - Adicionar testes em `internal/mcp/mcp_test.go` e `cmd/udns-server/mcp_test.go` comprovando que `/mcp` funciona e `/mcp/foo`, `//mcp` e `/a/../mcp` devolvem `404` (não executam ferramentas e não servem HTML).
3. **[BAIXO — 5B B-03] `Connection: close` + `SetReadDeadline` em `503` do semáforo DoH (`internal/api/doh.go`):**
   Quando `a.dohSlots` está cheio (`doh.go:59-68`), `ServeDoH` responde `503 Service Unavailable` + `Retry-After: 1` **antes** de ler `h.Body`. Incluir `http.StatusServiceUnavailable` no `switch` de `writeDoHError` (ou passar um booleano `unreadBody` para `writeDoHError` / incluir `503`) de modo que o `503` pré-leitura feche a conexão HTTP/1.1 (`Connection: close` + `SetReadDeadline(time.Now())`) em vez de drenar o corpo. Adicionar teste em `internal/api/doh_test.go`.
4. **[BAIXO — 5C #5] Backoff exponencial e supressão de logs duplicados em `tsigKeyLookup.watch` (`cmd/udns-server/sync.go`):**
   Quando `Refresh` falha repetidamente, aplicar backoff exponencial (ex.: `250ms` -> `500ms` -> `1s` -> ... até `30s`, reiniciando para `250ms` após sucesso ou novo evento) e evitar emitir `Warn` idêntico a cada 250 ms (registrar na primeira falha e somente quando o erro mudar ou após intervalo periódico, com log ao recuperar). Adicionar teste em `cmd/udns-server/sync_test.go`.
5. **[BAIXO — 5C #6] Checagem de escopo `acme_only` antes de `422` em `createBatch` (`internal/api/rrsets.go`):**
   No loop de `createBatch`, se `r.identity.ACMEOnly && id.Type != 0`, verificar `r.allow(auth.WriteRecords, id)` antes de retornar achados de validação de `records`/`ttl`/`version` (`422`), para que um token `acme_only` tentando alterar um RRset fora do seu escopo receba imediatamente `403 credential_not_accepted`. Verificar todos os testes existentes (`internal/api/...`) e adicionar teste cobrindo lote `acme_only` com alvo não-ACME + payload inválido retornando `403 credential_not_accepted`.
6. **[BAIXO — 5A B-1, 5D #2, 5D #3 + preparação `0.3.5`]:**
   - `docs/dot-doh.md`: documentar o limite de concorrência DoH (`503 Service Unavailable` com `Retry-After: 1`) e a fila limitada para `DNS UPDATE` via DoH (`SERVFAIL` ao saturar).
   - `docs/configuration.md` e `deploy/examples/config.yaml`: explicitar que `https.acme.directory` exige `https://`; em `deploy/examples/config.yaml` (seção `log`), esclarecer no comentário que mesmo com `service: []` eventos `security` ainda vão para `stdout` (`D-0053`).
   - Atualizar exemplos de versão de `0.3.4` para `0.3.5` em `README.md`, `docs/cli.md`, `docs/docker.md`, `deploy/examples/compose.yaml`, `deploy/examples/compose-proxy.yaml` e `deploy/systemd/README.md`.

## Critérios de aceite

- Todos os testes em `internal/api/...`, `internal/mcp/...` e `cmd/udns-server/...` passando com `-race`.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
