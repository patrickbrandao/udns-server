# 255 — Auditoria R11 (api): causa e `LevelError` nos erros internos MCP, liberação antecipada de `dohGate`, `cert.readFile` regular, log `geoipHolder` e docs `0.3.10`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/mcp/mcp.go`
  - `internal/mcp/protocol.go`
  - `internal/mcp/mcp_test.go`
  - `internal/api/doh.go`
  - `internal/api/doh_test.go`
  - `internal/cert/cert.go`
  - `internal/cert/cert_test.go`
  - `cmd/udns-server/geoip.go`
  - `cmd/udns-server/f6_f7_test.go`
  - `README.md`
  - `docs/dot-doh.md`
  - `docs/backup.md`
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

Achado Médio (`11B B-01`) + Baixos (`11C B2`, `11A #5`, `11B B-03`, `11D #3`, `11D #4` + exemplos `0.3.10`) da Rodada 11 (`D-0052`) sobre `v0.3.9` (`e57d687`):

1. **[MÉDIO — 11B B-01] Erros internos em `tools/call` e `tools/list` do MCP não registram `p.cause` nem `LevelError` no log (`internal/mcp/protocol.go:215-219, 252-262`, `mcp.go:432-442`):**
   - `problem.go:151,166,186` promete `"The server failed. Its log has the cause."`, mas `tools/call` só salvava `r.toolErrCode = p.code` (logando em `LevelInfo` sem `ulog.Err(p.cause)`), e `tools/list` nem preenchia `r.toolErrCode` nem `p.cause`.
2. **[BAIXO — 11C B2] `dohGate` mantido durante `w.Write(reply)` (`internal/api/doh.go:114-167`):**
   - Liberar o slot imediatamente após `RespondDoH` retornar (antes de `w.Write(reply)`), mantendo `defer release()` idempotente para retornos antecipados.
3. **[BAIXO — 11A #5] `cert.readFile` (`internal/cert/cert.go:298-309`):**
   - Validar `os.Stat(path)` -> `Mode().IsRegular()` antes de `os.Open(path)` para evitar bloqueio em FIFOs mantendo suporte a symlinks atômicos de certificados.
4. **[BAIXO — 11B B-03] Log `Warn` duplicado em `geoipHolder.Reload` (`cmd/udns-server/geoip.go:111-116`):**
   - `cur.SetFile(newFile)` já registra o aviso formatado via `handleErrorLocked`; remover o segundo `Warn` redundante que também vazava o caminho bruto do erro de `os.Open`.
5. **[BAIXO — 11D #3, #4 + exemplos `0.3.10`]:**
   - `docs/dot-doh.md`: esclarecer que `Connection: close` no `503` do DoH aplica-se a HTTP/1.1 (`ProtoMajor == 1`) e mencionar o `dotHandshakeGate` (`8` por origem `/32`/`/56`, `64` globais).
   - `docs/backup.md:16`: corrigir `"API token secrets"` para `"API token hashes"`.
   - Atualizar exemplos `0.3.9` -> `0.3.10` em `README.md`, `docs/cli.md`, `docs/docker.md`, `docs/logging.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/{.env.example,README.md,docker-compose.yml}`.

## O que fazer

1. **Corrigir log de erros internos do MCP (`internal/mcp/protocol.go`, `mcp.go`, `mcp_test.go`):**
   - Adicionar `toolErrCause error` e `toolErrStatus int` em `request` (junto a `toolErrCode`).
   - Em `handleToolsCall`: quando `runTool` retornar erro, registrar `r.toolErrCode = p.code`, `r.toolErrStatus = p.status`, `r.toolErrCause = p.cause` (e se `toolSuccessResult` retornar `IsError: true`, usar `code="internal_error"`, `status=http.StatusInternalServerError` e a causa).
   - Em `handleToolsList`: quando `s.allowedTools(r)` falhar, registrar `r.toolErrCode = p.code`, `r.toolErrStatus = p.status`, `r.toolErrCause = p.cause` antes de retornar `rpcErrReply(...)`.
   - Em `logRequest`: quando `p == nil && r.toolErrCode != ""`:
     - anexar `ulog.String("code", r.toolErrCode)`;
     - se `r.toolErrStatus >= 500` (ou `r.toolErrCause != nil && r.toolErrStatus >= 500`): anexar `ulog.Err(r.toolErrCause)` quando `r.toolErrCause != nil` e elevar `level = ulog.LevelError` (espelhando exatamente o ramo HTTP `p != nil && status >= 500`!).
   - Expandir testes em `internal/mcp/mcp_test.go` comprovando que:
     - erros cliente (`not_found`, `forbidden`) continuam em `LevelInfo` com `code` e sem `error`;
     - erros internos em `tools/call` (ex.: `internal_error` / `storage_unavailable` / `ErrIO`) E em `tools/list` (falha em `allowedTools`) logam em **`LevelError`** contendo `code` **e** a causa (`error`)!
2. **Liberar `dohGate` antes de `w.Write(reply)` (`internal/api/doh.go`, `doh_test.go`):**
   - Chamar `release()` logo após `RespondDoH` retornar (antes de escrever a resposta HTTP), mantendo `defer release()` (já idempotente via `sync.Once`) para saídas antecipadas. Adicionar verificação em `internal/api/doh_test.go` garantindo que o slot já está livre quando `ResponseWriter.Write` é invocado.
3. **Validar `IsRegular()` em `cert.readFile` (`internal/cert/cert.go`, `cert_test.go`):**
   - Verificar `info, err := os.Stat(path)` -> `!info.Mode().IsRegular()` antes de `os.Open(path)` (preservando symlinks para arquivos regulares, rejeitando diretórios/FIFOs). Adicionar teste em `internal/cert/cert_test.go` cobrindo symlink válido e não-regular (ex.: diretório ou FIFO em Unix).
4. **Eliminar `Warn` duplicado em `geoipHolder.Reload` (`cmd/udns-server/geoip.go`, `f6_f7_test.go`):**
   - Remover o segundo `h.log.Warn(...)` após `cur.SetFile(newFile)` (deixando o log estruturado único do `Watcher.SetFile`), e atualizar `TestGeoIPHolderReloadPreservesValidDB` para verificar o aviso único emitido pelo watcher (sem duplicação!).
5. **Docs e exemplos `0.3.10` (100% em inglês):**
   - Atualizar `docs/dot-doh.md`, `docs/backup.md` e os exemplos de versão `0.3.9` -> `0.3.10`.

## Critérios de aceite

- `go test -race -count=1 ./internal/mcp/... ./internal/api/... ./internal/cert/... ./cmd/udns-server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
