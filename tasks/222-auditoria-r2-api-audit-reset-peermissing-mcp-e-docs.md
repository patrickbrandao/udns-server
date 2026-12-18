---
id: "222"
status: em-andamento
responsavel: agy/api-222
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["219"]
arquivos:
  - cmd/udns-server/
  - internal/mcp/tools_ops.go
  - internal/mcp/mcp_test.go
  - docs/logs.md
  - docs/configuration.md
  - docs/docker.md
  - docs/mcp.md
  - docs/cli.md
  - README.md
  - deploy/examples/
  - deploy/systemd/README.md
---

# Auditoria Pós-F7 (Rodada 2 — `api`): `audit_log` em `admin reset-password` e `backup create`, `PeerMissingPrivate` em `retentionOptions`, MCP `ErrZoneName`, estabilidade e docs

## Contexto

Onda 2 de correções da Rodada 2 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `api`. Depende da tarefa **219 (`dados`)**, que expõe `(*sync.Engine).PeerMissingPrivate() []store.Version`.

## O que fazer

1. **[Médio — 2B M-01] Gravar entrada em `audit_log` em `udns-server admin reset-password <conta>` (`specs/010:78-79`):**
   - `specs/010:78-79`: *"`udns-server admin reset-password <conta>` define uma senha temporária. Exige acesso ao servidor e à pasta de dados, e fica na auditoria."*
   - Tanto no caminho online via `udns.sock` (`cmd/udns-server/local.go:106-120`) quanto no fallback offline (`cmd/udns-server/local.go:273-292`): persistir registro em `audit_log` via `RecordAudit(ctx, store.AuditEntry{Origin: string(store.SourceCLI), Action: "account.reset_password", Target: name, ...})` — **nunca** registrando a senha temporária nem hashes no `Detail`!
   - Adicionar testes em `cmd/udns-server/` comprovando a persistência em `audit_log` nos dois caminhos (online via `GET /api/v1/audit` e offline via `db.Audit`) e garantindo ausência da senha nos registros.

2. **[Médio — 2A #2b] Ligar `s.sync.PeerMissingPrivate()` em `retentionOptions` (`cmd/udns-server/f4.go:149-155`):**
   - Substituir a consulta local redundante `st.MissingPrivate(ctx, store.Version{}, 0)` em `cmd/udns-server/f4.go:149-155` por `s.sync.PeerMissingPrivate()` (já que `store.Purge` consulta `missingPrivate` local diretamente na transação em `internal/store/retention.go:215-221`, enquanto `opts.ProtectedBatches` serve para proteger lotes que peers conectados ainda pedem via `MissingPrivate`).
   - Atualizar `cmd/udns-server/f4_test.go` (`TestRetentionOptionsAndStop`) para provar que um lote pedido por um peer em `MissingPrivate` aparece em `opts.ProtectedBatches` mesmo quando `st1` local tem o segredo (`st1.MissingPrivate` vazio!).

3. **[Baixo — 2B B-02] Gravar entrada em `audit_log` em `udns-server backup create` (`specs/004:41`):**
   - Nos caminhos online (`cmd/udns-server/local.go:152-167`) e offline (`cmd/udns-server/cli_f4.go:550-580`), após criação bem-sucedida de backup manual via CLI, gravar registro em `audit_log` (`Origin: string(store.SourceCLI)`, `Action: "backup.create"`, sem segredos/chaves), com cobertura em teste.

4. **[Baixo — 2B B-01] Paridade de `notSignedText` no MCP para `dnssec.ErrZoneName` (`internal/mcp/tools_ops.go:110-118`):**
   - Tratar `errors.Is(err, dnssec.ErrZoneName)` em `internal/mcp/tools_ops.go:110-118` com mensagem coerente à de `internal/api/dnssec.go:146-147` (explicando o limite de 222 bytes para NSEC3 e sugerindo `NSEC`), com teste unitário em `internal/mcp/mcp_test.go`.

5. **[Baixo — 2C #1 e #2b] Estabilidade de testes em `cmd/udns-server/`:**
   - `cmd/udns-server/f4_test.go:896-914` (`TestF4LoggingSwitchesAndDebugMode`): substituir `time.Sleep(1300 * time.Millisecond)` fixo por `waitFor` determinístico consultando `GET /api/v1/query-log` até `enabled == false` antes de enviar a consulta `"after-expiry.invalid"`.
   - `cmd/udns-server/parts_test.go:788-803` (`TestServeOpenFailures`, subcaso `"TCP port in use"`): escolher uma porta TCP cujo número também esteja livre em UDP (tentando em laço com sondagem UDP) para eliminar flake caso outro processo/teste ocupe a mesma porta em UDP.

6. **[Baixo — 2D #2, #3, #5, #6, #7 & 2A #4] Polimentos de documentação e exemplos:**
   - `docs/logs.md:67,79`: explicitar que os arquivos estáticos da interface web (`/` e `/assets/*`) não são gravados no `access_log` (apenas chamadas da API HTTP `/api/v1/...` feitas pela web/clientes e `/mcp`), alinhando com `docs/api.md:187-188` e `docs/web-interface.md:450-451`.
   - `docs/configuration.md:215`: indicar que a recarga de certificado via `SIGHUP` aplica-se tanto quando `https.listen` está ativo quanto quando apenas `dot.listen` está ativo.
   - `docs/configuration.md:260` e `deploy/examples/config.yaml:140`: ajustar a explicação de 1/10 de `1GB` para `10%` (`102.4 MiB`, evitando arredondamento impreciso `100 MB`).
   - `docs/docker.md:26`: incluir a porta DoT `2853` no resumo de portas da imagem.
   - `docs/mcp.md:41,48`: usar linguagem de operador (`zones: null` / all zones) em vez do campo interno Go `AllZones: true`.
   - `README.md:6`, `docs/cli.md:471,482`, `deploy/examples/{direct,host-network,traefik}/` e `deploy/systemd/README.md`: atualizar referências de versão `0.3.0` para `0.3.2` (versão de lançamento pós-Rodada 2).

## Critérios de aceite

- [ ] `udns-server admin reset-password` grava entrada em `audit_log` (online e offline, sem vazar senha) e passa em teste.
- [ ] `retentionOptions` usa `s.sync.PeerMissingPrivate()`, provado em teste.
- [ ] `udns-server backup create` grava entrada em `audit_log` (online e offline), `notSignedText` trata `dnssec.ErrZoneName`, e `f4_test.go`/`parts_test.go` estabilizados (`10/10` `-race`).
- [ ] Todos os docs e exemplos atualizados, 100% em inglês e sem links quebrados (`test/containers` 100% verde).
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
