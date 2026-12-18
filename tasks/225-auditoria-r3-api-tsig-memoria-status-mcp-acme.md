---
id: "225"
status: em-andamento
responsavel: agy/api-225
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - cmd/udns-server/
  - internal/api/
  - internal/mcp/
  - internal/cert/
  - deploy/systemd/udns-server.service
---

# Auditoria Pós-F7 (Rodada 3 — `api`): cache TSIG em memória (RF-03), escopo de token em `/status`, `access_log` assíncrono no MCP e endurecimentos

## Contexto

Correções da Rodada 3 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.2` (`7c97c26`) pertencentes ao papel `api`.

## O que fazer

1. **[Alto — 3A A1] Eliminar acesso ao SQLite em consultas DNS com TSIG (`cmd/udns-server/sync.go`, `specs/001:15` RF-03):**
   - Hoje `tsigKeyLookup.LookupTSIGKey` (`cmd/udns-server/sync.go:208-252`) consulta SQLite (`l.db.Items` + `l.db.Private` + AES-256-GCM) diretamente no caminho quente de `QUERY + TSIG` (em `udpReaders`/`tcpWorkers`/DoH, antes do rate limiter), violando `specs/001:15` (*"as respostas DNS saem da memória; nenhuma consulta DNS acessa o banco"*) e criando vetor de DoS sobre o pool SQLite.
   - Substituir a leitura direta no SQLite dentro de `LookupTSIGKey` por um **snapshot atômico em memória (`atomic.Pointer`)** de chaves TSIG ativas (já decifradas em `dns.TSIGKey` e indexadas por nome em minúsculas, resolvendo colisões de forma determinística igual à lógica atual e respeitando `expires_at` / `PrivateMissing` / estado `waiting`), atualizado na inicialização, em toda mudança do store (`Subscribe` / `onStoreChange`), após `FirstCopyDone` e após `Restore`!
   - Garantir:
     - `LookupTSIGKey` faz **ZERO** chamadas ao SQLite (100% leitura atômica lock-free em memória);
     - Quando uma chave TSIG é criada, atualizada, expirada ou removida (localmente ou via sincronização), o cache em memória é atualizado automaticamente (conferir também no teste que `UpdateHandler` continua validando autorização na transação de escrita);
     - Zerar/limpar buffers temporários quando aplicável e manter `TestServeDNSUpdateAndTSIG` + `TestReloadSyncAndTSIGLookupEdgeCases` 100% verdes, adicionando teste específico provando que `LookupTSIGKey` responde com zero acessos ao banco (ex.: mesmo com store fechado/simulado ou contador de leituras = 0) e reflete criação/remoção/expiração!

2. **[Médio — 3B M1] Corrigir bypass de escopo de token em `GET /api/v1/status` (`internal/api/status.go:103`):**
   - Substituir `if !r.identity.Account.Administrator` por `if r.caller.Check(r, auth.Request{Action: auth.ManageServer}) != nil`, de modo que tokens `viewer`, `editor` ou `administrator` restritos a zonas específicas de uma conta administradora recebam `missing_secrets: 0` e `warnings: []` (`D-0053:282,302,364`).
   - Adicionar testes em `internal/api/` cobrindo tokens `viewer`, `editor` e `administrator` com lista de zonas emitidos por conta administradora (devem ocultar `missing_secrets` e `warnings`), além de token `administrator` global (todas as zonas) e sessão de admin (devem exibir avisos sanitizados).

3. **[Médio — 3C #1 / 3B B8] Tornar `access_log` do MCP assíncrono em lote (`internal/mcp/`, `cmd/udns-server/api.go`):**
   - Substituir `s.Store.RecordAccess(...)` síncrono em `internal/mcp/mcp.go:180, 442-462` por fila em anel assíncrona em lote (`accessQueueCap = 4096`, `accessBatchMax = 64`, `accessFlushDelay = 25ms`, usando `RecordAccessBatch` quando disponível com fallback seguro, worker lazy auto-encerrável e `FlushAccess(ctx)` chamado no shutdown em `cmd/udns-server/api.go` — seguindo exatamente o desenho validado de `internal/api/logs.go`!).
   - No caminho não-POST (`internal/mcp/mcp.go:205-207`), chamar `s.recordAccess` antes de liberar `v.done()` (agora enfileiramento não-bloqueante em O(1) RAM), garantindo que `activeRequests` proteja integralmente o handler.
   - Adicionar teste em `internal/mcp/` provando gravação em lote assíncrona, `FlushAccess`, não-bloqueio sob writer lento e contabilização em `access_log` (e manter `make mcp` / testes `internal/mcp` 100% verdes).

4. **[Baixo — 3B B1, B2, B4, B9, 3C #2, #3 e 3A B3] Endurecimentos e polimentos:**
   - `cmd/udns-server/f4.go:278-309` (`checkSwitchExpiry`): manter a desativação imediata no responder DNS, mas se `GetSwitch`/`SetSwitch` falhar transitoriamente no banco, reter flag de retentativa para o próximo tick (sem perder o desligamento persistente), e passar o estado desabilitado (`Enabled: false`) para `apiSrv.NotifySwitch`.
   - `internal/api/site.go:16`: normalizar o caminho com `path.Clean("/"+r.URL.Path)` antes de comparar com `dohPath` (`/dns-query`) para que `//dns-query` e `/x/../dns-query` não caiam em `index.html`, com teste unitário.
   - `internal/api/zones.go:246`: adicionar guarda `c.Index >= 0` antes de indexar `names[c.Index/setsOfZone]`.
   - `internal/mcp/tools_records.go:522`: inicializar `conflicts := make([]view, 0, len(ce.Conflicts))` para sempre serializar `[]` (nunca `null`).
   - `internal/cert/acme_client.go` & `acme.go`:
     - Em `parseRetryAfter`, limitar `secs` (ex.: `if secs > int(maxPollWait/time.Second) { return maxPollWait }`) **antes** de multiplicar por `time.Second`, eliminando overflow de `int64`, com teste unitário!
     - Em `acme.go`, impor teto explícito em `len(order.Authorizations)` (ex.: `maxOrderAuthorizations = 100`) com teste unitário.
     - Em `acme_client.go`, validar mesma origem (`scheme` + `host` case-insensitive) nas URLs retornadas pelo diretório/ordem/redirects ACME em relação à URL de diretório configurada (conferindo compatibilidade total com `internal/cert/acme_test.go` e Pebble).
   - `deploy/systemd/udns-server.service:21`: atualizar comentário para listar também a porta `853` (`ports 53, 80, 443 and 853`).

## Critérios de aceite

- [ ] `LookupTSIGKey` opera 100% em memória via snapshot atômico (0 acessos ao SQLite), atualizado dinamicamente e provado em teste.
- [ ] `GET /api/v1/status` usa `auth.ManageServer`, testado com tokens `viewer`, `editor`, `administrator` restrito e `administrator` global de conta admin.
- [ ] MCP grava `access_log` de forma assíncrona em lote (`RecordAccessBatch` + `FlushAccess` no shutdown), provado em teste.
- [ ] Todos os endurecimentos baixos (`checkSwitchExpiry`, `site.go` `/dns-query`, `zones.go`, `tools_records.go`, `acme_client.go`/`acme.go`, `udns-server.service`) implementados e testados.
- [ ] `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
