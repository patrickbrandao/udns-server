---
id: "229"
status: em-andamento
responsavel: agy/api-229
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - cmd/udns-server/
  - internal/api/
  - internal/auth/manager.go
  - internal/auth/access_test.go
  - internal/config/validate.go
  - internal/config/keys_test.go
  - internal/mcp/mcp_test.go
  - README.md
  - docs/cli.md
  - docs/docker.md
  - deploy/examples/
  - deploy/systemd/README.md
---

# Auditoria Pós-F7 (Rodada 4 — `api`): preservar snapshot TSIG em erro transitório, orçamento de concorrência DoH, validação HTTPS ACME e endurecimentos

## Contexto

Correções da Rodada 4 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.3` (`89fa33f`) pertencentes ao papel `api`.

## O que fazer

1. **[Médio — 4A M-1 e Baixo — 4B #6] Preservar snapshot TSIG em erros transitórios de `l.db.Private` e retentar no watcher (`cmd/udns-server/sync.go`, `sync_test.go`):**
   - Em `tsigKeyLookup.Refresh` (`cmd/udns-server/sync.go:374-378`): fazer `continue` **apenas** quando `errors.Is(err, store.ErrNotFound)`, `errors.Is(err, store.ErrPrivateMissing)`, `errors.Is(err, store.ErrSecretDamaged)` ou `(err == nil && len(secret) == 0)`. Para qualquer outro erro (`context.DeadlineExceeded`, `context.Canceled`, `store.ErrClosed`, `store.ErrIO`, etc.), chamar `clear(secret)` e **retornar `err`** preservando o snapshot anterior `l.snap` intacto!
   - Em `tsigKeyLookup.watch` (`cmd/udns-server/sync.go:292-312`): se `Refresh` retornar erro transitório, agendar uma retentativa temporizada curta (ex.: `time.NewTimer`, cancelável por `ctx.Done()`, resetada em sucesso) para reconciliar o cache sem depender de uma próxima mutação no store!
   - Adicionar teste em `cmd/udns-server/sync_test.go` comprovando que erro transitório em `Private` preserva o snapshot anterior (chaves continuam funcionando!) e que o watcher se recupera automaticamente no retry.

2. **[Médio — 4C #1b] Orçamento de concorrência/memória no endpoint DoH (`internal/api/doh.go`, `api.go`, `doh_test.go`):**
   - Limitar requisições DoH concorrentes em voo no `api.Server` (semáforo com capacidade `dohMaxConcurrent = 64`, mantendo o teto de buffers em voo em `<= 8 MiB` como TCP/DoT) **antes** de chamar `readDoHPost` (`io.ReadAll` de até 64 KiB) e `RespondDoH`!
   - Quando o semáforo estiver saturado, responder imediatamente `HTTP 503 Service Unavailable` com `Retry-After: 1` sem alocar buffers de leitura.
   - Adicionar teste em `internal/api/doh_test.go` provando que ao saturar os 64 slots simultâneos, a 65ª requisição retorna `503` com `Retry-After` sem bloquear nem ler o corpo, e após liberação volta a `200`.

3. **[Baixo — 4B #2] Exigir `https://` em `https.acme.directory` na validação de config (`internal/config/validate.go`, `keys_test.go`):**
   - Em `validateACME` (`internal/config/validate.go:128-145`): quando `https.acme.enabled: true` e `https.acme.directory != ""`, exigir esquema `https://` para que `udns-server config check` rejeite `http://` de forma idêntica a `serve` (`cert.NewACME`), com teste unitário em `internal/config/keys_test.go`.

4. **[Baixo — 4B #5] Paridade de `localReadyz` com `BodyWritesStopped` (`cmd/udns-server/local.go:126-135`):**
   - Quando `s.health.Ready()` é `true` e `s.health.WritesStopped()` é `true`, incluir a segunda linha `metrics.BodyWritesStopped` (idêntico a `internal/metrics/http.go:121-123`), com cobertura em teste.

5. **[Baixo — 4C #3] Evitar SHA-256 em tokens malformados (`internal/auth/manager.go:285-287`, `access_test.go`):**
   - Checar `id := tokenID(value); if id == "" { return Token{}, ErrInvalid }` **antes** de calcular `digestOf(value)` (SHA-256), evitando desperdício de CPU em rajadas não autenticadas antes de `rate.begin()`.

6. **[Baixo — 4C #6a e rev-225 #2, #3, #4] Endurecimentos e asserções de teste:**
   - `internal/api/api.go:177`: clonar `proxies` (`slices.Clone(proxies)`) em `SetTrustedProxies` antes de guardar no `atomic.Pointer`.
   - `cmd/udns-server/f4_test.go:118-126` (`TestCheckSwitchExpiryTransientDBRetry`): verificar explicitamente o estado de debug em `apiSrv` após os Ticks 1 e 2.
   - `internal/api/zones_test.go:529-553` (`TestCreationProblemNegativeIndex`): usar `Index: -3` e duas zonas distintas em `names` para matar a remoção de `c.Index >= 0 &&`.
   - `internal/mcp/mcp_test.go:892-981` (`TestMCPAccessLogAsyncBatching`): usar `select` com timeout em `<-started` para evitar deadlock até o timeout global caso `RecordAccessBatch` não seja chamado.

7. **[Baixo — 4D B1 / 4A B3] Alinhar referências de versão para `0.3.4`:**
   - Atualizar `0.3.2` -> `0.3.4` em `README.md:6`, `docs/cli.md:471,482,506`, `docs/docker.md:175,296,299`, `deploy/examples/{direct,host-network,traefik}/{.env.example,docker-compose.yml,README.md}` e `deploy/systemd/README.md:20`.

## Critérios de aceite

- [ ] `tsigKeyLookup.Refresh` preserva snapshot anterior em erro transitório de `Private` e `watch` retenta automaticamente, provado em teste.
- [ ] DoH em `internal/api/doh.go` limita concorrência em 64 slots (`<= 8 MiB`) antes de ler corpo, retornando `503` + `Retry-After` sob saturação, provado em teste.
- [ ] Todos os endurecimentos baixos (`validateACME` `https://`, `localReadyz` `BodyWritesStopped`, `tokenID` antes de SHA-256, `slices.Clone` em `SetTrustedProxies`, testes endurecidos e versões `0.3.4`) implementados e testados.
- [ ] `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
