---
id: "212"
status: em-andamento
responsavel: agy/api-212
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/api/
  - internal/mcp/
  - internal/config/
  - internal/cert/
  - internal/log/
  - deploy/
  - README.md
  - docs/api.md
  - docs/cli.md
  - docs/configuration.md
  - docs/docker.md
  - docs/installation.md
  - docs/logging.md
  - docs/logs.md
  - docs/mcp.md
---

# Auditoria Pós-F7 (Rodada 1 — `api`, Onda A): `/status` admin-only, MCP `query_log` + `access_log`/`audit_log`, ACME+DoT, `cert_test` flake, `deploy/` e docs

## Contexto

Correção dos achados da Rodada 1 da Auditoria Pós-F7 (`D-0052`) em `internal/api/`, `internal/mcp/`, `internal/config/`, `internal/cert/`, `internal/log/`, `deploy/`, `README.md` e `docs/`.
(Nota: `cmd/udns-server/` e `Dockerfile` ficam para a tarefa 213 da Onda B logo em seguida, para evitar dependência de `PeerConfirmed()` da tarefa 210 e sobreposição com `test/containers/`.)

## O que fazer

1. **[Alta — 1B #1 & Média — 1C #1] Restringir `warnings` e `missing_secrets` em `GET /api/v1/status` a administradores e sanitizar detalhes (`internal/api/status.go`, `accounts_test.go`, `views_test.go`):**
   - Conforme `D-0053:364` (*"avisos do servidor e segredos que faltam só aparecem para administradores"*) e `openapi.yaml:3569`:
     - Só preencher `s.MissingSecrets` (deixar `0` para não-admins) e só preencher `s.Warnings` (deixar `[]` vazio para não-admins) quando `r.identity.Account.Administrator` for verdadeiro!
     - Para administradores, higienizar os detalhes de `certificate_not_renewed` e `backup_failed` em `internal/api/status.go`: NÃO expor `cs.LastError` / `bs.LastError` brutos (que contêm caminhos do host como `/etc/udns/...`, URLs/chaves de bucket S3 e corpos HTTP brutos do provedor S3) — usar mensagem descritiva segura apontando para o log do servidor (ex.: `"The server TLS certificate could not be renewed or reloaded. The server log has the cause."` e `"The latest backup attempt failed. The server log has the cause."`), alinhado com `writes_stopped` e `geoip_unavailable`!
   - Atualizar `internal/api/accounts_test.go` e `internal/api/views_test.go` (e `logs_test.go` se testar detalhes de `backup_failed`/`certificate_not_renewed`) provando que:
     - `viewer` e `editor` recebem `missing_secrets: 0` e `warnings: []` mesmo quando há `no_administrator`, `writes_stopped`, `backup_failed`, `certificate_not_renewed` ou `geoip_unavailable`;
     - `administrator` recebe todos os avisos ativos e `missing_secrets`, sem vazamento de caminhos do sistema de arquivos, chaves/URLs S3 ou corpos HTTP brutos.

2. **[Alta — 1B #2 & Média — 1C #2] Corrigir `query_log` no MCP `list_zones` e `get_zone` (`internal/mcp/tools_zones.go`, `tools_test.go`):**
   - Em `viewZone` (`tools_zones.go:155-168`): preencher `QueryLog: toggle{Enabled: z.QueryLogEnabled, Until: z.QueryLogUntil}` (igual a `internal/api/zones.go:48`).
   - Em `toolListZones` (`tools_zones.go:266`): corrigir o filtro invertido de `(logged == nil || !*logged)` para `(logged == nil || z.QueryLogEnabled == *logged)`.
   - Adicionar testes em `internal/mcp/tools_test.go` validando `get_zone` e `list_zones` com `query_log: true`, `query_log: false` e omitido, sobre zonas com `query_log` ligado e desligado.

3. **[Alta — 1B #3] Persistir `access_log` e `audit_log` no servidor MCP (`internal/mcp/mcp.go`, `tools_zones.go`, `mcp_test.go`):**
   - Conforme `specs/012:45` (*"Os mesmos registros de acesso e histórico da API"*):
     - Adicionar à interface `mcp.Store` os métodos de registro de acesso e auditoria (ex.: `RecordAccess(ctx context.Context, entry store.AccessEntry) error` e `RecordAudit(ctx context.Context, entry store.AuditEntry) error` — verificar os nomes/assinaturas exatos já implementados por `*store.Store` em `internal/store/ops.go` para que `*store.Store` continue satisfazendo `mcp.Store` automaticamente sem precisar alterar `cmd/udns-server/`!).
     - Em `ServeHTTP` (`internal/mcp/mcp.go`): gravar `access_log` para toda requisição ao `/mcp` (incluindo falhas de autenticação/autorização `401`/`403`, com `IP`, `Account`, `Method`, `Route: "/mcp"`, `Status`, `Time`).
     - Em `toolCreateZone` e `toolDeleteZone` (`internal/mcp/tools_zones.go`): gravar `audit_log` (`Action: "zone.create"` / `"zone.delete"`, `Origin: store.SourceMCP`, `Target`, `Account`, `IP`, `Time`).
   - Adicionar testes em `internal/mcp/` verificando que requisições MCP (válidas e recusadas) persistem em `access_log` e que `create_zone`/`delete_zone` persistem em `audit_log` com `origin == "mcp"`.

4. **[Alta — 1D D-03] Recusar `https.acme.enabled: true` sem `http.listen` nem `https.listen` (`internal/config/validate.go`, `keys_test.go`, `docs/configuration.md`, `docs/cli.md`):**
   - Em `internal/config/validate.go:139-141`: quando `h.ACME.Enabled` for verdadeiro, exigir `h.Listen != "" || l.cfg.HTTP.Listen != ""` (pois ACME só realiza desafios `http-01` em `http.listen` ou `tls-alpn-01` em `https.listen`, nunca na porta DoT!). Se apenas `dot.listen` estiver configurado sem `http.listen` nem `https.listen`, retornar erro claro explicando que ACME precisa de `http.listen` (HTTP-01) ou `https.listen` (TLS-ALPN-01).
   - Atualizar testes em `internal/config/` e texto em `docs/configuration.md:143` e `docs/cli.md:72`.

5. **[Baixa — 1A #7] Mapear `dnssec.ErrZoneName` (> 222 bytes com NSEC3) para `422 invalid_request` na API (`internal/api/problem.go`, `dnssec.go`, `dnssec_test.go`):**
   - Em `internal/api/problem.go:161-165`: quando `errors.Is(err, dnssec.ErrZoneName)`, responder `422 invalid_request` (em vez de `503 overloaded`) explicando que zonas com nome acima de 222 bytes requerem `denial: "nsec"`.
   - Em `internal/api/dnssec.go:140-148` (`notSignedText`): distinguir `dnssec.ErrZoneName` com mensagem clara sugerindo NSEC.
   - Adicionar teste em `internal/api/dnssec_test.go` ativando DNSSEC (padrão NSEC3) em zona > 222 bytes verificando `422 invalid_request` e sucesso ao usar `denial: "nsec"`.

6. **[Baixa — 1C #4] Guarda `nil` em `internal/api/listen.go:170`:**
   - Alterar `&& !s.trusted(c.peer)` para `&& (s.trusted == nil || !s.trusted(c.peer))` com teste unitário em `internal/api/listen_test.go`.

7. **[Flake 2 — 1C] Estabilizar `TestFileReloadFailureRecoverySameMtimeAndWatch` (`internal/cert/cert_test.go:333-360`):**
   - Eliminar a corrida do ticker de 15 ms entre `write(certPath, "corrupted pem 2")` e `f.Reload()` (por exemplo, iniciar `f.Watch` somente após `f.Reload()` já ter gravado `f.lastErrorText`, e gravar arquivo atomicamente via temp+rename em `write` para evitar leitura truncada durante tick). Comprovar `20/20` `-race`.

8. **[Docs, Deploy e Logs — 1D D-01, D-02, D-04..D-11, 1C #3, 1A #6b, 1B #6]:**
   - `docs/api.md:14`: remover `"https.acme is not in this version yet"` e descrever `https.acme` ativo.
   - `docs/logs.md`: corrigir `udns_log_dropped_total` (`l. 15`) para `udns_log_queue_dropped_total` e `udns_log_destination_dropped_total`; esclarecer `qtype` (no arquivo `query.log`) vs `type` (no JSON de `GET /api/v1/query-log/entries`); adicionar seção sobre ajuste de prazos de retenção considerando **Marco Civil da Internet (art. 15, >= 6 meses)** e **LGPD** (`specs/004:88-91`).
   - `docs/logging.md:23, 269-270`: corrigir `duration_ms` para `duration_us` (microssegundos em logs de consulta, mantendo nota clara sobre unidades); atualizar `internal/log/limits_test.go:403` e traduzir os 3 comentários PT de `internal/log/logger.go:48-49, 329` para inglês.
   - `docs/configuration.md:260` e `deploy/examples/config.yaml:139`: esclarecer que `log.file.max_size` é o limite **total da pasta de logs** e cada arquivo rotaciona em **1/10** (`100 MB` para `1GB`), e acrescentar nota de retenção Marco Civil / LGPD em `retention.access`.
   - `docs/mcp.md`: documentar explicitamente que `delete_zone` exige token de administrador global (`AllZones: true`) + `confirm_zone` como salvaguarda extra para clientes de IA (diferente de `DELETE /api/v1/zones/{zone}` que aceita administrador da zona).
   - `README.md`: atualizar para `v0.3.0` (incluindo Views/GeoIP da F6 e DoT/DoH da F7 em `## Features`, removendo F6/F7 de `Next releases`).
   - `docs/installation.md`: remover `"planned in phase F6"`, incluir porta DoT (`853`/`2853`) e DoH (`/dns-query`).
   - `docs/docker.md`: remover frase obsoleta `l. 277` e atualizar versões ilustrativas antigas (`0.0.1`/`0.0.2` -> `0.3.0`).
   - `docs/cli.md`: corrigir âncora quebrada `[GeoIP](views.md#geoip-database)` -> `[GeoIP](views.md#geoip-database-mmdb)` (`l. 71`), `/api` -> `/api/v1` (`l. 74`), e versões ilustrativas `0.0.1` -> `0.3.0`.
   - `deploy/examples/{direct,traefik,host-network}/{docker-compose.yml,.env.example,README.md}` e `deploy/systemd/README.md`: atualizar `CONTAINER_VERSION` / referências de `0.1.0` para `0.3.0`, remover `"planned in phase F6"`, incluir `geoip.file` na lista `SIGHUP` de `deploy/systemd/README.md`, e adicionar `ipc: none` + `ulimits.msgqueue: 0` no serviço `traefik` em `deploy/examples/traefik/docker-compose.yml` (`specs/003:70`).

## Critérios de aceite

- [ ] Todos os 8 blocos acima implementados com testes unitários dedicados (incluindo `20/20` `-race` em `TestFileReloadFailureRecoverySameMtimeAndWatch`).
- [ ] `make contract`, `make lint` (3 plataformas), `make test` (darwin + Linux `-race`) e `make check` completo aprovados (verificando também `test/containers` unit tests sobre `deploy/examples/*`!).
- [ ] Tarefa removida no commit da entrega e Definition of Done (specs/002) atendida.
