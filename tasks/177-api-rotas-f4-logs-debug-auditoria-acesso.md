---
id: "177"
status: em-andamento
responsavel: agy/api-177
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/014-logs-e-metricas.md
depende-de: ["173"]
arquivos:
  - internal/api/
  - test/roles/matrix.go
  - docs/api.md
  - CHANGELOG.md
---

# Rotas F4 da API (`query-log`, `debug`, `audit`, `access-log`) e matriz 43/43

## O que fazer

Ativar todas as 8 rotas F4 pendentes em `openapi.yaml` no pacote `internal/api/` e completar a matriz de papéis (`43/43` operações ativas, `0` pendentes em `test/roles/matrix.go`):

1. **Rotas F4 em `internal/api/` (100% conforme `openapi.yaml`):**
   - `PUT /api/v1/zones/{zone}/query-log` (`setZoneQueryLog`): liga/desliga registro de consultas da zona (sincronizado), `hours` opcional (`1..72` ou `null` para sem prazo), exige `If-Match` com a versão da zona (`428`/`412`), somente administrador (com permissão na zona ou global), registra auditoria! Também preencher `zone.query_log` real em `GET /zones` e `GET /zones/{zone}` (respeitando expiração automática de `until`).
   - `GET /api/v1/query-log` (`getQueryLog`) e `PUT /api/v1/query-log` (`setQueryLog`): estado local do servidor (`enabled`, `until`, `version` como ETag), `hours` obrigatório entre `1` e `72` ao ligar, `If-Match` exigido no `PUT`, somente administrador global, registra auditoria.
   - `GET /api/v1/query-log/entries` (`listQueries`): lê entradas de `query.log` (do mais novo ao mais antigo) com filtros `zone`, `cursor`, `limit`, retornando `409 log_unavailable` se `log.query` não grava em arquivo; somente administrador global.
   - `GET /api/v1/debug` (`getDebug`) e `PUT /api/v1/debug` (`setDebug`): modo debug local (`enabled`, `until`, `version` como ETag), `hours` obrigatório `1..72` ao ligar, `If-Match` exigido no `PUT`, somente administrador global, registra auditoria.
   - `GET /api/v1/audit` (`listAudit`): lista registros de auditoria do banco (mais novo ao mais antigo) com filtros `account`, `cursor`, `limit`, somente administrador global.
   - `GET /api/v1/access-log` (`listAccesses`): lista registros de acesso à API do banco (mais novo ao mais antigo, sem corpos) com filtros `account`, `cursor`, `limit`, somente administrador global.
2. **Gravação automática de `access_log`, `audit_log` e modo `debug` na API:**
   - Registrar em `access_log` toda requisição à API (`/api/...`, excluindo assets da interface web conforme `D-0053`: método, rota parametrizada sem valores sensíveis, conta ou `null`, IP do cliente resolvido, status HTTP).
   - Registrar em `audit_log` ações em contas, permissões, tokens, chaves TSIG, criação/exclusão de zonas, DNSSEC, remoção de servidores, query-log e debug (com IP, conta, origem, ação, alvo e detalhe sem segredos!).
   - Quando modo `debug` estiver ativo, emitir logs de debug das requisições/respostas da API (sem senhas, cookies, tokens, cabeçalhos `Authorization`, nem corpos contendo segredos!).
   - Expor em `GET /status` os avisos da F4 (`query_log_enabled`, `debug_enabled`, `backup_disabled` / `backup_failed`, `cert_renewal_failed` conforme `openapi.yaml` — conferir o enum de `Status.warnings` em `openapi.yaml`!).
3. **Matriz de papéis completa (`internal/api/matrix_test.go` e `test/roles/matrix.go`):**
   - Mover todas as 8 operações (`setZoneQueryLog`, `getQueryLog`, `setQueryLog`, `listQueries`, `getDebug`, `setDebug`, `listAudit`, `listAccesses`) de `pendingOperations` para `activeOperations` (total: **43/43 operações ativas × 12 atores = 516 checagens**!).
   - Conferir todas as respostas contra o contrato OpenAPI (`internal/api/contract`).
   - Atualizar `docs/api.md` e `CHANGELOG.md`.

## Critérios de aceite

- [ ] Todas as 43 operações de `openapi.yaml` ativas e validadas contra o contrato (`pendingOperations` vazio!).
- [ ] `access_log` e `audit_log` populados automaticamente sem vazar segredos; modo debug da API não vaza senhas/tokens/cookies.
- [ ] Matriz de papéis completa passa em `internal/api` e `test/roles`.
- [ ] Cobertura Linux `internal/api >= 85%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
