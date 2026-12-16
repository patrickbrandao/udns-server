---
id: "161"
status: em-andamento
responsavel: agy/api-161
reservada-em: 2026-12-16
papel: api
fase: F3
spec: specs/009-api-http.md
depende-de: []
arquivos:
  - openapi.yaml
  - internal/api/openapi.json
  - internal/api/api.go
  - internal/api/routes.go
  - internal/api/status.go
  - internal/api/dnssec.go
  - internal/api/dnssec_test.go
  - internal/api/tsig.go
  - internal/api/tsig_test.go
  - internal/api/servers.go
  - internal/api/servers_test.go
  - internal/api/matrix_test.go
  - test/roles/matrix.go
  - test/roles/roles_test.go
  - web/src/api/schema.ts
  - docs/api.md
  - docs/dnssec.md
---

# Rotas F3 da API (chaves TSIG, servidores, estado de sincronização e `LostPrivate`)

## O que fazer

Ativar todas as 5 operações pendentes da F3 no contrato (`openapi.yaml`) e fechar os itens pendentes da API registrados em `tasks/ESTADO.md`:

1. **Chaves TSIG (`internal/api/tsig.go`, `specs/009` e `specs/013`):**
   - `GET /zones/{zone}/tsig-keys` (`listTsigKeys`, mínimo `editor`, sessão ou token; ordenado por nome, paginado por cursor, nunca expõe segredo).
   - `POST /zones/{zone}/tsig-keys` (`createTsigKey`, mínimo `editor`, **somente sessão**, `x-shows-secret: true`): gera segredo criptográfico (32 bytes para `hmac-sha256` padrão, 64 bytes para `hmac-sha512`), retorna em Base64 uma única vez, valida `name`, `algorithm`, `acme_only`, `acme_name` (relativo/pertencente à zona, exige `acme_only: true`), `expires_at`, recusa nome duplicado na zona com `409 name_in_use`, grava `store.KindTSIGKey` com `owner` = conta autenticada e `key_name = <name>.<zone>` (conforme `openapi.yaml`), conferindo permissão na vez de gravar.
   - `DELETE /zones/{zone}/tsig-keys/{key}` (`deleteTsigKey`, mínimo `editor`, **somente sessão**, exige `If-Match`, retorna `412 version_conflict` com `TsigKeyConflict` se mudou, `204` se removida).
2. **Servidores do grupo (`internal/api/servers.go`, `specs/008` e `specs/009`):**
   - Definir interface `SyncProvider` em `internal/api/` para consultar estado vivo do grupo (estado do servidor: `waiting`/`synchronized`/`behind`/`partial`/`isolated`, `peers_total`, `peers_connected`, `pending_batches`, avisos de sincronização e estado por peer para `GET /servers`), com comportamento seguro quando `nil` (servidor isolado/sozinho).
   - `GET /servers` (`listServers`, mínimo `administrator`, sessão ou token): lista servidores (`KindServer`) ordenados por nome com paginação por cursor, mesclando os dados persistidos no banco com o estado vivo do `SyncProvider` (`self`, `state`, `addresses`, `software`, `connected`, `since`, `last_confirmed_at`, `pending_batches`, `lag_ms`, `warnings`, `version`).
   - `DELETE /servers/{server}` (`removeServer`, mínimo `administrator`, sessão ou token, exige `If-Match`): recusa remover o próprio servidor com `409 own_server`, retorna `412 version_conflict` com `ServerConflict` se mudou, ou remove `KindServer` do banco (`204`).
   - Atualizar `GET /status` (`internal/api/status.go`) para refletir `SyncProvider` quando configurado (estado real, `peers_total`, `peers_connected`, `pending_batches`, avisos de sincronização como identidade duplicada, lote adiado, lote inválido, servidor removido/sem confirmar).
3. **Recuperação de chave privada perdida no DNSSEC (`tasks/ESTADO.md`, item da 127):**
   - Adicionar ao contrato (`openapi.yaml`) o campo booleano opcional `lost_private` (apenas para administrador, em `confirm-ds` e `confirm-ds-removed`, com aviso claro na descrição) para acionar `store.DNSSECChange.LostPrivate`, regenerar `internal/api/openapi.json` (`make contract-write`) e `web/src/api/schema.ts` (`go test ./web -run Contract -update-contract`), e cobrir em `internal/api/dnssec_test.go` e `docs/dnssec.md`.
4. **Matriz de papéis e `test/roles`:**
   - Remover `listTsigKeys`, `createTsigKey`, `deleteTsigKey`, `listServers` e `removeServer` da lista `pending` em `internal/api/matrix_test.go` e `pendingOperations` em `test/roles/matrix.go`, adicionando amostras e validações completas para todos os 12 atores (inclusive recusa de token em `POST`/`DELETE /tsig-keys`, recusa de viewer/editor em `/servers`, recusa de token ACME em `/tsig-keys` e `/servers`).
   - Atualizar `docs/api.md` com as rotas da F3.

## Critérios de aceite

- [ ] Todas as 5 rotas F3 (`listTsigKeys`, `createTsigKey`, `deleteTsigKey`, `listServers`, `removeServer`) implementadas, validadas contra `openapi.yaml` e cobertas na matriz de papéis (`internal/api/matrix_test.go` e `test/roles/matrix.go`).
- [ ] `POST`/`DELETE /zones/{zone}/tsig-keys` aceitam somente sessão; segredo TSIG nunca aparece em listagens, conflitos ou logs.
- [ ] `DELETE /servers/{server}` recusa remover o próprio servidor com `409 own_server`.
- [ ] `lost_private` alcança `store.DNSSECChange.LostPrivate` em `confirm-ds`/`confirm-ds-removed` somente para administrador, com contrato e `web/src/api/schema.ts` sincronizados.
- [ ] `make check` passa por inteiro (incluindo `contract`, `test/roles` unitários e `web-types`/`web-test`) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
