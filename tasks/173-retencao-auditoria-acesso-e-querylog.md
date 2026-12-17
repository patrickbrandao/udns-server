---
id: "173"
status: em-andamento
responsavel: agy/dados-173
reservada-em: 2026-12-17
papel: dados
fase: F4
spec: specs/004-dados-e-retencao.md
depende-de: []
arquivos:
  - internal/store/
  - internal/log/
  - docs/storage.md
  - CHANGELOG.md
---

# Retenção diária completa, persistência de auditoria/acesso/switches e leitura de query-log/debug

## O que fazer

Implementar a camada de armazenamento e logs da F4 cumprindo integralmente `specs/004-dados-e-retencao.md`, `specs/014-logs-e-metricas.md` e os contratos de `openapi.yaml` (`listAudit`, `listAccesses`, `getQueryLog`, `setQueryLog`, `setZoneQueryLog`, `listQueries`, `getDebug`, `setDebug`):

1. **Migração `0006_operation_logs_and_retention.sql` e APIs em `internal/store/`:**
   - Tabelas locais (não sincronizadas, nunca exportadas em snapshots nem em backups de `specs/015`):
     - `audit_log`: `id` (inteiro monotônico), `time` (ns UTC), `account`, `ip`, `origin`, `action`, `target`, `detail` (com índices para ordenação reversa por `id` e filtro por `account` e limpeza por `time`).
     - `access_log`: `id` (inteiro monotônico), `time` (ns UTC), `account` (opcional/vazio), `ip`, `method`, `route`, `status` (com índices para ordenação reversa, filtro por `account` e limpeza por `time`).
     - `local_switch`: `name` (`"query_log"` | `"debug"`), `enabled` (0/1), `until` (ns UTC opcional), `version` (inteiro monotônico para ETag/If-Match otimista!). Persiste entre reinícios para que switches com prazo desliguem sozinhos mesmo após reinício (`specs/014:97`).
   - Métodos em `internal/store`:
     - `RecordAudit(ctx, AuditEntry)` e `ListAudit(ctx, AuditFilter{Account, Cursor, Limit})` (mais novo ao mais antigo, paginação opaca segura).
     - `RecordAccess(ctx, AccessEntry)` e `ListAccess(ctx, AccessFilter{Account, Cursor, Limit})` (mais novo ao mais antigo).
     - `GetSwitch(ctx, name)` e `SetSwitch(ctx, name, expectedVersion, enabled, until)` com expiração automática baseada no relógio do store (se `enabled && until != nil && !now.Before(until)`, reporta efetivamente desligado!).
     - Suporte a `query_log` sincronizado por zona em `ZoneData` / `KindZone` (`QueryLogEnabled bool`, `QueryLogUntil *time.Time`, com `SetZoneQueryLog` ou `Edit` gravando na zona com verificação de `If-Match` / `ZoneVersion` e sincronizando normalmente entre servidores!).
     - Auxiliar limpo para `internal/backup` restaurar criando nova identidade (`ResetIdentityForNewGroup` ou opção em `Open`/`ImportSnapshot` que gera novo `ServerID` e `group_id` limpo, mantendo todas as zonas, DNSSEC, contas, permissões, tokens e TSIG keys, conforme `specs/015:43,45`).
2. **Rotina de retenção e limpeza diária (`internal/store/retention.go`):**
   - `Purge(ctx, RetentionOptions)` (e `RetentionReport` com contagens exatas de tudo o que foi apagado) + agendador diário em horário sorteado na partida (`specs/004:11`), que **nunca propaga exclusões para outros servidores** (`specs/004:12`):
     - Histórico das zonas (`retention.history`, padrão 90d) e conjuntos de zonas excluídas (`dropped_rrset`, 90d após a exclusão);
     - Alterações em `_acme-challenge` no histórico (`retention.acme_history`, padrão 7d);
     - Auditoria (`retention.audit`, padrão 365d) e acessos (`retention.access`, padrão 365d);
     - Lotes guardados para reenvio, marcas de exclusão (`tombstones`) e alterações em `reserve` (`retention.sync_min`, padrão 7d): só apaga quando **todos os servidores ativos da lista `KindServer` confirmaram** (recebendo mapa `confirmedByPeer` ou `minConfirmed` por origem) e após `sync_min`, **nunca** apagando lote ainda pedido em `MissingPrivate` nem reserva ainda ativa/nunca além da marca de exclusão da zona ou conta (`specs/004:44-46`, `tasks/ESTADO.md:575-576`);
     - Arquivos em `profiles/` (`retention.profiles`, padrão 7d) e arquivos temporários (`24h`) no diretório de dados (sem seguir symlinks!).
   - **Testes obrigatórios com avanço de relógio (`specs/004:93`):** cada linha da tabela de retenção com mecanismo no servidor deve ter teste unitário dedicado avançando o relógio e comprovando tanto a preservação antes do prazo quanto o expurgo após o prazo (e que a limpeza não gera lotes de sincronização!).
3. **Leitura de `query.log`, modo debug e verificação de segredos em `internal/log/`:**
   - Adicionar helper estruturado `LogQuery(...)` (todos os campos de `specs/014:49`: `client`, `port`, `transport`, `zone`, `name`, `qtype`, `rcode`, `size`, `duration_us`, `view`) e `LogDebug(...)` (requisições/respostas DNS decodificadas e API sem segredos).
   - Adicionar leitor paginado do mais novo ao mais antigo sobre os arquivos `query.log` (ativo + rotacionados na pasta `log.file.dir`), com filtro por `zone`, `cursor` e `limit`, retornando erro tipado `ErrQueryLogUnavailable` quando o destino `file` não está configurado para `log.query` (para a API responder `409 log_unavailable`, conforme `openapi.yaml:2198-2209`).
   - Adicionar teste dedicado que injeta senhas, tokens, segredos TSIG, segredos de grupo, chaves DNSSEC e chaves de backup conhecidas em logs de serviço, segurança, consulta e debug (em todos os destinos: arquivo, stdout, syslog) e comprova que **nenhum segredo aparece em texto claro** (`specs/004:94`, `specs/014:96`).

## Critérios de aceite

- [ ] Migração `0006` aplicada limpamente (inclusive em bancos migrados da `0005`), mantendo compatibilidade com `internal/store` e `internal/sync`.
- [ ] Cada prazo de `specs/004` coberto por teste de avanço de relógio; limpeza diária nunca propaga exclusões nem apaga lotes necessários a peers ou `MissingPrivate`.
- [ ] Leitor reverso paginado de `query.log` funcionando em arquivo ativo e rotacionados; teste de varredura de segredos em todos os destinos inclusive debug aprovado.
- [ ] Cobertura Linux `internal/store >= 90%`, `internal/log >= 70%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
