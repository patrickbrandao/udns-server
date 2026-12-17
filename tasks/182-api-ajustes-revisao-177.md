---
id: "182"
status: em-andamento
responsavel: agy/api-182
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos:
  - internal/api/
---

# Fechar achados da revisão 177 em `internal/api/`

## O que fazer

Corrigir todos os achados da revisão independente da tarefa 177 (`c6be6fa`):

1. **[Médio] Evitar panic (`nil pointer dereference`) no fallback `!ok` de `setZoneQueryLog` (`internal/api/logs.go:183-195`):**
   - Quando `a.Store.ZoneInfo(r.zone)` retorna `!ok` após `SetZoneQueryLog` confirmar (ex.: zona removida concorrentemente entre o commit e a leitura), retornar `viewZone(z, r.role, nil)` (igual `createZones` em `internal/api/zones.go:225`) em vez de chamar `a.zoneOf(r, z, r.role)` (que chama `z.Challenges()` em `copy == nil`).
   - Adicionar teste unitário cobrindo o fallback `!ok` sem panic (e falhando caso `a.zoneOf` volte a ser chamado com `copy == nil`).
2. **[Baixo] Fortalecer `TestAPIDebugModeAndSecretRedaction` (`internal/api/logs_test.go:538-669`):**
   - Asserir explicitamente `"body":"[redacted]"` em rotas sensíveis e testar envio de corpo JSON malformado contendo segredo em `POST /session` para provar que `isSensitiveDebugRoute` mata a mutação `return false`.
3. **[Baixo] Truncamento UTF-8 seguro em `statusErrorDetail` (`internal/api/status.go:131-134`):**
   - Recuar `maxCause` até a fronteira de runa UTF-8 válida (com teste multibyte).
4. **[Baixo] Mover `a.recordDebug(r)` para dentro de `if !quiet` em `internal/api/router.go:204-208`:**
   - Evitar consulta ao SQLite em rajadas 404/429 suprimidas por `quiet`.
5. **[Baixo] `TestPermissionInTheTurn` (`internal/api/lost_test.go:149,158`):**
   - Para `setQueryLog` e `setDebug`, verificar explicitamente `Store.GetSwitch` antes e depois confirmando que o switch local não foi alterado quando a permissão foi perdida no turno.

## Critérios de aceite

- [ ] Todos os 5 itens corrigidos e cobertos por testes (incluindo mutação em `isSensitiveDebugRoute`).
- [ ] `make check` passa por inteiro (`internal/api >= 90%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
