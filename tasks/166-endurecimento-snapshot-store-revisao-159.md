---
id: "166"
status: em-andamento
responsavel: agy/dados-166
reservada-em: 2026-12-16
papel: dados
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/store/snapshot.go
  - internal/store/snapshot_test.go
  - internal/store/sync_state_test.go
---

# Endurecer validação, estimativa de tamanho e testes concorrentes de snapshot (revisão 159)

## O que fazer

Fechar todos os 4 achados (2 médios e 2 baixos) da revisão independente da tarefa 159 (`2970a36`):

1. **Validações estruturais em `prepareSnapshot` (`internal/store/snapshot.go:777-940`, achado médio 1):**
   - Rejeitar com `ErrSnapshot` qualquer versão não-zero com `Server == 0` (em `Clock`, `Items`, `RRsets`, `Reserve` e `Dropped`), evitando violação de `specs/007:28` e underflow em `Version.before()`.
   - Validar `Created` contra `kinds[k.Kind]` em `Items`, `RRsets` e `Reserve`: exigir `Created.Zone == 0` quando `!kinds[k.Kind].zone`, `Created.Account == 0` quando `!kinds[k.Kind].account`, e exigir `Created` não-zero e `<= Version` para itens cujo `Kind` exige `zone` ou `account` (inclusive `SnapshotRRset`).
   - Validar invariantes de donos (`KindZone`/`KindAccount`) e `Dropped`: rejeitar `!OwnerCreated.IsZero()` com `Value.IsZero()` ou `Version.IsZero()`, ou `Version < OwnerCreated`, ou `Newest < Version` / `Newest < Floor` / `Newest < OwnerCreated`; rejeitar `Reserve` de donos com `Value.IsZero()`; em `Dropped`, exigir `Created != 0`, `Version < Dropped` e `Created < Dropped`.
2. **Estimativa de tamanho para `RawRRset` com RDATA vazio (`internal/store/snapshot.go:637-660`, achado médio 2):**
   - Em `estimateValueBytes`, contabilizar corretamente a sobrecarga JSON (`"",` = pelo menos 3–4 bytes) por registro em `v.Raw` mesmo quando `len(d) == 0`, e garantir que `ExportSnapshot` nunca gere um chunk cujo `MarshalWireSnapshot` exceda `MaxWireMessageSize` (4 MB) mesmo no pior caso de RRsets rejeitados com milhares de RDATAs vazios.
3. **Teto de entradas de reserva por chave em `prepareSnapshot` (`internal/store/snapshot.go:900, 1421-1423`, achado baixo 4):**
   - Rejeitar com `ErrSnapshot` quando um snapshot trouxer mais de `s.maxReserve` (`256`) entradas em `Reserve` para a mesma chave `k` (evitando acúmulo ilimitado em memória antes de `replaceReserveDirect`).
4. **Cobertura de testes e concorrência sob `-race` (`internal/store/snapshot_test.go` e `internal/store/sync_state_test.go`, achado baixo 3):**
   - Adicionar testes unitários negativos cobrindo cada validação nova (e mutação comprovando detecção), caso de `ExportSnapshot` com RRsets de RDATAs vazios (provando que todo chunk passa em `MarshalWireSnapshot <= 4 MB`), e testes concorrentes sob `-race` para `GroupID()`, `InitGroup()`, `FirstCopyDone()`, `MarkFirstCopyDone()`, `ExportSnapshot` e `ImportSnapshot`.

## Critérios de aceite

- [ ] `prepareSnapshot` rejeita `Server == 0` em versões não-zero, `Created` incompatível com `Kind` ou `> Version`, invariantes inválidas de donos/`Dropped` e `> maxReserve` entradas por chave.
- [ ] `ExportSnapshot` nunca produz chunk que exceda `MaxWireMessageSize` mesmo com RRsets contendo muitos RDATAs vazios.
- [ ] Testes concorrentes com `-race` cobrem estado de sincronização e snapshots.
- [ ] `make check` passa por inteiro (`internal/store >= 90%`) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
