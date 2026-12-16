---
id: "150"
status: em-andamento
responsavel: dados
reservada-em: 2026-12-16
papel: dados
fase: F2
spec: specs/007-armazenamento.md
depende-de: ["137"]
arquivos: [internal/store/edit_test.go]
---

# Cobertura do ramo de conflito de zona além de MaxBatchSize em TestConflictMemory

Achado baixo da revisão independente da tarefa 138 (`46ab8f4`). Nenhum defeito no código do produto.

## O que fazer

Em `internal/store/edit_test.go:542-557` (`TestConflictMemory`), o subteste que pretende cobrir conflito de proprietário (zona) além do orçamento de `MaxBatchSize` deixa ~28 KB de folga antes de `testZoneKey` (2 bytes), fazendo com que `testZoneKey` entre no ramo `if` em vez do ramo `else` (`internal/store/edit.go:264-269`), deixando `cur.Newest = r.newest` (`edit.go:266`) sem cobertura.

Preencher o orçamento de conflitos até `>= MaxBatchSize - 1` antes de `testZoneKey` e exigir `last.Current.Value.IsZero() && last.Current.Newest == wantZone.Newest`.

## Critérios de aceite

- [ ] `internal/store/edit.go:266` passa a ter cobertura em `go test -cover ./internal/store`.
- [ ] Remover `cur.Newest = r.newest` (`edit.go:265-267`) faz `TestConflictMemory` reprovar.
- [ ] Definition of Done (specs/002) atendida
