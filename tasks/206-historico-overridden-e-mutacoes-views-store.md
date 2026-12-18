---
id: "206"
status: em-andamento
responsavel: agy/dados-206
reservada-em: 2026-12-18
papel: dados
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["198"]
arquivos:
  - internal/store/
---

# Corrigir `overriding.ofOwners` para histórico de views e fechar lacunas de mutação em `internal/store/`

## Contexto

Achado médio e observação baixa identificados na revisão independente aprovada da tarefa 198 v3 (`1ae2362`).

## O que fazer

1. **[Média] `overriding.ofOwners` (`internal/store/read.go:453-463`):**
   - Atualmente `ofOwners(k)` consulta apenas `o.voidsOf(k.zoneKey())`, omitindo `o.voidsOf(ZoneKey(k.Zone))` quando `k.View != ""`.
   - Em consequência, após `T1` (zona padrão) -> `T2` (view `br` + `www`) -> `T3/T4` (exclusão/recriação da zona padrão) -> `T5` (recriação de `br`, prioridade `55`) -> `T6 > T5` (`OpPut` concorrente em `br` sob `Created.Zone = T2`, prioridade `66`, anulado por `T4`), `Store.History(..., View: "br")` devolve `Overridden` invertido (`T6` como `false`, `T5` como `true`, `T2` `www` como `false`).
   - Incluir `o.voidsOf(ZoneKey(k.Zone))` em `ofOwners(k)` quando `k.View != ""` (combinando as anulações da zona padrão com as da view nomeada), garantindo que qualquer mudança de view anulada pela exclusão/recriação da zona padrão seja corretamente marcada como `Overridden: true` e nunca marque a mudança vencedora como sobrescrita!
   - Adicionar teste determinístico em `internal/store/views_test.go` reproduzindo exatamente esse cenário `T1..T6` e verificando `HistoryChange.Overridden` para `T2` (`www` e `br`), `T5` (`br` vencedor -> `Overridden: false`) e `T6` (`br` anulado -> `Overridden: true`).

2. **[Baixa] Fechar as 3 lacunas de mutação em `internal/store/views_test.go`:**
   - Garantir que os testes em `internal/store/views_test.go` matem explicitamente:
     - **M4 (`internal/store/snapshot.go:1208-1214`):** pular `defRow.floor` na Fase 1 de `ImportSnapshot` (cenário `A.ImportSnapshot(snapB)` com `T6` sob `T2` chegando sobre `T4+T5`).
     - **M7 (`internal/store/apply.go:451-457`):** pular `def.floor` em `effectiveOwnFloor` (cenário `T4 -> T5 -> T6(on T2)` em `Apply`/`ApplyBatches`).
     - **M9 (`internal/store/snapshot.go:1596-1608`):** pular `affectedViews` em `voidLocalUnderFloor` (remoção crua de `item` / recarga em memória na direção 3 onde view local órfã não está no snapshot remoto).

## Critérios de aceite

- [ ] `overriding.ofOwners` inclui anulações da zona padrão para `k.View != ""` com teste de regressão `T1..T6`.
- [ ] Mutações M4, M7 e M9 morrem nos testes de `internal/store/views_test.go`.
- [ ] `internal/store` cobertura `>= 90%` em Linux `-race`, `make check` aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
