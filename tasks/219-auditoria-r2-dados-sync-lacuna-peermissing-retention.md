---
id: "219"
status: em-andamento
responsavel: agy/dados-219
reservada-em: 2026-12-18
papel: dados
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/sync/
  - internal/store/retention.go
  - internal/store/retention_test.go
  - docs/sync.md
---

# Auditoria Pós-F7 (Rodada 2 — `dados`): lacuna intrapágina em `pushNeeded`, `PeerMissingPrivate`, `versionConfirmedAll` e `docs/sync.md`

## Contexto

Correções da Rodada 2 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.1` (`e6b406f`) pertencentes ao papel `dados`.

## O que fazer

1. **[Médio — 2A #1] Tratar lacuna intrapágina em `peerConn.pushNeeded` (`internal/sync/peer.go:805-854`):**
   - `Store.Batches(ctx, orig, after, batchPageSize)` pode retornar páginas com lacunas internas de sequência (ex.: `[batch 5, batch 7]` quando `batch 6` foi removido por retenção heterogênea `!hasZoneHistory` de 7 dias ou está diferido via `ErrTooFarAhead`).
   - Hoje `pushNeeded` checa apenas `batches[0].Seq > after+1` e, no laço `for _, b := range batches`, envia `batch 7` avançando `c.sentSeq[orig] = 7`, travando a entrega de `batch 6` ou o disparo de `c.sendSnapshot()` durante toda a conexão!
   - Dentro do laço `for _, b := range batches`, manter `expected := after + 1` (atualizado a cada lote contíguo enviado): ao encontrar `b.Seq > expected`:
     - Se `expected <= localSeq` (o lote `expected` falta localmente porque já foi expurgado por retenção, já que `localSeq` está no `localHave` contínuo!): acionar `c.sendSnapshot()` (e retornar/parar o envio dessa origem) sem avançar `sentSeq` além do último lote contíguo!
     - Se `b.Seq > localSeq` (caso de lote acima do `localHave` contínuo, ex.: diferido por `ErrTooFarAhead`): parar o laço dessa origem sem enviar lotes acima da lacuna e sem avançar `sentSeq` além da lacuna!
   - Adicionar testes unitários em `internal/sync/` provando ambos os cenários: (a) lacuna intrapágina por retenção (`seq 5` e `seq 7` presentes, `seq 6` expurgado, `localHave >= 7`) dispara `sendSnapshot` e converge o par sem desconectar; (b) lote acima de `localHave` não avança `sentSeq` além da lacuna e, quando o lote faltante chega, é entregue sem desconectar!

2. **[Médio — 2A #2a] Expor `(*sync.Engine).PeerMissingPrivate() []store.Version` (`internal/sync/engine.go`):**
   - Expor método público `PeerMissingPrivate() []store.Version` em `*Engine` que retorna a união deduplicada e ordenada (cópia isolada, segura para concorrência) de todos os `p.peerMissing` de peers conectados atualmente.
   - Isso permitirá que `cmd/udns-server/f4.go` (tarefa 222) proteja em `store.RetentionOptions.ProtectedBatches` todos os lotes cujos segredos ainda estão sendo pedidos por peers em `MissingPrivate` (`specs/008:81-85`, `specs/004:48`).
   - Adicionar teste unitário em `internal/sync/` cobrindo múltiplos peers, deduplicação, desconexão removendo pedidos do peer desconectado e isolamento de slice.

3. **[Baixo — 2A #3] Endurecer `versionConfirmedAll` em `internal/store/retention.go:249-256`:**
   - Quando uma versão `v` não está mais em `batches` (ex.: lote `!hasZoneHistory` já expurgado após 7 dias enquanto lotes mais antigos com `hasZoneHistory` ainda existem por 90 dias, resultando em `v.Seq > minSeq`), não assumir `confirmedAll(v.Server, minSeq-1)`: verificar diretamente `confirmedAll(v.Server, v.Seq)` (ou quando `v.Seq < minSeq`, ainda assim `confirmedAll(v.Server, v.Seq)` é estritamente exato para a sequência daquela versão!).
   - Adicionar teste unitário em `internal/store/retention_test.go` cobrindo o caso em que `v` está ausente de `batches` com `v.Seq > minSeq` e um peer ainda tem `peerHave < v.Seq`.

4. **[Baixo — 2D #1] `docs/sync.md:164`:**
   - Corrigir `DELETE /api/v1/servers/{id}` para `DELETE /api/v1/servers/{server}` (alinhado com `openapi.yaml:2244` e `docs/api.md:165`).

## Critérios de aceite

- [ ] `pushNeeded` trata lacunas intrapágina sem avançar `sentSeq` além do buraco, com testes unitários cobrindo retenção e lote diferido.
- [ ] `(*sync.Engine).PeerMissingPrivate()` implementado e testado (concorrência, deduplicação, desconexão).
- [ ] `versionConfirmedAll` em `internal/store/retention.go` endurecido e testado em `retention_test.go`.
- [ ] `docs/sync.md:164` corrigido para `{server}`.
- [ ] Cobertura Linux `>= 90%` em `internal/sync` e `internal/store`, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
