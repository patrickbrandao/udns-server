---
id: "219"
status: em-andamento
responsavel: agy/dados-219-v2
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

## Achados obrigatórios da revisão independente da 1ª tentativa (`ea05e56`, revertida em `119219f`)

Todo o código de produto da 1ª tentativa (`internal/sync/peer.go`, `internal/sync/engine.go`, `internal/store/retention.go`) e `docs/sync.md:164` foi **aprovado sem defeitos** (`6/8` mutações mortas), mas a 1ª tentativa foi revertida por 2 lacunas de teste/mutação que DEVEM ser fechadas nesta 2ª tentativa:

1. **[Médio — Mutação `(b)`] Exercitar de fato `pushNeeded` em `internal/sync/peer.go:826-834, 874` (`TestPushNeededOutOfOrderAboveLocalHaveDoesNotAdvanceSentSeq`):**
   - Na 1ª tentativa, `nA` e `nB` já estavam conectados quando `origBatches[0]` (`seq 1`) e `origBatches[2]` (`seq 3`) foram aplicados sequencialmente; `subscribeLoop` acordou após `seq 1`, leu apenas `[seq 1]` (`sentSeq = 1`), e ao aplicar `seq 3` o `localSeq` continuou `1`, encerrando em `if localSeq <= after { continue }` antes de chamar `Store.Batches` (0 execuções em `peer.go:826-834, 874`!).
   - **Como provar de verdade (determinístico, 0 corrida):** aplicar `[seq 1, seq 3]` em `nA.store` **antes** de `nA` e `nB` se conectarem (ou usar `Apply` em `nA.store` com `nB` ainda desconectado, ou aplicar `[seq 2, seq 4]` em lote antes de acordar `pushNeeded`), de modo que `pushNeeded` realmente leia `[seq 1, seq 3]` em uma mesma página (`after=0, localSeq=1`), envie `seq 1`, bata no ramo `b.Seq > expected` com `expected > localSeq` (ou `b.Seq > localSeq`), pare em `stopOrigin = true; break`, mantenha `sentSeq == 1` sem enviar `seq 3` e sem disparar snapshot, e quando `seq 2` chegar na mesma conexão, entregue `seq 2` e `seq 3`!
   - **Comprovar explicitamente com `go test -coverprofile=...` que TODAS as linhas de `pushNeeded` em `peer.go` (incluindo `b.Seq > expected` com `expected > localSeq`, `b.Seq > localSeq` e `if stopOrigin { break }`) têm `count > 0` e matam a mutação `(b)`!**
2. **[Baixo — Mutação `(e)`] Cobrir lacuna na fronteira de página (`> batchReadPageSize = 64`) em `internal/sync/peer.go:810-815`:**
   - Adicionar teste unitário em `internal/sync/sync_test.go` em que a 1ª página (`1..64`) é enviada contiguamente (`after` avança acima de `peerSeq`, `after > peerSeq`) e na 2ª página há lacuna de retenção (`seq 65` ausente com `localHave >= 66`), provando que `if !snapSent { return c.sendSnapshot() }` dispara o snapshot e converge o par sem travar (matando a mutação `(e)` que revertia para `after == peerSeq && !snapSent`)!

## Critérios de aceite

- [ ] `pushNeeded` trata lacunas intrapágina sem avançar `sentSeq` além do buraco, com testes unitários cobrindo retenção e lote diferido.
- [ ] `(*sync.Engine).PeerMissingPrivate()` implementado e testado (concorrência, deduplicação, desconexão).
- [ ] `versionConfirmedAll` em `internal/store/retention.go` endurecido e testado em `retention_test.go`.
- [ ] `docs/sync.md:164` corrigido para `{server}`.
- [ ] Cobertura Linux `>= 90%` em `internal/sync` e `internal/store`, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
