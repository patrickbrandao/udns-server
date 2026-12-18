---
id: "224"
status: em-andamento
responsavel: agy/dados-224
reservada-em: 2026-12-18
papel: dados
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/sync/
  - internal/store/retention.go
  - internal/store/retention_test.go
  - internal/backup/s3.go
  - internal/backup/s3_test.go
  - internal/backup/format.go
  - internal/backup/format_test.go
  - internal/backup/restore.go
  - internal/backup/restore_test.go
---

# Auditoria Pós-F7 (Rodada 3 — `dados`): `PeerMissingPrivate` paginado (>256), proteção de `reserve` futuro, HLC na retenção e endurecimentos S3/backup/sync

## Contexto

Correções da Rodada 3 da Auditoria Pós-F7 (`D-0052`) sobre `v0.3.2` (`7c97c26`) pertencentes ao papel `dados`.

## O que fazer

1. **[Médio — 3A M1] Proteger todas as páginas (> 256 versões) em `PeerMissingPrivate` (`internal/sync/peer.go`, `internal/sync/engine.go`):**
   - `buildHave` pagina `MissingPrivate` em blocos de `maxMissingPrivatePerMsg = 256` rotacionando `c.missingCursor`, mas `handleHave` (`peer.go:507`) sobrescreve `c.peerMissing = missing` com apenas a última página recebida, deixando desprotegidas as demais páginas quando um peer tem > 256 lotes sem parte sigilosa.
   - Em `peerConn`: manter o conjunto acumulado das versões pedidas pelo peer ao longo do ciclo paginado (com teto seguro, ex.: `maxPeerMissingTracked = 8192`):
     - Quando chegar uma página com `len(missing) < maxMissingPrivatePerMsg` (página única/final do ciclo) ou `len(missing) == 0`, substituir/podar versões ausentes do ciclo concluído (se veio apenas 1 página `< 256`, o conjunto exato é `missing`; se houve páginas cheias de 256 antes dela no ciclo, manter a união do ciclo atual e na próxima volta podar o que não reapareceu no ciclo completo!).
     - Limpar automaticamente ao desconectar ou fechar `peerConn`.
     - Garantir que `(*Engine).PeerMissingPrivate()` retorne a união deduplicada, ordenada e isolada de todos os peers conectados (sem lock-inversion `e.mu` vs `pc.mu`).
   - Adicionar teste unitário em `internal/sync/` provando que um peer paginando > 300 versões `MissingPrivate` (ex.: 320 versões em 2 páginas de 256 + 64) tem **todas as 320 versões** presentes em `PeerMissingPrivate()` sem perder a primeira página quando a segunda chega, e que após resolver/esvaziar volta para vazio!

2. **[Médio — 3A M2] Proteger reservas futuras fora de ordem em `purgeItemTombstones` e `purgeReserves` (`internal/store/retention.go`):**
   - Ao expurgar tombstones antigos (`T2`) em `purgeItemTombstones` (`retention.go:469-498`):
     - Verificar existência de `rrset`, `item` ou `reserve` órfãos com `zone_created >= floor` tanto para zonas padrão (`it.view == ""`) quanto para views nomeadas (`it.view != ""`), e `item`/`reserve` com `account_created >= floor` para `KindAccount` antes de apagar o tombstone do dono (não apagar tombstone enquanto existir qualquer dado/reserva de geração `>= floor`!).
   - Em `purgeReserves` (`retention.go:603-622`):
     - Passar o `floor` do tombstone removido e filtrar `DELETE FROM reserve WHERE zone = ? AND zone_created < ?` (com `AND view = ?` para view nomeada) e `DELETE FROM reserve WHERE account = ? AND account_created < ?`, nunca apagando reservas de recriações futuras (`created >= floor`).
   - Adicionar testes unitários em `internal/store/retention_test.go` cobrindo zona padrão, view nomeada e conta com reserva recente/fora de ordem (`created >= floor`) coexistindo com tombstone antigo confirmado (`T2`), provando que a reserva futura não é apagada!

3. **[Baixo — 3A B1] Piso HLC na retenção de `batch` (`internal/store/retention.go:309-343`):**
   - Usar `max(bm.timeMS, batchVersionTimeMS)` (ou `bm.ver.Time` decodificado em milissegundos, conforme formato de `Version`) ao avaliar a idade do lote frente a `sync_min`, `acme_history` e `history`, impedindo que uma origem com relógio muito atrasado antecipe o expurgo abaixo do prazo configurado. Adicionar teste unitário em `retention_test.go`.

4. **[Baixo — 3A B2] Permitir novo snapshot após convergência na mesma conexão (`internal/sync/peer.go`):**
   - Quando `c.snapshotSent` for `true` e o peer confirmar em `handleHave` que alcançou/ultrapassou o resumo da época do snapshot enviado (ex.: `snapshotTarget` atingido em `peerHave`), resetar `c.snapshotSent = false` para permitir um novo snapshot caso uma lacuna de retenção surja posteriormente na mesma conexão TCP/TLS longa. Cobrir em teste unitário.

5. **[Baixo — 3C #6] Endurecimentos em `internal/sync/engine.go`:**
   - Em `abortStart`, limpar `e.listener = nil` quando o listener veio de `opts.Listener` (evitando fechar listener externo em um `Stop()` subsequente).
   - Aplicar o teto `maxWarningsKept = 100` em `e.incompatAddrs` (análogo a `invalidOrigins`).

6. **[Baixo — 3C #4, #5 e 3B B5] Endurecimentos em `internal/backup/`:**
   - `internal/backup/s3.go`: em `ListBackups` e `RotateS3`, validar `strings.HasPrefix(obj.Key, c.ObjectPrefix())` e rejeitar segmentos `..` (ou `/` fora do formato esperado) em `obj.Key` recebido do XML S3, com teste unitário em `s3_test.go`.
   - `internal/backup/format.go`: em `decodeChunks`, validar `int(count)*4 <= len(payload)-pos` (respeitando limites sem overflow) antes de `make([]store.SnapshotChunk, 0, count)`, com teste unitário em `format_test.go`.
   - `internal/backup/restore.go`: em `RestoreNewGroup`, preservar backup temporário da `master.key` antiga (se existir) durante os dois `os.Rename` (`master.key` e `udns.db`) e reverter `master.key` caso o rename de `udns.db` falhe, removendo sidecars `-wal`/`-shm` apenas de forma segura (com teste em `restore_test.go`).

## Critérios de aceite

- [ ] `PeerMissingPrivate` preserva todas as > 256 versões paginadas de um peer, testado com > 300 versões.
- [ ] `purgeItemTombstones` e `purgeReserves` nunca apagam reservas futuras (`created >= floor`), provado em testes para zona padrão, view nomeada e conta.
- [ ] Todos os 4 endurecimentos baixos (HLC em `retention.go`, reset de `snapshotSent`, `abortStart`/`incompatAddrs`, S3/format/restore) implementados e cobertos por testes.
- [ ] Cobertura Linux `>= 90%` em `internal/sync` e `internal/store`, `>= 70%` em `internal/backup`, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
