---
id: "168"
status: em-andamento
responsavel: agy/dados-168
reservada-em: 2026-12-16
papel: dados
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/sync/
---

# Ajustes pós-revisão 162 v2 em `internal/sync/`

## O que fazer

Fechar todos os achados da revisão independente da tarefa 162 v2 (`d5c40b8`):

1. **[Médio] `filterUnknownBatches` descarta reenvio de lote com parte sigilosa ausente apenas em `reserve` (`internal/sync/engine.go:974`):**
   - Corrigir a condição de descarte para checar `e.missingItems == 0 && e.missingRes == 0` (em vez de apenas `e.missingItems == 0`), permitindo que lotes reenviados para atender `MissingPrivate` de entradas em `reserve` cheguem a `ApplyBatches`.
   - Adicionar teste dedicado que deixe `missingItems == 0` e `missingRes > 0`, faça o peer reenviar o lote com a parte privada e prove que a reserva é preenchida (e que o teste falha com a condição antiga).
2. **[Baixo] Envolver `errServerRemoved` quando peer remoto rejeita `hello` com `errCodeServerRemoved` (`internal/sync/peer.go:1035-1040`, `internal/sync/engine.go:1936`):**
   - Fazer o erro retornado em `handshake` outbound quando o remoto responde `msgError{Code: errCodeServerRemoved}` envolver `errServerRemoved` (ou tratar de forma equivalente no loop de discagem) para o comportamento coerente com o que `runDialLoop` já prevê, preservando todos os testes existentes (incluindo `TestRemovedServerDisconnectedAndRefused -race -count=20`).
3. **[Baixo] Limpar `e.incompatAddrs` para seed alias quando conexão inbound anexa (`internal/sync/engine.go:870-879`):**
   - Ao anexar conexão compatível de `pc.peerID`, limpar também qualquer `addr` em `e.incompatAddrs` que mapeie para `pc.peerID` em `e.addrToPeer` (além de `pc.dialedAddr` e `hello.Addresses`), e testar o cenário inbound com seed alias.
4. **[Baixo / Teste] Matar mutante `completeFirstCopy()` antes de `refreshStoreState()` em `onSnapshotImported` (`internal/sync/engine.go:1002-1003`, `internal/sync/sync_test.go:84-99`):**
   - Reforçar o teste do callback `onFirstCopyDone` para inspecionar estado que só existe depois de `refreshStoreState()` (por ex., `localHave` / 3º servidor vindo do snapshot ainda não conectado ou estado derivado do banco recém-importado), provando que inverter as duas linhas em `onSnapshotImported` faz o teste falhar.

## Critérios de aceite

- [ ] Todos os 4 achados acima corrigidos com testes dedicados e mutações verificadas.
- [ ] `go test -race -count=20 -run TestRemovedServerDisconnectedAndRefused ./internal/sync/...` passa 20/20.
- [ ] `make check` passa por inteiro (`internal/sync >= 90%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
