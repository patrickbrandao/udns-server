---
id: "231"
status: em-andamento
responsavel: agy/dados-231
reservada-em: 2026-12-18
papel: dados
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["227"]
arquivos:
  - internal/sync/peer.go
  - internal/sync/sync_test.go
---

# Auditoria Pós-F7 (`dados`): corrigir data race em `c.peerHave` entre `handleHave` e `advancePeerHave` (`internal/sync/peer.go:514,537,755`)

## Contexto

Durante a verificação `-race` em contêiner Linux (`TestFiveNodeMeshWithSimulatedLatency`), o detector de corrida capturou uma **data race real** em `internal/sync/peer.go`:

- Em `peerConn.handleHave` (`peer.go:514`), `c.peerHave = parsed` armazena o mapa `parsed` sob `c.mu`;
- Após `c.mu.Unlock()` (`peer.go:535`), a linha `537` passa **o mesmo mapa `parsed`** para `c.engine.recordPeerHave(c.peerID, parsed, ...)` (que itera/clona `parsed` sem `c.mu`);
- Concorrentemente, `peerConn.advancePeerHave` (`peer.go:755`) executa `c.peerHave[b.Origin] = b.Seq` sob `c.mu`, escrevendo no mesmo mapa `parsed` enquanto `recordPeerHave` o lê — risco de `fatal error: concurrent map read and map write` em produção!

## O que fazer

1. Em `internal/sync/peer.go:514` (`handleHave`):
   - Atribuir `c.peerHave = maps.Clone(parsed)` (ou passar `maps.Clone(parsed)` para `recordPeerHave`, garantindo que `c.peerHave` e o mapa entregue a `recordPeerHave` nunca compartilhem referência).
   - Verificar todas as demais atribuições/leituras de `c.peerHave`, `c.snapshotTarget` e mapas semelhantes em `internal/sync/peer.go` e `engine.go` para garantir ausência de aliasing entre goroutines.
2. Em `internal/sync/sync_test.go`:
   - Adicionar teste determinístico concorrente sob `-race` executando `handleHave` e `advancePeerHave` em paralelo no mesmo `*peerConn` (falhando imediatamente com `-race` antes da correção e passando limpo após!).
3. Comprovar com:
   - `go test -race -count=10 -run 'TestFiveNodeMeshWithSimulatedLatency|TestHandleHaveAndAdvancePeerHaveNoRace' ./internal/sync/...`
   - `make check` completo aprovado.

## Critérios de aceite

- [ ] `c.peerHave` e o mapa passado a `c.engine.recordPeerHave` não compartilham referência (zero data race).
- [ ] Teste concorrente `-race` adicionado e `TestFiveNodeMeshWithSimulatedLatency` + teste novo passam `10/10` com `-race`.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
