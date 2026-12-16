---
id: "155"
status: em-andamento
responsavel: api
reservada-em: 2026-12-16
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [internal/api/history_test.go]
---

# Fechar 3 lacunas de mutação em TestHistoryLargeBatches (revisão 154)

Achado médio da revisão independente da tarefa 154 (`11a472b`). Nenhum defeito no produto; apenas 3 mutantes de `internal/api/history.go` que sobreviveram à suíte atual.

## O que fazer

Em `internal/api/history_test.go`:
1. Cobrir `historyPageChanges = 500` (`internal/api/history.go:121`): adicionar caso com múltiplos lotes compactos (ex.: lotes de ~200–300 conjuntos `A` curtos cujo JSON somado fique abaixo de `128 KiB`, exigindo quebra da página em `>= 500` mudanças), de modo que mutar `historyPageChanges = 10_000` reprove.
2. Cobrir `hasVisible` respeitando `floor` (`internal/api/history.go:127-134`): no bloco de zona recriada com lotes tardios invisíveis para `editor`, consultar com filtro que inclua o tipo dos lotes tardios (ex.: lote grande `TXT` seguido apenas por lotes tardios `TXT` de zona antiga e nada mais acima de `floor`), exigindo `next_cursor == null`, de modo que substituir `hasVisible` por `return len(b.Changes) > 0` reprove.
3. Cobrir `historyChunkSize = 64 << 10` (`internal/api/history.go:123`): verificar em uma chamada de primeira página sobre lotes de 1.000 conjuntos que o store lê no máximo 2 lotes (evitando regressão para `512 << 10`), de modo que mutar `historyChunkSize = 512 << 10` reprove.

## Critérios de aceite

- [ ] Todas as 3 mutações (`historyPageChanges = 10_000`, `hasVisible` ignorando `floor`, `historyChunkSize = 512 << 10`) reprovam em `go test -count=1 ./internal/api -run 'TestHistory'`.
- [ ] `make check` passa inteiro.
- [ ] Definition of Done (specs/002) atendida
