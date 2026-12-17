---
id: "194"
status: em-andamento
responsavel: agy/dados-194
reservada-em: 2026-12-17
papel: dados
fase: F5
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/sync/sync_test.go
---

# Estabilizar timeout de `TestSimultaneousConnectionTieBreaker` sob contenção Linux `-race`

## Contexto

Durante rodadas de `make check` com 35 pacotes em paralelo sob Linux `-race`, `internal/sync/sync_test.go:522` (`TestSimultaneousConnectionTieBreaker`) atingiu o timeout curto de `3s` (`timed out after 3s waiting for: tie-breaker keeps lower ServerID outbound connection`) em duas ocasiões raras sob CPU saturada.

## O que fazer

1. Inspecionar `TestSimultaneousConnectionTieBreaker` em `internal/sync/sync_test.go` (linhas 480–540) para verificar se há apenas timeout curto (`3s` em `waitFor`) ou também alguma condição de corrida/backoff que possa atrasar a reconexão sob `-race`.
2. Ajustar o timeout de espera (ex.: `10s`) e/ou o setup do teste sem alterar nem afrouxar a verificação de que o desempate mantém exclusivamente a conexão de saída do menor `ServerID` e fecha a duplicada.
3. Provar rodando `go test -race -count=20 -run '^TestSimultaneousConnectionTieBreaker$' ./internal/sync` + `make check`.

## Critérios de aceite

- [ ] `TestSimultaneousConnectionTieBreaker` passa 20/20 sob `-race`.
- [ ] A verificação do critério de desempate (`specs/008`) continua integral e matando mutação em `tie-breaker`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
