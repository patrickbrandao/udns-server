---
id: "151"
status: em-andamento
responsavel: api
reservada-em: 2026-12-16
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [internal/api/rrsets_test.go]
---

# Eliminar flake sob carga em TestLargeRequestsWait

Achado observado sob alta carga paralela na revisão da tarefa 144 e no `pre-push` da tarefa 137 (`ba42cac`).

## Causa

Em `internal/api/rrsets_test.go:842` (`TestLargeRequestsWait`), existe corrida entre a leitura de `x.store.calls()` em `findZone` e a entrada em `hold(r)` (`internal/api/limits.go:138-140`), podendo falhar intermitentemente sob alta contenção de CPU com:
`without the permission, after the wait: 200, and 3 places taken`.

## O que fazer

1. Analisar a sincronização de `TestLargeRequestsWait` em `internal/api/rrsets_test.go` (e sua interação com `internal/api/limits.go`) para garantir que o teste espere um estado observável determinístico (sem depender de corrida de escalonador), mantendo o mesmo rigor de teste sobre o comportamento do produto (não afrouxar o que é testado).
2. Validar sob carga/paralelismo com `go test -race -count=20 -run '^TestLargeRequestsWait$' ./internal/api`.
3. Se a investigação apontar defeito real no produto em `internal/api/limits.go` (fora de `arquivos`), relatar à sessão principal antes de editar.

## Critérios de aceite

- [ ] `go test -race -count=20 -run '^TestLargeRequestsWait$' ./internal/api` passa 20/20 sem falhas intermitentes.
- [ ] Quebrar o limite de requisições grandes em `internal/api/limits.go` (defeito plantado temporariamente) faz `TestLargeRequestsWait` reprovar.
- [ ] Definition of Done (specs/002) atendida
