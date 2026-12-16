---
id: "148"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-15
papel: revisor
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/]
---

# Cobertura de permissões sob umask 077 nos testes da imagem

Achados baixos da revisão independente da tarefa 146 (`046acb0`). Nenhum defeito no produto.

## O que fazer

1. Cobrir em teste unitário o modo `0755` do binário `probe` compilado por `buildImage` sob `umask 077` (remover `os.Chmod(r.probe, 0o755)` em `test/containers/run_test.go:701-703` sobreviveu aos testes unitários).
2. Garantir em teste que `newRun` usa `makeSharedDir` (isolar a pasta de execução `r.shared` com `0700` sob `umask 022` e `umask 077` — reverter `run_test.go:191` para `os.MkdirAll(r.shared, 0o755)` sobreviveu aos testes).
3. Documentar nos testes que usam `syscall.Umask` em `test/containers/interface_unit_test.go` que alteram o `umask` do processo e não podem rodar com `t.Parallel()` (ou isolar se conveniente).

## Critérios de aceite

- [ ] Remover `os.Chmod(r.probe, 0o755)` ou trocar `makeSharedDir` em `newRun` por `os.MkdirAll(..., 0o755)` reprova nos testes de `test/containers/`.
- [ ] `go test -race -shuffle=on ./test/containers/...` e `make containers` passam.
- [ ] Definition of Done (specs/002) atendida
