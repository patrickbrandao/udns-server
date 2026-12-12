---
id: "059"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/, docs/development.md, docs/docker.md, CHANGELOG.md]
---

# Exceção legítima no `.dockerignore` e diretiva com espaço Unicode

## O que fazer

Achados da revisão da 057 (commit `08f3a9e`).

1. **Média.** Acrescentar uma exceção ao fim do `.dockerignore` e de `wantDockerignore`, como `docs/development.md`
   manda, reprova `TestWantDockerignore` e `TestDockerignoreForm` (`dockerignore_unit_test.go:18`, `:41`, `:52`), que
   fixam qual é o último padrão. Os testes de unidade não podem depender do conteúdo atual do arquivo.
2. **Baixa.** Uma diretiva com espaço não ASCII depois do `#` (U+00A0, U+3000, U+2028, U+0085) passa na conferência e o
   Docker a lê (`checks_test.go:687` e `:720`). Com ela na linha 1, um `# escape=` comum na linha 2 também passa.
3. **Baixa.** Apagar o caso `the repository` (`checks_unit_test.go:56`) não reprova nenhum teste, e então nada confere os
   arquivos reais.
4. `docs/docker.md` explica como acrescentar linhas ao `.dockerignore` e não cita `wantDockerignore`.

## Critérios de aceite

- [ ] Seguir ao pé da letra o passo a passo de `docs/development.md` com uma exceção no fim e outra no meio passa em
      `go test ./test/containers`, sem mexer em mais nada.
- [ ] As formas do item 2 reprovam para `escape`, `syntax` e `check`; os comentários comuns seguem aceitos, inclusive
      com texto não ASCII.
- [ ] A remoção do caso `the repository` reprova.
- [ ] As mutações da revisão da 057 seguem reprovando.
- [ ] Definition of Done (specs/002) atendida
