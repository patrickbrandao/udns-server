---
id: "057"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/, test/check/, scripts/check-image.sh, docs/development.md, CHANGELOG.md]
---

# `.dockerignore` e ligação da forma fixa no `make check`

## O que fazer

Achados da revisão da 055 (commit `9e2d783`).

1. **Média.** O `make check` aprova um `.dockerignore` que tira arquivos `*_test.go` do contexto da imagem; só o
   `make containers` acusa. O mesmo vale para um `Dockerfile.dockerignore` na raiz, que o BuildKit prefere ao
   `.dockerignore`. Feche na conferência estática que já roda no `make check` (`TestRepositoryFiles`), do mesmo modo que
   o `Dockerfile`: conteúdo esperado versionado junto do teste, com mensagem que diz a linha e manda atualizar os dois no
   mesmo commit; e recusa de qualquer outro arquivo de exclusão que o BuildKit leria.
2. **Baixa.** Apagar em `test/containers/run_test.go:305` a chamada de `dockerfileFormProblems` não reprova nenhum teste
   de unidade. Acrescente o caso que falta, e o equivalente para a conferência do item 1.
3. **Baixa.** `directivePattern` (`test/containers/checks_test.go:686`) recusa em qualquer linha um comentário como
   `# VERSION=dev is the default`. O Docker só lê diretivas no topo do arquivo: recuse só onde ele as leria, ou, se
   manter a recusa for mais seguro, faça a mensagem dizer como reescrever o comentário.

## Critérios de aceite

- [ ] No `make check`, sem `make containers`, reprovam no `.dockerignore`: `**/*_test.go`, `cmd/**/*_test.go`,
      `internal/log/*_test.go` e `internal/metrics/process_test.go`; e reprova um `Dockerfile.dockerignore` na raiz.
- [ ] Remover a ligação de qualquer uma das conferências em `TestRepositoryFiles` reprova um teste de unidade.
- [ ] As variações da revisão da 055 seguem com o mesmo resultado, menos as do item 3, se a regra mudar.
- [ ] `docs/development.md` diz o que fazer ao mudar o `.dockerignore`.
- [ ] Definition of Done (specs/002) atendida
