---
id: "063"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/, docs/development.md]
---

# Guardas do .dockerignore que a 059 afrouxou

## O que fazer

Achados da revisão da 059 (commit `a6d0c5f`), com material em `scratchpad/rev059-work/`.

1. **Baixa.** `TestBaits` (`test/containers/checks_unit_test.go:508`) e `TestSpeedSetProblems`
   (`test/containers/dockerfile_unit_test.go:335`) derivam os nomes de `speedBaitFolders`. Tirar `.git` do
   `.dockerignore`, de `wantDockerignore` e de `speedBaitFolders` passa em `go test` e em `make containers`, e uma pasta
   `.git` dentro de `cmd/`, `internal/` ou `web/` entraria no contexto. Os nomes que o bloco precisa ter hoje voltam a
   ser cobrados por extenso, como mínimo: acrescentar um nome continua sem exigir outra mudança.
2. **Baixa.** `TestWantDockerignore` (`test/containers/dockerignore_unit_test.go:17`) perdeu o piso de quantidade.
   Remover dos dois arquivos os 281 padrões com classes `[xX]` (segredos, bancos, chaves) passa em `go test`. Cobre que
   as famílias de segredo, banco e chave continuam na lista; um piso de quantidade sozinho não diz o que falta.
3. **Baixa.** `docs/development.md:275` diz que uma mudança no arquivo nunca pede mais que os passos descritos.
   Acrescentar `**/dist` ao bloco de velocidade reprova em `TestBaits`, porque o nome colide com `web/dist` de
   `speedBaitFixed`. Resolva a colisão no teste ou descreva o caso.

## Critérios de aceite

- [ ] As remoções dos itens 1 e 2 reprovam em `go test ./test/containers`, com o nome do que falta na mensagem.
- [ ] O passo a passo de `docs/development.md` continua passando sem outra mudança: exceção no fim, no meio e na lista do
      topo; nome novo no bloco de velocidade, incluindo `dist`, salvo se o documento passar a descrever esse caso.
- [ ] `make containers` e `sh test/check/selftest-containers.sh` passam no commit entregue.
- [ ] Definition of Done (specs/002) atendida
