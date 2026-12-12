---
id: "060"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["059"]
arquivos: [Makefile, .githooks/, scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# Gancho que o Git não executa e autoteste que perde o diagnóstico

## O que fazer

Achados da revisão da 052 (commit `bd378b0`), em `scratchpad/rev052-work/`.

1. **Média.** `make hooks` grava `core.hooksPath` relativo. Com `GIT_DIR` no ambiente ou `--git-dir` na linha de comando,
   fora da raiz, o Git procura `.githooks/` na pasta corrente, não acha e envia sem verificar e sem avisar. Com o
   caminho absoluto, as formas testadas são barradas. Resolva também para as worktrees, cuja configuração é
   compartilhada com a pasta principal: um envio de qualquer uma verifica o commit enviado, com os scripts dele.
2. **Média.** O gancho verifica só a ponta de cada ref. A specs/002 diz "sobre cada commit enviado": verifique todo commit
   que o remoto ainda não tem, do mais antigo ao mais novo, parando no primeiro que falhar. O já verificado não se repete
   no mesmo envio.
3. **Baixa.** Um caso do autoteste que reprova em outra etapa guarda só as últimas linhas, e o diagnóstico do teste que
   falhou se perde. Guarde a saída inteira em arquivo e diga onde está.
4. **Baixa.** `test/check/selftest.sh:1821`: sem `gofmt` no `PATH`, o subcaso de `GIT_CONFIG_*` passa sem provar nada.
5. **Baixa.** Um `go.work` ignorado pelo Git, na raiz, alcança a cópia limpa em `.cache/` e barra um envio legítimo.
6. **Baixa.** `docs/development.md`: a saída do `make check` vai toda para a saída de erro, o que não está dito; a seção
   "What may change the steps" diz que `help` aceita `--eval` e `MAKECMDGOALS`, e ele os recusa; a lista de limites deve
   ser a de D-0053.

## Critérios de aceite

- [ ] As quatro formas do item 1 (no relatório e em `rev052-work/`) são barradas com um commit defeituoso, em macOS e em
      Linux, e um envio legítimo passa da pasta principal, de uma subpasta e de uma worktree.
- [ ] Um commit defeituoso seguido de um que o corrige é barrado, com o nome do commit na mensagem.
- [ ] O autoteste tem caso para os itens 1, 2, 4 e 5, e cada um reprova quando a proteção sai.
- [ ] `test/check/selftest.sh` passa inteiro no commit entregue.
- [ ] O relatório diz o comando que a pasta principal precisa rodar depois da entrega.
- [ ] Definition of Done (specs/002) atendida
