---
id: "116"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-14
papel: revisor
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [scripts/release.sh, test/check/, docs/development.md, CHANGELOG.md]
---

# Pasta da interface na geração de uma versão

Achados da revisão da 115 (`8620adc`, aprovada com ressalvas). **O item 1 precisa estar pronto antes de o binário importar `web`**: a tarefa que
embutir a interface depende desta. As linhas são desse commit. Nada pode apagar cache de construção do Docker (P-06).

## O que fazer

1. **Média, segurança, `node_modules` criado em `TMPDIR` depois da conferência** (`:384-401`): onde `TMPDIR` é partilhado (`/tmp` em Linux), outro usuário cria
   `$TMPDIR/node_modules/.bin/node` durante a execução, ele roda em `tsc` e `vite`, e nada avisa. Não depender da conferência: chamar os
   programas sem o `PATH` do `npm run` e sem a busca do Node nas pastas acima, ou recusar pasta em que outro usuário escreva.
2. **Baixa, `core.worktree` em `.git/config`** (`:116-118`): a versão sai de outro repositório, sem aviso. Recusar quando a raiz não é a do script.
3. **Baixa, mensagens** (`:239`, `:276`): clone parcial manda rodar comandos que não resolvem; erro de `fsck` diz que falta objeto; tag que aponta
   para árvore mostra um erro cru do Git.
4. **Baixa, sem caso no autoteste** (`:235`, `:390`, `:400-401`): `transfer.fsckObjects`, `mkdir -m 700` e a conferência final de `node_modules`.
5. **Baixa, limpeza** (`:152`, `:186`, `:201-202`): `SIGQUIT` deixa as pastas até a próxima execução, e a varredura só acha a da interface com o mesmo
   `TMPDIR`. Corrigir ou dizer em `docs/development.md`.
6. **Baixa, pasta de saída** (`:503-506` em `161d9cc`): um caminho com `//` ou por link não casa com `"$root"/*`, e a conferência de que o Git a ignora é
   pulada. Só chamando o script à mão.

Aceito, sem correção: quem escreve como o mesmo usuário em `.cache/` durante a execução muda os binários; é a mesma classe dos programas
instalados (D-0053).

## Critérios de aceite

- [ ] O roteiro do item 1, com um processo que cria a pasta durante a execução, não executa nada plantado.
- [ ] Cada defeito do item 4 reprova, plantado sozinho.
- [ ] Os casos `release-*` passam em macOS e em Linux com `dash`.
- [ ] Definition of Done (specs/002) atendida
