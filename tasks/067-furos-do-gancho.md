---
id: "067"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [.githooks/, scripts/, Makefile, test/check/, docs/development.md, CHANGELOG.md]
---

# Furos que sobraram no gancho de envio

## O que fazer

A revisão da 060 (commit `19c6daf`) reprovou a entrega. Ela fica no `main`, porque sem ela o gancho é mais fraco, e esta
tarefa a corrige. Reproduções em `scratchpad/rev060-work/` (`toy/lib.sh`, `toy/t1.sh` a `t7.sh`, `mut.sh`).

1. **Média.** `.githooks/pre-push:178`: a origem do envio pode ter espaços, e o `read` de quatro campos toma outra parte
   dela pelo ref remoto. Com um título de commit escolhido, o gancho lê "apagado, nada a verificar" e o commit defeituoso
   chega ao `main`. Leia os três últimos campos a partir do fim. Uma origem honesta com espaço, como
   `'HEAD@{0 minutes ago}:refs/heads/main'`, é verificada e passa. Uma linha fora do formato barra o envio.
2. **Média, veio da 060.** O título do commit é impresso com `echo`, que interpreta barra invertida no `/bin/sh` do macOS
   e no dash: `\033`, `\007` e `\c` viram controle do terminal. Nada que venha de commit, ref ou remoto passa por `echo`
   nem como formato de `printf`, e só caracteres imprimíveis sem efeito de direção saem (fora: C0, C1, U+202A a U+202E,
   U+2066 a U+2069). Confira os outros scripts que o gancho chama.
3. **Média.** O autoteste não prova duas regras: que para `main` só conta o histórico que o remoto informa (linha 218), e
   que a ponta de um branch é sempre verificada (linha 229). As mutações em `mut.sh` precisam reprovar.
4. **Média.** O primeiro envio de `main` a um remoto vazio é impossível, porque os primeiros commits não têm `make check`.
   O documento diz que leva horas e manda rodar `git fetch`; a mensagem manda reescrever o histórico. Não crie exceção no
   gancho: corrija o documento e a mensagem, que não pode sugerir reescrever o `main` já publicado.
5. **Baixa.** Etiqueta e outros branches descontam o `<remoto>/main` local, que pode estar adulterado ou ser de outro
   remoto, e as versões são etiquetas. Pergunte ao remoto o `main` dele, ou explique por que não dá.
6. **Baixa.** `Makefile:308`: `make hooks` falha em caminho com espaço, por falta de aspas.
7. **Baixa.** Documente: a pasta principal em commit sem o gancho, ou com ele alterado, vale para todas as worktrees;
   `git send-pack` não roda o gancho; `core.hooksPath` no `config.worktree` de outra worktree o anula só nela; repositório
   copiado com `cp -R` continua usando o gancho do original.
8. Sobra da 065: o comentário da etapa `orphans` no `Makefile` (linhas 24 a 26) ainda cita a máquina local como alvo.

## Critérios de aceite

- [ ] As reproduções dos itens 1 e 2 são barradas ou saem limpas, em macOS e em Linux (dash), com caso no autoteste.
- [ ] As duas mutações do item 3 reprovam, e as da 060 continuam reprovando.
- [ ] Uma etiqueta sobre commit que não está no `main` do remoto é verificada, mesmo com `<remoto>/main` adulterado, salvo
      se o item 5 for recusado com justificativa.
- [ ] Os envios legítimos da revisão da 060 continuam passando.
- [ ] `test/check/selftest.sh` passa inteiro no commit entregue.
- [ ] Definition of Done (specs/002) atendida
