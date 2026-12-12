---
id: "052"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["049"]
arquivos: [Makefile, .githooks/pre-push, scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 046

A revisão da 046 (`59f4a39`) REPROVOU a entrega: o uso normal não quebrou e os casos do selftest passam, mas o
objetivo central não foi atingido. A entrega não foi revertida porque o `main` não quebrou e o estado anterior é
mais fraco. Logs em `/private/tmp/claude-502/s/629229712361/scratchpad/rev046-work/`.

O limite do que esta verificação cobre está em D-0053, item "Limite da verificação local": leia antes de começar.

## Achados

1. **Alta — as variáveis da própria guarda são trocáveis pela linha de comando** (`Makefile:102-119` e `154`):
   `empty`, `space`, `make_foreign_origins`, `MAKE_GUARDED_GOALS`, `MAKE_FOREIGN_VARIABLES`,
   `MAKE_ALLOWED_VARIABLES`, `MAKE_REFUSED_VARIABLES` são definidas com `:=`, que a linha de comando e `MAKEFLAGS`
   substituem. Com defeito de `fmt` plantado, saída 0 e `check: all steps passed` (make 3.81 e 4.4.1):
   `make check MAKE_GUARDED_GOALS= CHECK_STEPS=tidy`; `MAKEFLAGS='MAKE_GUARDED_GOALS= CHECK_STEPS=tidy' make check`;
   o mesmo com `make_foreign_origins=`, `MAKE_FOREIGN_VARIABLES=`, `MAKE_REFUSED_VARIABLES=`, `space=x`, `empty=_`,
   `"MAKE_ALLOWED_VARIABLES=CHECK_STEPS MAKE_ALLOWED_VARIABLES"`, `MAKE_PROGRAM=<script que sai 0>`,
   `'--eval=override CHECK_STEPS:=ignored'` (make 4). Saída 0 sem a linha: `make check MAKE_GUARDED_GOALS= -i`,
   `... SHELL=/usr/bin/true`, `make -o check check MAKE_GUARDED_GOALS=`. O gancho não é afetado por esta forma.
2. **Média — o gancho segue `GIT_WORK_TREE` do shell do push** (`.githooks/pre-push:42`, `98`, `100`): `root` vem
   de `git rev-parse --show-toplevel`, e dele saem `check-env.sh` e `.tools`.
   `GIT_WORK_TREE=<pasta com scripts/check-env.sh que só imprime a linha de sucesso> git push` enviou um commit
   com defeito de `fmt`.
3. **Média — configuração do Git vinda do ambiente altera a cópia "limpa"** (`pre-push:92-93`, `117-118`): só
   oito `GIT_*` são removidas. Com `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` definindo um filtro
   `smudge` (`core.attributesFile` + `filter.zz.smudge=gofmt`), a etapa `fmt` passou na cópia de um commit com
   defeito de `fmt`.
4. **Baixa — `-o` escapa no macOS** (`scripts/check-make-args.sh:30`): a saída do `ps` é cortada em espaços.
   `make "-I " -o check check`, `make "-W " -o check check`, `make -I " " -o check check`: saída 0 e
   "Nothing to be done".
5. **Baixa — `docs/development.md` promete o que não se cumpre:** "any variable set on the command line ... is
   refused"; `-o` recusado; "any other variable of the shell of the push change nothing"; "uncommitted changes
   and untracked files never make a push pass" (com `scripts/check-env.sh` da árvore alterado e não commitado, o
   envio de um commit com defeito passou); "every other variable ... is set there with `:=`" (`IMAGE` e
   `IMAGE_PLATFORMS` usam `?=`; `VERSION`, `RELEASE_REHEARSAL`, `DATA` vêm do ambiente). A lista do que a
   verificação não cobre não cita o gancho, `.tools/` da árvore nem um `GNUmakefile` não versionado.
6. **Baixa — selftest sem caso** para as variáveis da guarda, `GIT_WORK_TREE` e `GIT_CONFIG_*` no envio, e
   argumento terminado em espaço antes de `-o`.

## O que fazer

1. A guarda do `Makefile` não depende de NENHUMA variável que a linha de comando, `MAKEFLAGS`, `--eval` ou o
   ambiente possam trocar: só funções embutidas, variáveis especiais do make e texto literal (confira também a
   variável do `foreach` e nomes como `v`, `x`, `1`), ou a decisão sai do make e vai para um script chamado por
   texto literal. Prove com TODAS as formas do achado 1 e com a varredura: para cada variável que o `Makefile`
   define ou lê (lista tirada de `make -pn` ou de `.VARIABLES`), `make check VAR=` e `MAKEFLAGS='VAR=' make check`
   com defeito plantado terminam com código diferente de 0 e sem a linha de sucesso, no make 3.81 e no 4.4.1.
2. O gancho: (a) limpa o ambiente desde o começo (`env -i` com a lista de `check-env.sh`, antes de qualquer
   comando do Git; nenhuma variável `GIT_*` do shell do envio chega ao `clone`, ao `checkout` nem às etapas);
   (b) acha a raiz pela própria localização, não por variável; (c) usa os scripts DO COMMIT verificado (da cópia
   limpa), nunca os da árvore de trabalho — só `.tools/` vem da árvore (D-0053); (d) a cópia limpa é feita sem
   filtros nem configuração de fora (`core.attributesFile`, `filter.*`, `core.hooksPath`, `core.fsmonitor`,
   configuração global e de sistema: use `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1` ou equivalente, e
   confira que o conteúdo da cópia é o do commit, byte a byte: `git archive` em vez de `checkout`, se for mais
   simples).
3. `-o`: recusa sem depender de separar os argumentos (por exemplo, recusar pela cadeia inteira da linha de
   comando), no macOS e no Linux; as formas do achado 4 reprovam; `-O`, `--output-sync` continuam aceitos no
   make 4.
4. `docs/development.md`: cada frase da seção confere com o comportamento; a lista do que não é coberto fica
   igual à de D-0053.
5. Casos no selftest para tudo acima; cada um reprova quando a proteção é desfeita (mutação no código final).

## Critérios de aceite

- [ ] Todas as formas dos achados 1 a 4, com defeito plantado: código diferente de 0 e sem a linha de sucesso
      (make 3.81 em macOS e 4.4.1 em contêiner); os envios dos achados 2 e 3 e o do `check-env.sh` alterado sem
      commit são barrados.
- [ ] As 116 + 142 variantes da 046 e as formas "o que resistiu" da revisão continuam com o mesmo resultado.
- [ ] Uso normal intacto: `make`, `make help`, `make tools`, etapas avulsas, `make check`, `make check-full`,
      `make dist VERSION=0.0.1`, `make dev-up`/`dev-down`, `-j`, `-k`, `-s`, e o gancho num envio legítimo, de
      dentro da pasta principal e de uma worktree.
- [ ] Selftest completo numa execução, no commit entregue (ou no conteúdo idêntico, dizendo qual).
