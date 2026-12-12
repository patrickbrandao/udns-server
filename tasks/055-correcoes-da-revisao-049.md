---
id: "055"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/, test/check/selftest-containers.sh, CHANGELOG.md]
---

# Correções da revisão da tarefa 049

A revisão da 049 (`9c364ac`) aprovou a entrega (os oito achados originais fechados; `make check`,
`make containers` e os selftests passam; bloco de velocidade protegido), com um achado médio e três baixos.
Evidências em `/private/tmp/claude-502/s/629229712361/scratchpad/rev049-work/` (`var/*.Dockerfile`, `var/*.static`,
`var/*.build`, `di/`, `gen.py`, `var2.py`).

O limite do que esta verificação cobre está em D-0053, item "Limite da verificação do Dockerfile".
Em paralelo, a tarefa 052 altera `Makefile`, `scripts/`, `.githooks/`, `test/check/selftest.sh` e
`docs/development.md`: não toque nesses arquivos.

## Achados

1. **Média — o estágio `test` ainda pode ser neutralizado** (`test/containers/checks_test.go`). Passam em
   `TestRepositoryFiles`, e as marcadas também em `make containers` e `make image-test`:
   - `USER 10001:10001 \` + linha em branco + o `RUN`: o leitor do teste (`instructions()`, l. 311-325) encerra a
     instrução na linha em branco; o Docker continua, e o `RUN` vira argumento do `USER`. Nenhum teste roda
     (`make containers` rc=0).
   - `ENV GO\` + `FLAGS=-run=^$` no `source`: o teste junta as linhas com espaço e a regex `goSettings` (l. 381)
     não casa; o Docker lê `GOFLAGS` (`make image-test` rc=0).
   - `ARG A=GOFL`, `ARG B=AGS`, `ENV ${A}${B}=-run=^$`; `RUN ... printf 'GOFL%s=...' AGS > .../go/env`.
   - `SHELL ["/bin/true"]` no `source`, reposto no `build` (`make containers` rc=0).
   - `RUN find /src -name '*_test.go' -delete` no `source`, ou por `ONBUILD`.
   - `# escape=` com crase na primeira linha e `LABEL zz=a\` + segundo `COPY --from=fast` do binário: a imagem
     entrega binário de estágio fora do encadeamento (`make containers` rc=0).
   - segundo `COPY --from=fast ... "/usr/local/bin/udns-server"` (destino entre aspas) ou com `\r` no fim
     (`copyDest`/`resolveDir`, l. 538-567).
   - limites que a 049 declarou e que fecham com a mesma correção: `go` trocado por script num `RUN` do
     `source`; `RUN` no `build` que edita o código ou monta outro estágio; origem do `COPY` do binário.
2. **Baixa — `**/*_test.go` no fim do `.dockerignore` passa em tudo** (`run_test.go:509-514` só exige
   `cmd/udns-server/main.go` no contexto): o contexto cai de 136 para 78 arquivos e o estágio `test` não tem o
   que testar.
3. **Baixa — falso positivo:** trocar a ordem das três linhas do bloco de velocidade reprova
   (`checks_unit_test.go:55-56`) com mensagem que não diz o que fazer.
4. **Baixa — `# syntax=docker/dockerfile:1` é aceito**, e `dockerfilePins` não vê esse frontend sem digest.

## O que fazer

1. O `Dockerfile` inteiro passa a ser conferido por forma fixa, não só o estágio `test`: a sequência de
   instruções de TODOS os estágios (texto exato depois de normalizar espaços e comentários, como já se faz em
   `testStage`), de modo que qualquer instrução nova, removida ou alterada reprove no `make check`
   (`TestRepositoryFiles`) com a mensagem que manda atualizar o texto esperado no mesmo commit. E o leitor do
   teste recusa o que ele e o Docker podem ler de modo diferente, em qualquer lugar do arquivo: diretivas
   (`# escape=`, `# syntax=`, `# check=`), `SHELL`, `ONBUILD`, heredoc, continuação seguida de linha em branco ou
   de comentário, continuação no meio de palavra, aspas e barras invertidas em destino de `COPY`/`ADD`, `\r` e
   caracteres de controle. As verificações de propriedade que já existem (linhagem do binário, `GOFLAGS`,
   fixação por digest, usuário) ficam: a forma fixa não as substitui.
2. Todo `*_test.go` versionado de `cmd/` e `internal/` chega ao contexto e ao estágio `source` (contagem e nomes
   conferidos contra `git ls-files`); o número de pacotes com `ok` no estágio `test` é conferido contra a lista
   de pacotes com teste (nenhum `[no tests to run]`, nenhum `[no test files]` onde o repositório tem teste).
3. O bloco de velocidade é comparado como conjunto, ou a mensagem diz o que alterar.
4. Casos em `selftest-containers.sh` para cada variação do achado 1 e para o achado 2, cada um reprovando quando
   a proteção é desfeita.

## Critérios de aceite

- [ ] Todas as variações de `rev049-work/var/` que hoje passam reprovam em `TestRepositoryFiles` (e em
      `make containers`), com mensagem que diz o que fazer; o `Dockerfile` real passa.
- [ ] `**/*_test.go` no `.dockerignore` reprova; as mutações `mutA`…`mutE` continuam reprovando.
- [ ] `make check`, `make containers` e `selftest-containers.sh` inteira no commit entregue.
