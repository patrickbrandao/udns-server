---
id: "049"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["046"]
arquivos: [Makefile, scripts/, test/, docs/development.md, CHANGELOG.md]
---

# Correções das revisões das tarefas 039 e 045

A revisão da 039 (`fe13e2d`) aprovou a entrega (selftest completa: 45 casos, todos passaram; os três defeitos
plantados reprovam) e achou um buraco no item 3 e seis pontos baixos. A revisão da 045 (`74b7c9d`) achou que as
iscas do teste de contexto não pegam erro de manutenção no bloco de velocidade do `.dockerignore`. Logs em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev039-work/` e `rev045-work/`.

## Achados

1. **Média — o estágio `test` pode ser neutralizado** (`test/containers/checks_test.go:329`, `testStageProblems`):
   só procura as palavras `go test` e `./...` no mesmo `RUN`; o `./...` de um `go vet` basta. Com
   `go vet ./... && go test -count=1 -run '^$' ./cmd/...` no `Dockerfile`, `make containers` e `make image-test`
   passaram. A função também aceita `|| true`, `-run '^$'`, `-short`, `./cmd/...`, `-list .` e
   `echo go test ./...`. Linha 342: um segundo `COPY --from=<outro estágio> ... /usr/local/bin/` (destino pasta)
   depois do `COPY` legítimo não é visto.
2. **Média — o bloco de velocidade do `.dockerignore` não tem verificação** (`checks_test.go:627-638`,
   `baitNames`; `test/check/selftest-containers.sh`): acrescentar `web/dist` (ou `**/dist`) ao bloco, ou remover a
   linha `**/node_modules/**` do fim, passa em `TestContainers/build-context`, embora entrem 296 e 3.595 arquivos
   ignorados pelo Git (`web/dist/id_rsa.pub`, `cmd/**/node_modules/**/x.go`...). As iscas dentro de pastas são só
   `node_modules/bait`, `.idea/bait`, `.grill/bait`, `secrets/bait`, `logs/bait.log`.
3. **Baixa — `[ignored]` aceita demais** (`scripts/check-ignored.sh:48` e `:54`): qualquer arquivo dentro de uma
   pasta `coverage`, `.cache` ou `node_modules` em `cmd/`, `internal/`, `web/src/`, `test/`, e também `*.test`,
   `coverage.out`, `*~`. Não foram listados: `internal/z/coverage/server.key`, `internal/x/prod.test`,
   `internal/x/coverage.out`, `internal/w/.cache/id_rsa`, `internal/y/node_modules/evil/evil.go`,
   `cmd/x/server.pem~`.
4. **Baixa — `TestMain` que sai com 0 sem chamar `m.Run()`** não gera evento de pulo: o pacote aparece `ok` e
   `[test]` passa (`test/check/testreport/main.go:276-322`).
5. **Baixa — `scripts/test-exec.sh:18`** decide pelo nome do binário (`log.test`): qualquer pacote cujo último
   elemento seja `log` recebe a variável do disco cheio.
6. **Baixa — ensaio de versão indistinguível** (`scripts/release.sh:161`): `RELEASE_REHEARSAL=1` gera os mesmos
   nomes e o mesmo `SHA256SUMS` da versão real e sobrescreve `dist/`.
7. **Baixa — mensagem** (`checks_test.go:617`): `X reached the build context...` não diz que um arquivo legítimo
   novo exige atualizar `contextOutside` no teste.
8. **Baixa — intervalos de saúde não conferidos:** `HEALTHCHECK --interval=8760h` ou `--retries=1000000` e o
   `interval` do Compose passam.

## O que fazer

1. O teste confere o COMANDO do estágio `test` contra uma forma fixa (a linha de hoje, ou um conjunto fechado de
   formas aceitas escrito no teste): todos os pacotes (`./...`), sem `-run`, `-short`, `-list`, `|| true`, `;`,
   redirecionamento do código de saída nem `echo`; e todo `COPY --from` do estágio final para o caminho do binário
   vem do estágio que descende do `test`. Casos novos na `selftest-containers` para pelo menos: `-run '^$'`,
   `|| true`, `./cmd/...` só, segundo `COPY` do binário.
2. Iscas novas no teste de contexto, com nomes que uma negação traz de volta, dentro de `node_modules`, `.cache`,
   `.git`, `web/dist` e `web/coverage` (por exemplo `id_rsa.pub`, `bait.go`, `x.key.go`) em pastas admitidas
   (`cmd/`, `internal/`, `web/`, `web/src/`); verificação estática de que cada nome do bloco de velocidade do
   `.dockerignore` tem a linha de pasta `**/X/**` depois da última negação; dois casos na `selftest-containers`
   (acrescentar `web/dist` ao bloco; remover a linha de pasta de `node_modules`). O `.dockerignore` não é alterado
   por esta tarefa.
3. `[ignored]`: dentro das pastas de código, as pastas de ferramenta só são aceitas onde a ferramenta de fato as
   cria (lista de caminhos fixos, não qualquer nível), e `*.test`, `coverage.out`, `*~` só nos lugares em que o
   `make check` os gera. Os seis exemplos do achado 3 reprovam.
4. Pacote com arquivos de teste que termina `ok` sem nenhum teste executado reprova (ou entra na lista de pulos
   conhecidos com motivo).
5. A variável do disco cheio vai só para o binário de teste de `internal/log` (por caminho do pacote, não pelo
   nome do binário).
6. O ensaio não pode ser confundido com uma versão: grava em outra pasta (`dist/rehearsal/` ou equivalente,
   ignorada pelo Git) e os nomes dos arquivos e a versão embutida no binário levam a marca de ensaio.
7. A mensagem diz o que fazer.
8. Intervalo, tempo limite, tentativas e período inicial do `HEALTHCHECK` (Dockerfile, Compose, imagem e contêiner)
   conferidos contra valores fixos escritos no teste, iguais aos de hoje; se a specs/003 não os traz, relate os
   valores para eu registrar.

## Critérios de aceite

- [ ] Cada defeito plantado dos achados 1 a 5 e 8 reprova a verificação correspondente; os casos novos do
      selftest reprovam quando a proteção é desfeita (mutação).
- [ ] `make check`, `make containers`, `selftest-containers.sh` inteira e os casos afetados de `selftest.sh`
      passam no commit entregue, depois do último rebase; `make dist VERSION=0.0.1` no `main` gera os mesmos
      SHA-256 de antes desta tarefa.
