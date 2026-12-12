---
id: "046"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [Makefile, .githooks/pre-push, scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 031

A revisão da 031 (`fe22838`) aprovou as seis proteções novas (cada uma coberta pelo selftest, por mutação), mas
achou caminhos deliberados que ainda produzem "passou" com defeito. Logs em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev031-work/`.

## Achados

1. **Média — variáveis trocam o que `check` executa.** Com defeito de `fmt` plantado, saída 0 e a linha
   `check: all steps passed` com: `make check CHECK_STEPS=`, `make check CHECK_STEPS=tidy`,
   `MAKEFLAGS='CHECK_STEPS=' make check`, `MAKEFLAGS='-- CHECK_STEPS=tidy' make check`,
   `make check-full CHECK_STEPS= CHECK_FULL_STEPS=`, `make check MAKE_PROGRAM=<script que sai 0>`,
   `make check ROOT=<pasta com check-steps.sh falso>`; no make 4.4.1, também
   `MAKEFLAGS='--eval=override\ CHECK_STEPS:=' make check`. O gancho não é afetado (limpa `MAKEFLAGS`).
2. **Média — o gancho repassa `TOOLS_DIR` do ambiente.** `TOOLS_DIR=<pasta com golangci-lint, govulncheck e
   gitleaks que só fazem exit 0> git push` liberou um commit com defeito de lint e um token com formato real
   (`secrets: no leaks found`, `check: all steps passed`). Vale igual para `TOOLS_DIR=... make check`.
3. **Baixa — saídas 0 sem executar nada e sem a linha de sucesso:** `make -o check check`,
   `make -o check-full check-full`, `make check SHELL=/usr/bin/true`, `make check MAKECMDGOALS=help -i`.
4. **Baixa — no GNU make 4.4.1, `-O` é recusado por engano** (`make -O check`, `--output-sync=target`, `-Oline`),
   com mensagem errada: a palavra `Otarget`/`Oline` de `MAKEFLAGS` é lida como grupo de letras.
5. **Baixa — selftest:** `expect_fail_in` mostra só 25 linhas e esconde qual teste falhou; o cabeçalho e
   `docs/development.md` dizem "about 20 minutes" e a execução completa levou 83 min com a máquina carregada
   (cerca de 50 sem carga); `mktemp -d` ignora `TMPDIR` no macOS.
6. **Baixa — texto sobre rede:** o cabeçalho do `Makefile` e `docs/development.md` dizem que só `govulncheck` e
   `npm audit` usam a rede; `image-test` também precisa dela com o cache do build frio (`go mod download`, `npm ci`).

## O que fazer

1. `check` e `check-full` (e as etapas avulsas chamadas por eles) não aceitam variável vinda da linha de comando,
   de `MAKEFLAGS`, de `--eval` nem do ambiente que troque a lista de etapas, os programas, as pastas de ferramentas
   ou os scripts: ou a variável é fixada no `Makefile` de modo que nada de fora a troque, ou a execução é recusada
   com mensagem que nomeia a variável. As variáveis que o uso normal precisa (por exemplo `CHROME_PATH`, as do
   Docker) ficam numa lista explícita e documentada, e nenhuma delas pode fazer uma etapa passar sem rodar.
2. O gancho roda `make check` com ambiente controlado: só as variáveis de uma lista explícita passam.
   `TOOLS_DIR` deixa de ser lida do ambiente em `check`.
3. `-o <alvo de verificação>`, `SHELL=`, `MAKECMDGOALS=` forjado: recusados ou sem efeito.
4. `-O`/`--output-sync` aceitos no make 4 sem enfraquecer a recusa de `-i -n -t -q -e` (as mesmas ~100 variantes
   da revisão continuam recusadas, no make 3.81 e no 4.4.1).
5. Selftest: a falha mostra o nome do teste ou a etapa que reprovou (linhas `--- FAIL`, `FAIL [etapa]`); o texto
   do tempo é corrigido; a pasta de trabalho respeita `TMPDIR`.
6. Texto sobre rede corrigido.

Inerente, sem ação (a documentação diz o que a verificação não cobre): `make -f outro.mk check`, programa falso
no `PATH`, `git push --no-verify`, commit que tira uma etapa da lista (só o selftest acusa).

## Critérios de aceite

- [ ] Cada comando dos achados 1 a 3, com defeito plantado, termina com código diferente de 0 e sem a linha de
      sucesso, no make 3.81 (macOS) e no 4.4.1 (contêiner Linux); o envio do achado 2 é barrado.
- [ ] Casos novos no selftest para: variável de linha de comando, variável em `MAKEFLAGS`, `TOOLS_DIR` no ambiente
      do `make check` e do gancho, `-o check`, `SHELL=`; cada um reprova quando a proteção é desfeita (mutação).
- [ ] `make check`, `make check-full` (ou as etapas dele que a máquina permitir, dizendo quais), `make help`,
      `make dist VERSION=0.0.1`, `make tools`, `make dev-up`/`dev-down` continuam funcionando no uso normal.
- [ ] As provas valem no commit entregue, depois do último rebase.
