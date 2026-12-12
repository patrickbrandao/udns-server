---
id: "031"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["022"]
arquivos: [Makefile, scripts/, test/, .githooks/, docs/development.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 010

Achados da revisão do commit `e08d363`. Os seis critérios da tarefa 010 se confirmaram por execução. Sobram duas
formas de passar com defeito, ambas por ação deliberada (itens 1 e 2), de severidade média.

## O que fazer

1. **Média.** `MAKEFLAGS=-i make check` devolve 0 e imprime `check: all steps passed` mesmo com linhas `FAIL`; o
   gancho `pre-push` herda a variável e libera o envio (`Makefile:134-136`, `.githooks/pre-push:116`). O gancho limpa
   `MAKEFLAGS` e as demais variáveis do `make` antes de verificar, e o `check` só anuncia sucesso quando todas as
   etapas terminaram com sucesso, qualquer que seja a opção do `make` (`-i`, `-k`, `-n` não podem produzir a linha de
   sucesso nem liberar o envio). Vale também para `check-full` e para as etapas da tarefa 022.
2. **Média.** Um comentário `gitleaks:allow` na linha silencia qualquer regra, em qualquer arquivo
   (`scripts/check-secrets.sh:61`), e `docs/development.md` (linhas 145-147) o recomenda. A tarefa 010 restringiu a
   lista de exceções a dois valores falsos em `_test.go`. Usar `--ignore-gitleaks-allow` e tirar a recomendação.
3. **Baixa.** Um arquivo atrás de uma tag de compilação fora de darwin e linux (`//go:build integration`,
   `_freebsd.go`) com erro de compilação e de lint passa em `fmt`, `compile`, `lint`, `test` e `coverage`. O produto é
   só Linux: uma etapa reprova qualquer arquivo Go versionado que nenhum dos alvos verificados compila, com a lista
   dos arquivos.
4. **Baixa.** `docs/development.md` (linhas 100-101) diz que o gancho acrescenta "a fresh `npm ci` (a few seconds)";
   medido: 26 s na cópia limpa e 48 s no `make tools`. Corrigir o texto com o tempo real.
5. **Baixa.** `test/check/selftest.sh` não permite escolher casos (tudo ou nada, cerca de 20 minutos). Permitir
   rodar um caso ou uma lista, e listar os casos.
6. Casos novos no `selftest` para os itens 1, 2 e 3.

## Acréscimo (revisão da tarefa 032)

O `make check` não constrói a imagem: um teste que lê arquivo de fora do contexto do build (`2bc626b`) quebrou
`docker build --target test` e passou por duas entregas sem ser notado. Acrescentar ao `make check` a construção do
estágio `test` da imagem (ou, se o tempo não permitir, uma verificação equivalente e barata de que todo arquivo lido
pelos testes está no contexto do build), e ao `make check-full` a construção completa.

## Critérios de aceite

- [ ] As reproduções da revisão (itens 1, 2 e 3) passam a reprovar, pelo `make check` e pelo gancho com remoto local.
- [ ] `make check` e os casos afetados do `selftest` passam.
- [ ] Definition of Done (specs/002) atendida.
