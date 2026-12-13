---
id: "107"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [Dockerfile, scripts/release.sh, scripts/check-tests.sh, test/check/testreport/, scripts/check-image.sh, test/check/, Makefile, docs/development.md, CHANGELOG.md]
---

# Proteção da versão publicada

Achados da revisão da 098 (`efba160`, aprovada). Nenhuma variável, arquivo de configuração ou cache plantado mudou a soma de um binário
sem erro. As linhas são desse commit; a 104 muda os mesmos arquivos. **Fechar antes da 0.0.2:** o item 1 é de segurança.

## O que fazer

1. **Média, toolchain sem conferência** (`release.sh:206-207`): `go env GOMODCACHE` e `go env GOPROXY` rodam sem `GOTOOLCHAIN`. Com o Go
   instalado diferente do `go.mod`, executam o toolchain extraído em `~/go/pkg/mod/golang.org/toolchain@...`, que ninguém confere; um
   script plantado ali rodou e escolheu a pasta de módulos e os proxies. Contraria specs/003 ("toolchain só entram depois de
   conferidos"). Usar `GOTOOLCHAIN=local` e procurar outras chamadas iguais nos scripts da versão.
2. **Média, caso `release-image` não prova nada** (`selftest.sh:1894`, `:1905`): sem o contexto `build` e sem o `no-cache` do alvo `image`,
   a imagem volta a ser compilada no Docker e o caso passa. Adulterar entradas das duas arquiteturas, com a primeira construção em outra
   data, e cobrar que nenhum `go build` rode dentro do `bake`.
3. **Média, falha na conferência deixa a imagem com o nome final** (`release.sh:292-304`): carregar com nome provisório, conferir e só
   então dar o nome final; em falha, remover a provisória. A imagem de uma execução anterior fica intacta.
4. **Média, testes da imagem vindos do cache** (`release.sh:258`, `selftest.sh:1877`): em `make image`, o estágio `test` roda sempre, sem
   cache, também no ensaio. Caso novo: com um teste que falha, `make image` não cria imagem.
5. **Baixa, `workspaces` em pasta acima do repositório** entra no `npm ci` (`release.sh:220-223`): desligar e testar, inclusive com
   `package-lock.json` do ancestral.
6. **Baixa, garantias sem teste.** Passaram: Git sem isolamento, sem o `cmp` da leitura de volta, sem `no-cache` no alvo `image`, sem a guarda
   `[ -L "$old" ]` e com a guarda `owner_runs "$$"` trocada por `true`.
7. **Baixa, `release-leftovers` morre em vez de relatar** (`selftest.sh:1776`) quando a pasta de uma execução viva some.
8. **Baixa, pasta com espaço** (`Makefile:579`, `:583`): `$(ROOT)` e `IMAGE` sem aspas.
9. **Baixa, `--clean-environment` como primeiro argumento** pula a limpeza do ambiente em chamada direta (`release.sh:48-49`).
10. **Baixa, texto:** só o binário é reprodutível; o resumo da imagem muda a cada execução. Dizer isso em `docs/development.md`.

Da entrega da 103 (`7539547`):

11. **Baixa, caso `test-stuck`** roda todos os pacotes com limite de 20 s e deixa dois processos de `test/compare` sem pai. A correção está
    pronta e não foi enviada, por falta de disco: `scratchpad/103-selftest.patch`, na pasta de trabalho da sessão.
12. **Baixa, limite de tempo na imagem** (`Dockerfile:71`): `go test -count=1 ./...` usa o limite de 10 minutos. Usar o mesmo de
    `scripts/check-tests.sh`, 30 minutos, sem repetir o número à mão se for simples.

Da revisão da 103 (`7539547`, aprovada):

13. **Baixa, crescimento lento dos testes** (`check-tests.sh:120`): com 30 minutos de limite, um pacote pode triplicar de custo sem sinal. Avisar,
    sem reprovar, quando um pacote passar de um tempo de referência, com o tempo no aviso.
14. **Baixa, `store-norace`** (`Makefile:420`): não tem caso no autoteste e não acusa teste pulado. Passar pelo mesmo relatório da etapa
    `test` e acrescentar o caso.

## Critérios de aceite

- [ ] Um toolchain plantado na pasta extraída não é executado por `make dist` nem por `make image`, com caso no autoteste.
- [ ] Cada defeito do item 6, o do item 2 e o do item 4 reprovam o autoteste, plantados um a um.
- [ ] Uma conferência que falha não deixa imagem nova, e a anterior com o mesmo nome continua lá.
- [ ] `make dist` e `make image` passam em pasta com espaço.
- [ ] `test-stuck` acusa o teste travado e não deixa processo.
- [ ] Definition of Done (specs/002) atendida
