---
id: "068"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-13
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/]
---

# make containers deixa um volume anônimo por execução

## O que fazer

Achado da sessão principal em 2026-12-13: havia 161 volumes anônimos vazios, do usuário 10001 (a pasta `/data` da nossa
imagem), criados pelos testes. `test/containers/run_test.go:693` cria o contêiner `<projeto>-export` com `docker create`
e o apaga na linha 698 com `docker rm -f`, sem `-v`; a limpeza geral (`:1113`) já usa `-v`, mas não o encontra mais.

1. Apague o volume junto com o contêiner, também quando o teste falha no meio.
2. Procure outros recursos que o teste crie e não apague (contêiner, volume, rede, imagem, pasta temporária).
3. Ao fim, o próprio teste acusa um volume criado por ele que tenha sobrado, sem confundir com os de outros projetos ou de
   outra execução em paralelo.

## Critérios de aceite

- [ ] `make containers`, passando ou falhando, não aumenta a quantidade de volumes; medido antes e depois.
- [ ] Sem o `-v`, o teste reprova com o nome do volume.
- [ ] `make containers` e `sh test/check/selftest-containers.sh` passam no commit entregue e não deixam recursos.
- [ ] Nenhum recurso de outro projeto é tocado; nunca `prune`.
- [ ] Definition of Done (specs/002) atendida
