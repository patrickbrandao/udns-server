---
id: "066"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/, docs/development.md, Makefile]
---

# Exemplos que faltam nas guardas do .dockerignore

## O que fazer

Achados baixos da revisão da 063 (commit `5ec9c68`), com reproduções em `scratchpad/rev063-work/`. Só testes e documento.

1. `protectedSources` (`test/containers/checks_test.go:1019`): `server.key.bak` não representa `**/*.key.*`, porque
   `**/*.bak` já o cobre. Retirar os padrões de cópia com sufixo passa até em `make containers`, e `cmd/server.key.old`
   entra. Use exemplos que só o padrão da família cobre, como `server.key.old`, `server.pem.1`, `server.crt.old` e
   `api.token.old`; vale também para `baitNames`.
2. `protectedFolders` (`:1043`) não tenta os exemplos direto em `cmd/`, `internal/`, `web/` e `web/src/`: `!cmd/*` e
   `!internal/*.key` passam em `go test`.
3. `ignoreRules` (`:937`) lê diferente do Docker três sintaxes: classe POSIX (`[[:alpha:]]`), barra invertida seguida de
   letra ou dígito, e classe negada ou com intervalo que inclui `/`. Recuse-as com mensagem, como já faz com `a**b`.
4. O pacote passou de cerca de 4 s para 18 a 32 s dentro do `make check`. Reduza o custo de `TestProtectedProblems`.
5. `TestLeftOut` não fixa quatro pontos da leitura: `**` final com zero nomes, `**` do meio com zero pastas, e o corte de
   espaços antes e depois do `!`.
6. Sobra da 065: o comentário da etapa `orphans` no `Makefile` (linhas 24 a 26) ainda cita a máquina local como alvo. Só o
   comentário muda.

## Critérios de aceite

- [ ] As reproduções dos itens 1, 2 e 3 reprovam em `go test ./test/containers`, com o nome do que falta ou entra.
- [ ] Os quatro mutantes do item 5 reprovam.
- [ ] O pacote leva menos de 2 vezes o tempo anterior à 063 (commit `ba2ec95`), medido com detector de corrida.
- [ ] O passo a passo de `docs/development.md` continua passando; `make containers` e `selftest-containers.sh` passam.
- [ ] Definition of Done (specs/002) atendida
