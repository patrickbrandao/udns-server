---
id: "094"
status: aberta
responsavel:
reservada-em:
papel: revisor
fase: F1
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["079"]
arquivos: [test/check/, scripts/, Makefile, docs/development.md, CHANGELOG.md]
---

# Ajustes dos caches da verificação

## O que fazer

Achados da revisão da 069 (`9d07b6a`, aprovada):

1. **Média, documentação:** o Go confere só o tamanho da saída guardada. Quem escreve em `.cache/check-cache/` ou no volume
   `udns-server-check-cache-<uid>` muda o que a verificação compila. Dizer isso em "What the check does not cover".
2. **Binários publicados:** `make dist` compila sem usar nenhum cache compartilhado (pasta própria, criada vazia e apagada no
   fim), para que uma entrada adulterada ou velha nunca chegue a uma versão. Provar com uma entrada plantada.
3. **Baixa:** pasta `go-01` ou `go-+1` trava a verificação em laço infinito (`test/check/gocache/main.go:174`): aceitar só o nome
   canônico.
4. **Baixa:** `go-<n>` que é link simbólico escapa do limite (`main.go:284`, `:345`): recusar o que não for pasta ou arquivo regular.
5. **Baixa:** a trava é herdada por processos órfãos e segura a pasta antiga: documentar como achar quem a segura.
6. **Baixa:** `linkLastUsed` para no primeiro arquivo que não cabe (`main.go:338`): seguir para o próximo.
7. **Baixa:** em pasta com espaço, `make tidy` reprova com mensagem enganosa (`Makefile:248`).
8. **Baixa:** documentar como apagar o que ficou de antes: `~/Library/Caches/go-build`, `$TMPDIR/node-compile-cache` e o volume
   antigo. E como rodar `go test` à mão sem encher o cache do usuário.

As linhas citadas são do commit revisado.

## Critérios de aceite

- [ ] Cada correção de código tem teste que reprova sem ela.
- [ ] Os casos do selftest que tocam as partes alteradas passam.
- [ ] Definition of Done (specs/002) atendida
