---
id: "012"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/001-arquitetura.md
depende-de: []
arquivos: [cmd/udns-server/deps_test.go]
---

# Teste de dependências pelo grafo real de compilação

Achados da revisão do commit `6dfe614` (tarefa 008). O teste de dependências varre pastas e pula algumas; o Go
compila o que for importado de forma explícita, então código proibido entra no binário Linux com o teste verde.

## O que fazer

1. **Severidade alta.** Pacotes em pastas puladas pela varredura (`testdata/`, `_x/`, `.h/`, `node_modules/`) ou
   atrás de link simbólico escapam de todas as regras quando outro pacote os importa pelo caminho completo.
   Reproduções: `internal/dns/testdata/lib` importando `internal/config`; `internal/api/testdata/lib` importando
   `database/sql`; `internal/api/hid` como link simbólico; `web/node_modules/hid` importado por `internal/api` com a
   diretiva `ignore ./web/node_modules` no `go.mod`. Conferir as regras também sobre o **grafo real** de compilação
   (`go list -deps` com `GOOS=linux`, para amd64 e arm64, incluindo os testes), além da varredura de arquivos, que
   continua valendo para o que não entra no build.
2. **Severidade alta.** Um `require` marcado `// indirect` não é conferido: `require github.com/miekg/dns v1.1.62 //
   indirect` passa. Todo módulo do grafo precisa ser um autorizado ou dependência transitiva real de um autorizado,
   e nenhum pode estar na lista de proibidos.
3. **Severidade média.** Uma pasta `vendor/` na raiz não é apontada, e o Go passa a compilar a partir dela. Apontar a
   existência, como já é feito para `go.work`.
4. Avaliar e, se couber, cobrir: `//go:linkname`, arquivos assembly e a diretiva `tool` do `go.mod`.

`go mod tidy -diff` no `make check` é item da tarefa 010 (papel `revisor`).

## Critérios de aceite

- [ ] Cada reprodução acima falha no teste, com caso de teste que a monta em diretório temporário.
- [ ] O teste continua passando no `main` e roda em tempo razoável (medir e relatar).
- [ ] Definition of Done (specs/002) atendida.
