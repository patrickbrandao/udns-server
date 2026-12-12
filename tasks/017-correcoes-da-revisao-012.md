---
id: "017"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/001-arquitetura.md
depende-de: ["005"]
arquivos: [cmd/udns-server/deps_test.go, cmd/udns-server/deps_graph_test.go]
---

# Correções da revisão da tarefa 012

Achados da revisão do commit `d6ce107`, os dois de severidade baixa. Os três furos da revisão anterior estão fechados,
e as bibliotecas autorizadas por D-0024 (SQLite, `x/crypto`) passam sem falso positivo.

## O que fazer

1. Um workspace ativado pela variável `GOWORK`, fora da raiz, não é apontado: com `.w/go.work` usando um módulo local
   chamado `golang.org/x/crypto`, o teste passa e o build sai com 0. Apontar `go env GOWORK` não vazio e módulo
   principal do grafo com caminho diferente do módulo do projeto.
2. Quando `go mod graph` falha (cache de módulos incompleto, com `GOPROXY=off`), a primeira mensagem é correta, mas o
   teste segue e acusa como não autorizadas todas as dependências `// indirect` legítimas (9 linhas falsas com o
   SQLite). Quando o grafo não foi lido, relatar só a falha de leitura.

## Critérios de aceite

- [ ] Cada item tem caso de teste em diretório temporário.
- [ ] Definition of Done (specs/002) atendida.
