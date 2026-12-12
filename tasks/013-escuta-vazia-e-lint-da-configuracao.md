---
id: "013"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, docs/configuration.md, deploy/examples/config.yaml]
---

# Escuta vazia por variável e lint da configuração

## O que fazer

1. A tarefa 011 fez toda variável de ambiente vazia contar como não definida. Isso contradiz specs/016: "uma escuta
   com valor vazio desliga aquele serviço", e um contêiner configurado só por variáveis perdeu a forma de desligar um
   serviço. Regra corrigida (D-0053): variável vazia conta como não definida, **exceto** nas chaves de escuta
   (`dns.listen`, `http.listen`, `https.listen`, `metrics.listen`, `sync.listen` e outras `*.listen` da tabela), em que
   o valor vazio desliga o serviço. Documentar, com o alerta sobre `${VAR:-}` no Compose.
2. Deixar `internal/config` passando no golangci-lint **sem** as três exceções do `.golangci.yml` que a tarefa 010 vai
   remover: errorlint `errorf: false`, gosec G101 em `_test.go` (hoje acusa `validate_test.go`, "Password in URL") e
   gosec G304 em `internal/config/`. Não altere o `.golangci.yml`: confira com uma cópia temporária dele sem as
   exceções. Evite `//nolint`, que seria acusado como não usado enquanto as exceções existirem.

## Critérios de aceite

- [ ] `UDNS_DNS_LISTEN=""` desliga o serviço; `UDNS_SYNC_GROUP_SECRET=""` conta como não definida; os dois com teste.
- [ ] O lint dá 0 problemas em `internal/config` com a cópia do `.golangci.yml` sem as três exceções.
- [ ] Definition of Done (specs/002) atendida.
