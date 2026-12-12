---
id: "005"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: ["003", "004", "008"]
arquivos: [cmd/, internal/metrics/]
---

# Processo e CLI inicial

## O que fazer

1. Implementar `serve`: ler a configuração, iniciar os logs, abrir a porta de métricas e saúde, e encerrar com
   `SIGTERM` ou `SIGINT`.
2. Implementar `config check`, `group secret` e `healthcheck`.
3. Expor `/healthz`, `/readyz` e `/metrics`, com as métricas de processo e de logs descartados.

Enquanto não houver DNS, `/readyz` responde pronto quando o processo terminar de iniciar.

## Critérios de aceite

- [ ] O encerramento termina em até 10 segundos e descarrega os logs.
- [ ] `config check` usa os códigos de saída de specs/016 e não mostra segredos.
- [ ] `group secret` gera 32 bytes aleatórios.
- [ ] Definition of Done (specs/002) atendida.
