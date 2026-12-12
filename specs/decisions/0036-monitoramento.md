# D-0036 — Métricas, logs, saúde e painel

Status: aceita
Data: 2026-12-11

## Contexto

O operador precisa acompanhar carga e sincronização.

## Decisão

Métricas em formato Prometheus, logs em JSON, verificação de saúde e tela com o estado da sincronização. O servidor não envia alertas.

## Motivo

Integra com a ferramenta de monitoramento que o operador já usa.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Avisos por webhook: não escolhido pelo usuário.
- Só logs e painel: difícil acompanhar carga e tendências.

## Consequências

- Quem não tem monitoramento só vê problemas ao abrir a tela ou os logs.
