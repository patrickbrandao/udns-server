# D-0040 — Claude Code e cinco papéis

Status: aceita
Data: 2026-12-11

## Contexto

Vários agentes trabalham em paralelo.

## Decisão

As regras ficam em `AGENTS.md`, e `CLAUDE.md` só aponta para ele. Cinco papéis em `.claude/agents/`: dns, dados, api, web e revisor.

## Motivo

Cada papel tem as próprias pastas, o que permite trabalho paralelo sem conflito.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Definições duplicadas para o Codex: duas cópias para manter iguais.
- Só `AGENTS.md`, sem subagentes: os papéis ficariam apenas descritos.
- Três papéis: o servidor concentraria quase todo o trabalho.
- Um agente geral: mais lento e sem revisão independente.

## Consequências

- O revisor testa e não altera o código do produto.
