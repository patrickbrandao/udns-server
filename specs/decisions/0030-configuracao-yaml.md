# D-0030 — YAML e variáveis de ambiente

Status: aceita
Data: 2026-12-11

## Contexto

Cada servidor tem configuração local: portas, pastas, segredo do grupo e prazos.

## Decisão

Um arquivo YAML comentado e variáveis de ambiente `UDNS_*`, que prevalecem sobre ele.

## Motivo

O arquivo é prático no host, e as variáveis, no Docker.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- TOML: não escolhido pelo usuário.
- Só variáveis: ruim para listas e opções agrupadas.

## Consequências

- Chave desconhecida no arquivo impede o início, para pegar erros de digitação.
