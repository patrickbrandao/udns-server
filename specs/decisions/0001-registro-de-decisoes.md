# D-0001 — Um arquivo por decisão

Status: aceita
Data: 2026-12-11

## Contexto

O projeto nasce com dezenas de decisões, muitas com alternativas a documentar, e vários agentes trabalhando em paralelo.

## Decisão

Cada decisão significativa tem um arquivo em `specs/decisions/nnnn-titulo.md`. O índice é `HISTORY.md`. As menores ficam agrupadas em D-0043.

## Motivo

Arquivos separados evitam conflito entre agentes e guardam o motivo de cada escolha.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Seção "Decisões" no `CHANGELOG.md`: mistura decisões com histórico de versões e combina melhor com projetos pequenos.

## Consequências

- Uma decisão aceita só é reaberta a pedido do usuário.
- Uma substituição cria um arquivo novo; o anterior recebe "substituída por D-nnnn" e não é apagado.
