# D-0039 — Prazos padrão de retenção

Status: aceita
Data: 2026-12-11

## Contexto

Todo dado não vital precisa de prazo, mecanismo e local de configuração.

## Decisão

Histórico das zonas: 90 dias. Registros de acesso: 1 ano. Os dois são configuráveis por variável de ambiente. A tabela completa está em `004-dados-e-retencao.md`.

## Motivo

Prazos definidos pelo usuário.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Histórico por 1 ano ou sem prazo: banco maior sem necessidade.
- Registros de acesso por 30 dias ou 6 meses: o usuário preferiu 1 ano.

## Consequências

- O padrão de 1 ano cobre os 6 meses do Marco Civil da Internet (art. 15), quando aplicável ao operador.
