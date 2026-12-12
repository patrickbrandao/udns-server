# D-0014 — Uma chave por zona, troca manual

Status: aceita
Data: 2026-12-11

## Contexto

A organização das chaves define a frequência de mudanças no registrador.

## Decisão

Cada zona usa uma única chave (CSK), trocada quando o administrador pedir, com processo guiado pelo sistema.

## Motivo

Menos peças para falhar e menos coordenação entre servidores.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- KSK e ZSK com troca automática: mais coordenação entre servidores.
- KSK e ZSK com troca manual: mais complexidade sem o ganho da automação.

## Consequências

- Trocar a chave exige atualizar o DS no registrador.
