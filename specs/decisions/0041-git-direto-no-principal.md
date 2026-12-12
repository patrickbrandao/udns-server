# D-0041 — Mudanças direto no branch principal

Status: aceita
Data: 2026-12-11

## Contexto

Era preciso definir como as entregas chegam ao branch principal.

## Decisão

Sem PR. Cada tarefa é feita em worktree própria; o agente atualiza a partir do principal, roda a verificação completa e só então envia. O revisor analisa depois do envio.

## Motivo

Escolha do usuário pela agilidade.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Branch curto com PR aprovado pelo usuário: não escolhido pelo usuário.
- Merge feito pelo agente revisor: não escolhido pelo usuário.

## Consequências

- Risco aceito: um erro que os testes não peguem entra no principal e só aparece na revisão.
- Se o principal quebrar, a entrega é revertida primeiro e corrigida depois.
