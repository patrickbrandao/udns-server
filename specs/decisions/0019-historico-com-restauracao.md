# D-0019 — Histórico com opção de restaurar

Status: aceita
Data: 2026-12-11

## Contexto

Erros de edição se propagam para todos os servidores.

## Decisão

O sistema registra quem mudou, quando, o valor anterior e o novo, e permite restaurar um valor antigo.

## Motivo

Corrige erros sem recorrer ao backup e ajuda a entender conflitos.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só auditoria, sem restaurar: o administrador teria de refazer o valor à mão.
- Só o estado atual: um erro só se corrigiria com backup.

## Consequências

- Restaurar cria uma versão nova; o histórico nunca é reescrito.
