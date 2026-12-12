# D-0008 — Conjunto de registros com lote

Status: aceita
Data: 2026-12-11

## Contexto

Dois usuários podem editar a mesma zona ao mesmo tempo em servidores diferentes.

## Decisão

A unidade de sincronização é o conjunto de registros de mesmo nome e tipo, com versão própria. Edições feitas juntas viajam em um lote aplicado em uma única transação.

## Motivo

Preserva edições simultâneas em registros diferentes e nunca expõe uma zona pela metade.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Zona inteira como unidade: duas edições simultâneas descartariam uma delas.
- Conjunto sem lote: um servidor responderia por instantes com a zona pela metade.

## Consequências

- Dentro de um lote, um item pode perder para uma versão mais nova do mesmo conjunto. O lote continua atômico para quem consulta.
