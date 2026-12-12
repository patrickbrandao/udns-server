# D-0017 — Vence o mais novo, com aviso

Status: aceita
Data: 2026-12-11

## Contexto

Dois servidores podem criar, ao mesmo tempo, registros válidos sozinhos e proibidos juntos, como CNAME e A no mesmo nome.

## Decisão

Todos os servidores aplicam a mesma regra: fica ativo o mais novo. O preterido continua guardado como inativo, e o administrador é avisado.

## Motivo

O resultado é igual em todos os servidores e respeita a intenção mais recente.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- CNAME sempre perder: pode ignorar a intenção mais recente.
- Manter a zona na última versão válida: servidores diferentes poderiam responder de forma distinta.

## Consequências

- A regra exata está em `008-sincronizacao.md`.
