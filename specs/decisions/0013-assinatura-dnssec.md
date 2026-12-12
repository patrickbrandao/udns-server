# D-0013 — Cada servidor assina com a mesma chave

Status: aceita
Data: 2026-12-11

## Contexto

Todos os servidores aceitam edições e precisam responder com assinaturas válidas, mesmo isolados.

## Decisão

As chaves DNSSEC de cada zona são sincronizadas, e cada servidor assina as próprias respostas.

## Motivo

Há um só DS por zona, um servidor isolado continua válido, e as views cabem depois sem mudar o modelo.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Uma chave por servidor (RFC 8901): incluir ou retirar servidor poderia exigir mudança no registrador.
- O servidor que recebeu a edição assina e replica as assinaturas: exige coordenar a renovação e pode gerar provas inconsistentes.

## Consequências

- As chaves privadas existem em todos os servidores.
- As assinaturas diferem entre servidores, mas todas são válidas.
