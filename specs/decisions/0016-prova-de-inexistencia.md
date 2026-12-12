# D-0016 — NSEC3 por padrão, NSEC opcional

Status: aceita
Data: 2026-12-11

## Contexto

A prova de que um nome não existe define se a zona pode ser listada.

## Decisão

NSEC3 por padrão, com zero iterações e sem salt (RFC 9276). Cada zona pode optar por NSEC.

## Motivo

Dificulta a listagem de nomes sem gastar CPU por consulta.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só NSEC: permite listar todos os nomes da zona.
- Negação gerada e assinada na hora: gasta CPU por consulta e facilita sobrecarga.

## Consequências

- NSEC3 dificulta, mas não impede, a descoberta de nomes.
