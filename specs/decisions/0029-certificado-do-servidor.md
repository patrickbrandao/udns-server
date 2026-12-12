# D-0029 — Certificado por arquivo ou ACME

Status: aceita
Data: 2026-12-11

## Contexto

O HTTPS direto precisa de certificado, reaproveitado depois por DoT e DoH.

## Decisão

O operador aponta arquivos, recarregados quando mudam, ou ativa a emissão automática por ACME para o nome do próprio servidor. Os dois no MVP.

## Motivo

Facilita a instalação sem proxy reverso.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só arquivo: mais trabalho para instalar.
- ACME junto com DoT e DoH: o HTTPS da administração já precisa dele no MVP.

## Consequências

- Vale só para o nome do servidor, não para os domínios hospedados.
