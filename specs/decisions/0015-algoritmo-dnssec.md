# D-0015 — ECDSA P-256 com SHA-256

Status: provisória (revisar se algum registrador usado não aceitar)
Data: 2026-12-11

## Contexto

Faltava definir o algoritmo das chaves.

## Decisão

O MVP assina só com ECDSA P-256 e SHA-256 (algoritmo 13, RFC 6605). O DS usa SHA-256.

## Motivo

Assinaturas pequenas, amplo suporte e disponível na biblioteca padrão de Go.

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada na entrevista.

## Consequências

- O modelo de dados guarda o algoritmo de cada chave, para permitir outros no futuro.
