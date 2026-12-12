# D-0044 — Base GeoIP fornecida pelo operador

Status: aceita
Data: 2026-12-11

## Contexto

As views por país precisam associar IP a país.

## Decisão

O operador fornece um arquivo MMDB, e o servidor o recarrega quando muda.

## Motivo

Evita distribuir dados com licença de terceiros em um projeto aberto.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Download automático de um provedor: depende de internet, conta e licença.
- Base embutida no binário: envelhece e exige licença de redistribuição.

## Consequências

- Sem a base, views por país ficam indisponíveis, e as demais funcionam.
