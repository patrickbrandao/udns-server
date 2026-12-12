# D-0009 — Ordem por relógio lógico híbrido

Status: aceita
Data: 2026-12-11

## Contexto

Se valesse só a hora, um servidor adiantado faria edições mais novas serem ignoradas sem aviso.

## Decisão

Cada versão combina hora, contador e identidade do servidor. A versão nova é sempre maior que a última vista pelo servidor que a cria. Vence a maior.

## Motivo

Quem edita vendo o valor atual nunca perde a edição por diferença de relógio.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Ordenar só pelo relógio: risco de edição ignorada sem aviso.
- Guardar as duas versões até alguém escolher: o DNS precisa responder algo enquanto isso.

## Consequências

- NTP continua recomendado: assinaturas DNSSEC e TSIG dependem da hora correta.
