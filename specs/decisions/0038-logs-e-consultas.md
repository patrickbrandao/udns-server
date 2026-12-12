# D-0038 — Registro de consultas sob demanda e fila própria

Status: aceita
Data: 2026-12-11

## Contexto

Consultas DNS chegam a milhares por segundo e contêm IPs, que são dados pessoais.

## Decisão

O registro de consultas é desligado por padrão. Pode ser ligado por prazo, ou por zona, com prazo ou por tempo indefinido. O modo debug registra requisições e respostas. Uma fila circular em memória, com thread própria, descarrega para arquivo, syslog local, syslog remoto e saída padrão, em qualquer combinação. Com a fila cheia, o excedente é descartado e contado.

## Motivo

O log nunca atrasa o DNS, nem durante um ataque.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Registro sempre ligado, por amostra ou completo: impacto em desempenho, disco e privacidade.
- Esperar espaço na fila: o DNS ficaria lento no pior momento.

## Consequências

- Logs de segurança e auditoria usam outra fila, que não disputa espaço.
