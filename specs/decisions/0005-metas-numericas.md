# D-0005 — Escala, desempenho e propagação

Status: provisória (revisar se o teste de sincronização mostrar que 1 s em 99% é inviável)
Data: 2026-12-11

## Contexto

Os requisitos não funcionais precisavam de números verificáveis.

## Decisão

Escala: 5 servidores, 500 zonas e 50 mil registros. Desempenho: 10 mil consultas/s por servidor com 1 vCPU e 1 GB de RAM, com 99% das respostas em até 5 ms de processamento. Propagação: até 1 segundo em 99% das alterações, com rede normal.

## Motivo

Atende domínios próprios e de clientes sem exigir técnicas especiais de rede.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Escala de 16 servidores e 10 mil zonas, ou 100 servidores e 100 mil zonas: acima da necessidade da primeira versão.
- 2 mil consultas/s: resiste mal a picos.
- 50 mil consultas/s: exigiria otimização dedicada.
- Propagação em até 5 s ou 60 s: o usuário preferiu a meta mais rápida.

## Consequências

- São metas de projeto e de teste de carga, não limites rígidos do software.
- O percentil de 99% da propagação é a parte provisória.
