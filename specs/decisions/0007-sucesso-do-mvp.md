# D-0007 — MVP validado por testes automatizados

Status: aceita
Data: 2026-12-11

## Contexto

Era preciso um critério claro para encerrar o MVP.

## Decisão

O MVP está pronto quando todos os testes automatizados de protocolo, carga e sincronização passam.

## Motivo

Escolha do usuário: critério objetivo e mais rápido de atingir.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Um domínio real em uso por 30 dias: não escolhido pelo usuário.
- Todos os domínios do autor migrados: risco alto logo na primeira versão.

## Consequências

- Os testes carregam todo o peso da validação; por isso incluem comparação com outros servidores DNS (D-0032).
