# D-0052 — Ciclo de auditoria depois da F7

Status: aceita
Data: 2026-12-11

## Contexto

O plano terminava na F7, sem dizer quando o trabalho está de fato concluído.

## Decisão

Depois da F7, o `revisor` faz auditorias em paralelo, uma por tema: cada spec contra o código, segurança, erros e
robustez, e documentação de uso contra o comportamento real. Cada achado vira tarefa, com severidade crítica, alta,
média ou baixa. As correções seguem o ciclo normal, geram uma versão de correção e repetem o teste real. O trabalho
termina com **duas auditorias completas seguidas** sem achado novo de severidade média ou maior, com os achados
baixos corrigidos ou justificados.

## Motivo

A pedido do usuário: um critério objetivo de término, que não depende de quem implementou.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Encerrar ao fim da F7: sem verificação independente do conjunto.
- Uma única auditoria limpa: o usuário pediu duas seguidas.

## Consequências

- Todo critério de aceite de toda spec precisa de teste que passe.
- `make check`, cobertura mínima, lint e testes nunca são desligados nem afrouxados para uma entrega passar.
