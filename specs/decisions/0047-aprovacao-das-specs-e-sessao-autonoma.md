# D-0047 — Specs aprovadas em bloco e sessão autônoma

Status: aceita
Data: 2026-12-11

## Contexto

As specs estavam em `rascunho`, e specs/002 mandava o agente parar e perguntar ao usuário em vários casos. O usuário
pediu que o projeto fosse construído até o fim, da F0 à F7, sem pedidos de confirmação.

## Decisão

Todas as specs passam a `aprovada`. Enquanto durar a sessão autônoma, a regra de escalonamento de specs/002 é
substituída por esta:

- lacuna ou conflito em spec, dependência nova ou mudança de contrato: a sessão principal escolhe a opção mais
  coerente com as specs e decisões existentes e a registra como decisão **provisória**, com motivo e gatilho de
  revisão;
- decisão aceita ou alternativa rejeitada: nunca é revertida nem reintroduzida. Um fato que a torne inviável vira
  item em `tasks/PENDENCIAS.md`, e o trabalho a contorna sem violá-la;
- falha de segurança: tarefa de prioridade máxima, corrigida antes de qualquer outra;
- o que só o usuário pode fazer (credencial, registro em zona pai, acesso negado): item em `tasks/PENDENCIAS.md`,
  com o que falta e o que foi tentado.

## Motivo

A pedido do usuário: permitir trabalho contínuo, mantendo as decisões travadas e deixando rastro do que foi decidido
sem ele.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Aprovar as specs fase a fase: o usuário aprovou todas de uma vez.
- Manter a parada para perguntar ao usuário durante a sessão: o usuário a suspendeu.

## Consequências

- D-0042 continua valendo fora da sessão autônoma. Dentro dela, o que dependia do usuário vira decisão provisória,
  que ele revisa depois.
- `tasks/PENDENCIAS.md` passa a existir e só contém itens que dependem do usuário.
- Sub-agentes não decidem: relatam a lacuna à sessão principal, que registra a decisão.
