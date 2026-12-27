# D-0065 — Tarefas locais em pastas de abertas, concluídas e notas

Status: aceita
Data: 2026-12-25

## Contexto

As tarefas eram versionadas em `tasks/` e apagadas no commit da entrega (D-0000, Fase 0, item 2). Com as skills
`problem-finder` e `problem-solver` rodando em rodadas sucessivas, a auditoria seguinte não encontrava o que já tinha
sido resolvido ou decidido, com risco de refazer ou desfazer trabalho.

## Decisão

As tarefas ficam em `tasks/open/` e, depois de concluídas, em `tasks/closed/`. Cada rodada tem uma nota curta em
`tasks/notes/`. As três pastas são locais, fora do Git. Os arquivos de controle na raiz de `tasks/` continuam
versionados. As decisões das skills só entram em `specs/decisions/` com aprovação do usuário.

## Motivo

A pedido do usuário: manter o histórico das tarefas ao alcance das próximas rodadas, no mesmo formato em todos os
projetos dele.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Manter as tarefas versionadas e apagar as concluídas: era a regra anterior, substituída a pedido do usuário.

## Consequências

- A reserva de uma tarefa deixa de ser um commit enviado e só vale entre agentes do mesmo computador.
- Uma worktree não contém as tarefas: elas são lidas e alteradas na pasta principal.
- Um clone novo não traz tarefas nem notas. O que precisa durar fica nas specs, nas decisões e nas mensagens de commit.
- O protocolo de reserva e a Definition of Done de specs/002 mudam. A coordenação da D-0048 continua valendo.
