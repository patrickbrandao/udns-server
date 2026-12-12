# D-0048 — Sessão principal coordena; Opus implementa e Fable revisa

Status: aceita
Data: 2026-12-11

## Contexto

D-0040 definiu os cinco papéis, mas não quem os despacha, com qual modelo, nem quem revisa cada entrega.

## Decisão

A sessão principal só coordena: despacha sub-agentes e edita diretamente apenas `tasks/`, `specs/` (dentro das
regras), o arquivo de estado e as tags de versão. Toda tarefa de `tasks/` é feita pelo papel dela, com o modelo
Opus e esforço alto, em worktree própria. Toda entrega é revisada por outra instância, do papel `revisor`, com o
modelo Fable e esforço médio. No máximo quatro implementadores em paralelo, nunca dois sobre os mesmos arquivos.

## Motivo

A pedido do usuário: contexto enxuto na coordenação e revisão independente de quem implementou.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- A sessão principal escrever código do produto: o usuário a restringiu à coordenação.
- O implementador revisar a própria entrega: sem independência.

## Consequências

- A reserva da tarefa (specs/002) é feita pela sessão principal, antes de criar a worktree do sub-agente.
- `tasks/ESTADO.md` guarda fase, tarefas em andamento, pendências e a última auditoria, para retomar o trabalho
  depois de uma interrupção.
- Problema achado na revisão vira tarefa nova, como já previa specs/002.
