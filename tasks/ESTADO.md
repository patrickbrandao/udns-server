# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F0 — Fundação. Próxima versão: 0.0.1.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.
- 2026-12-11: tarefa 001 entregue (fcfdac0). D-0053 registrada.
- 2026-12-11: tarefa 006 entregue (8a5daf4). Falta ligar `web.Handler()` ao servidor HTTP (papel api, quando houver).

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 002 | revisor | despachada em 2026-12-11 |
| 003 | api | despachada em 2026-12-11 |
| 004 | dados | despachada em 2026-12-11 |

## Revisões pendentes

Nenhuma. Revisão da 006: aprovada com achados (1 médio: CSP bloqueia estilo do react-aria; 3 baixos), viraram as tarefas 009 e 010.

Revisão da 001: aprovada com achados (1 médio, 2 baixos), viraram a tarefa 008.

## Fila da fase

(002, 003, 004 em andamento) → 008 e 009 (depois da 003) → 005 → 010 (depois de 002 e 009) → 007.

## Pendências

Ver [PENDENCIAS.md](PENDENCIAS.md).

## Última auditoria

Nenhuma ainda. O ciclo de auditoria começa depois da F7 (D-0052).

## Versões publicadas

Nenhuma.

## Convenções da sessão

- Reserva: a sessão principal marca a tarefa `em-andamento`, faz commit e envia; depois despacha o sub-agente.
- Implementador: `model: opus`, `effort: high`, worktree. Revisor: `model: fable`, `effort: medium`.
- Entrega: `git fetch origin && git rebase origin/main`, `make check` inteiro, `git push origin HEAD:main`.
