# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F0 — Fundação. Próxima versão: 0.0.1.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.
- 2026-12-11: tarefa 001 entregue (fcfdac0). D-0053 registrada.

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 002 | revisor | despachada em 2026-12-11 |
| 003 | api | despachada em 2026-12-11 |
| 004 | dados | despachada em 2026-12-11 |
| 006 | web | despachada em 2026-12-11 |

## Revisões pendentes

- 001 (commit fcfdac0): revisão despachada em 2026-12-11.

## Fila da fase

(002, 003, 004, 006 em paralelo) → 005 → 007. Pendente de tarefa: README.md ainda diz que não há código (arquivo comum).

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
