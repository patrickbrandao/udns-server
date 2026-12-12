# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F0 — Fundação. Próxima versão: 0.0.1.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 001 | api | despachada em 2026-12-11; aguardando entrega |

## Revisões pendentes

Nenhuma.

## Fila da fase

001 → (002, 003, 004, 006 em paralelo) → 005 → 007.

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
