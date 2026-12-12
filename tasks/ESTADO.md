# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F0 — Fundação. Próxima versão: 0.0.1.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.
- 2026-12-11: tarefa 001 entregue (fcfdac0). D-0053 registrada.
- 2026-12-11: tarefa 003 entregue (8e4fa18).
- 2026-12-11: tarefa 009 entregue (15d8678): CSP por nonce, teste em navegador (`npm run test:browser`, exige Chrome).
- 2026-12-11: tarefa 008 entregue (6dfe614).
- 2026-12-11: tarefa 002 entregue (1ce7eac). `make check` passa no main (31 s). Gancho pre-push ativado.
- 2026-12-11: tarefa 006 entregue (8a5daf4). Falta ligar `web.Handler()` ao servidor HTTP (papel api, quando houver).

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 011 | api | despachada em 2026-12-11 (segurança, prioridade) |
| 012 | api | despachada em 2026-12-11 |
| 010 | revisor | despachada em 2026-12-11 |
| 004 | dados | despachada em 2026-12-11 |

## Revisões pendentes

- 009 (commit 15d8678): revisão despachada em 2026-12-11.
- 002 (commit 1ce7eac): revisão despachada em 2026-12-11. Atenção às exceções de lint e de busca de segredos
  criadas para o código da 003 passar.

Revisão da 008: aprovada com achados (2 altos, 1 médio: o teste de dependências pode ser contornado), viraram a tarefa 012 e um item na 010.

Revisão da 003: aprovada com achados (2 médios: segredo de URL em mensagem de erro, trava com FIFO; 4 baixos), viraram a tarefa 011.

Revisão da 006: aprovada com achados (1 médio: CSP bloqueia estilo do react-aria; 3 baixos), viraram as tarefas 009 e 010.

Revisão da 001: aprovada com achados (1 médio, 2 baixos), viraram a tarefa 008.

## Fila da fase

(004, 010, 011, 012 em andamento) → 005 (depois de 004 e 008) → 007.
Para a 005: ligar `Config.Log` ao `internal/log`, escolher o perfil de contêiner na compilação, releitura por SIGHUP.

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
