# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F0 — Fundação. Próxima versão: 0.0.1.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.
- 2026-12-11: tarefa 001 entregue (fcfdac0). D-0053 registrada.
- 2026-12-11: tarefa 003 entregue (8e4fa18).
- 2026-12-11: tarefa 014 entregue (b514107).
- 2026-12-11: tarefa 013 entregue (f4dda89).
- 2026-12-11: tarefa 012 entregue (d6ce107).
- 2026-12-11: tarefas 004 (2549a8e) e 011 (74b000f) entregues.
- 2026-12-11: tarefa 009 entregue (15d8678): CSP por nonce, teste em navegador (`npm run test:browser`, exige Chrome).
- 2026-12-11: tarefa 008 entregue (6dfe614).
- 2026-12-11: tarefa 002 entregue (1ce7eac). `make check` passa no main (31 s). Gancho pre-push ativado.
- 2026-12-11: tarefa 006 entregue (8a5daf4). Falta ligar `web.Handler()` ao servidor HTTP (papel api, quando houver).

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 015 | dados | despachada em 2026-12-11 |
| 005 | api | despachada em 2026-12-11 |
| 010 | revisor | despachada em 2026-12-11 |
| 016 | api | despachada em 2026-12-11 (segurança, prioridade) |
| 004 | dados | despachada em 2026-12-11 |

## Revisões pendentes

- 013 (f4dda89) e 014 (b514107): revisão conjunta despachada em 2026-12-11.

Revisão da 012: aprovada com achados (2 baixos), viraram a tarefa 017 (depois da 005). SQLite e x/crypto passam no teste de dependências.

Revisão da 011: aprovada com achados (2 médios de segurança: segredo iniciado por `!` ou `*` aparece em erro de YAML; 3 baixos), viraram a tarefa 016.

Revisão da 004: aprovada com achados (3 médios: perdas contadas como escritas, rotação que falha sem limite, datagrama grande derruba o syslog; 5 baixos), viraram a tarefa 015 (a despachar quando houver vaga).

Revisão da 009: aprovada com achados (4 baixos), viraram a tarefa 014 e um item da 010.

Revisão da 002: aprovada com achados (3 altos: allowlist do gitleaks esconde segredos, build não compila tudo para Linux, gancho só avisa; 2 médios; 1 baixo). Viraram a tarefa 010, reescrita, e a 013.

Revisão da 008: aprovada com achados (2 altos, 1 médio: o teste de dependências pode ser contornado), viraram a tarefa 012 e um item na 010.

Revisão da 003: aprovada com achados (2 médios: segredo de URL em mensagem de erro, trava com FIFO; 4 baixos), viraram a tarefa 011.

Revisão da 006: aprovada com achados (1 médio: CSP bloqueia estilo do react-aria; 3 baixos), viraram as tarefas 009 e 010.

Revisão da 001: aprovada com achados (1 médio, 2 baixos), viraram a tarefa 008.

## Fila da fase

(005, 010, 015, 016 em andamento) → 017 e 007 (depois da 005) → 005 (depois de 004 e 008) → 007.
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
