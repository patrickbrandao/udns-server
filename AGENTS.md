# udns-server

Servidor DNS somente autoritativo, de código aberto, em um único binário Go. Vários servidores independentes mantêm
cópia sincronizada entre si, e todos aceitam edições. Inclui DNSSEC, ACME DNS-01, API, interface web, CLI e MCP.

## Fonte da verdade

As especificações em `specs/` são a fonte da verdade. Toda mudança de comportamento começa pela spec.
Carregue cada spec sob demanda, a partir do índice. Uma spec em `rascunho` não autoriza implementação.

@specs/INDEX.md
@specs/PLAN.md
@specs/002-organizacao-do-trabalho.md
@specs/decisions/HISTORY.md

## Decisões travadas

- Não proponha alterar uma decisão aceita nem reintroduzir uma alternativa rejeitada.
- Só o usuário reabre uma decisão, pedindo explicitamente.
- Diante de um impedimento real, pare e reporte o fato, a decisão afetada e o impacto, sem propor substituta.

## Fluxo de trabalho

- Pegue tarefas em `tasks/open/` com status `aberta`, do seu papel e sem dependências pendentes.
- Reserve a tarefa pelo protocolo de specs/002 antes de criar a worktree.
- Altere apenas os arquivos listados na tarefa e as pastas do seu papel.
- Rode `make check` antes de enviar ao branch principal. Não há PR.
- Ao concluir, atenda à Definition of Done e mova o arquivo da tarefa para `tasks/closed/`. Nunca o apague (D-0065).
- Decisões das skills `problem-finder` e `problem-solver`: seguem specs/002, "Skills de auditoria". Nenhuma vai para
  `specs/decisions/` sem aprovação do usuário.

## Regras fixas

- Nunca versione segredos nem arquivos listados no `.gitignore`.
- Todo dado novo precisa de linha em `specs/004-dados-e-retencao.md`.
- Contêineres seguem `specs/003-infraestrutura-e-operacao.md`.
- O protocolo DNS é escrito neste projeto: não use biblioteca DNS no produto (D-0024).
- O projeto não herda nada de outros (D-0002). O conteúdo de `tmp/` não tem valor normativo.
- Código, commits, interface e `docs/` em inglês; `specs/`, `tasks/` e conversa com o usuário em português.
- Não declare testes executados sem tê-los executado.

## Comandos

Detalhes em `docs/development.md`.

- Instalar ferramentas: `make tools` e `make hooks`
- Verificar antes de enviar: `make check` (exige o Docker rodando)
- Verificação completa, ao fim de cada fase: `make check-full` (exige também o Google Chrome, ou `CHROME_PATH`)
- Grupo de três servidores: `make dev-up` e `make dev-down` (leem `.env` e `.env.local`)
- Artefatos de uma versão: `make dist VERSION=0.x.y` (binários e `SHA256SUMS` em `dist/`)

## Estrutura

- `specs/`: especificações; `specs/decisions/`: decisões travadas
- `tasks/`: fila de trabalho local, fora do Git: `open/` (abertas), `closed/` (concluídas) e `notes/` (uma nota por rodada)
- `docs/`: documentação de uso, derivada das specs
- `cmd/`, `internal/`: servidor; `web/`: interface
- `deploy/`: exemplos de instalação e grupo de desenvolvimento
- `test/`, `scripts/`: testes de ponta a ponta e verificação
- `tmp/`: material local, fora do Git
