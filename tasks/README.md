# Fila de tarefas

- `open/`: uma tarefa por arquivo, `nnn-titulo.md`, ainda não concluída, no formato de [TEMPLATE.md](TEMPLATE.md) ou do
  relatório do `problem-finder`.
- `closed/`: tarefas concluídas, com a seção "Resolução". Nunca são apagadas.
- `notes/`: uma nota curta por rodada, com resultados e decisões, que aponta para os arquivos de `open/` e `closed/`.

Essas três pastas são locais e ficam fora do Git (D-0065). Só os arquivos de controle desta pasta são versionados:
`README.md`, `TEMPLATE.md`, `ESTADO.md` e `PENDENCIAS.md`.

O protocolo de reserva, a Definition of Done e as regras das skills de auditoria estão em
[specs/002](../specs/002-organizacao-do-trabalho.md).
