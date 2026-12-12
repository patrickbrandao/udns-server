# D-0053 — Decisões menores da sessão autônoma

Status: provisória (revisar quando o usuário ler a lista, ao fim da sessão autônoma)
Data: 2026-12-11

## Contexto

D-0047 manda registrar como provisória toda escolha feita sem o usuário diante de lacuna em spec ou de contrato
público. Muitas são pequenas demais para um arquivo próprio.

## Decisão

Valem em conjunto, cada uma com a data e a tarefa em que surgiu:

- **Saída de `version` (2026-12-11, tarefa 001):** specs/016 pedia "versão, commit e plataforma". A saída ganhou
  também a data do commit e a versão do Go. Em JSON, os campos são `version`, `commit`, `date`, `go` e `platform`.
- **Arquivos comuns só de acréscimo (2026-12-11):** `CHANGELOG.md` e o índice `docs/README.md` recebem uma linha por
  entrega. Tarefas paralelas podem acrescentar a própria linha; um conflito no rebase é resolvido mantendo as duas.

## Motivo

Escolhas coerentes com as specs e decisões existentes, feitas para não interromper o trabalho (D-0047).

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada com o usuário.

## Consequências

- A lista cresce durante a sessão. Uma escolha de maior peso ganha arquivo próprio.
- O usuário pode rever qualquer item; até lá, o item vale como contrato.
