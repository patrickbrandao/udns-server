# D-0049 — Repositório remoto privado no GitHub

Status: aceita
Data: 2026-12-11

## Contexto

A tarefa 001 proibia criar repositório remoto, e specs/002 tratava o branch principal local como remoto.

## Decisão

O repositório remoto é `github.com/patrickbrandao/udns-server`, criado **privado** e tornado **público** em 2026-12-22
por ato e decisão do usuário, com `main` como branch principal. Todo trabalho concluído é commitado e enviado a ele.

## Motivo

A pedido do usuário: nada fica só na máquina local, e as versões precisam de um lugar para serem publicadas.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Seguir só com o repositório local: o usuário pediu o remoto.
- Criar o repositório já público: o usuário reservou essa decisão para si.

## Consequências

- O protocolo de reserva de specs/002 passa a usar o envio ao remoto.
- Continuam proibidos: `--force`, reescrever o histórico do `main` e enviar segredos, bancos, chaves ou `tmp/`.
- D-0041 não muda: sem PR, direto no `main`.
- D-0033 não muda: a integração contínua na plataforma continua fora; o gatilho fica em `tasks/PENDENCIAS.md`.
