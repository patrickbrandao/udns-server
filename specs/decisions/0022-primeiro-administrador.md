# D-0022 — Primeiro administrador por variável de ambiente

Status: aceita
Data: 2026-12-11

## Contexto

Uma instalação nova precisa de um acesso inicial.

## Decisão

Usuário e senha iniciais vêm de variável de ambiente, só no servidor marcado como início do grupo e só enquanto não houver administrador. A senha é trocada no primeiro acesso. Acesso perdido é recuperado pela CLI, no servidor.

## Motivo

Escolha do usuário; facilita a instalação automatizada.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Criar o administrador pela CLI: não escolhido pelo usuário.
- Código de uso único no log: poderia parar em coletores de log.

## Consequências

- Depois do primeiro acesso, a variável deve ser removida; o servidor avisa no log enquanto ela existir.
