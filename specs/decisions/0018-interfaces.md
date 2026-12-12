# D-0018 — Web, API, CLI e MCP

Status: aceita
Data: 2026-12-11

## Contexto

Administradores, clientes e agentes de IA precisam operar o sistema.

## Decisão

O mesmo binário oferece interface web, API HTTP, CLI e servidor MCP, todos no MVP. Web e MCP usam a mesma API e as mesmas permissões.

## Motivo

A CLI permite instalar e recuperar o sistema sem navegador; o MCP atende à administração por agentes.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só web e API: a instalação e a recuperação dependeriam da web.
- CLI sem MCP, ou MCP depois do MVP: o usuário quis o MCP na primeira versão.

## Consequências

- Mudanças na API precisam ser refletidas no MCP.
