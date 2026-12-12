# D-0002 — Projeto novo, sem herança

Status: aceita
Data: 2026-12-11

## Contexto

O autor mantém outros projetos com temas próximos (uDNS sobre Technitium e kvsync, no RailApp).

## Decisão

O udns-server não herda código, specs nem decisões de outros projetos. O kvsync serve só como conceito e inspiração para a sincronização.

## Motivo

Pedido explícito do usuário: tudo é decidido do zero.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Ser o sucessor do Technitium no uDNS, ou um DNS interno ligado ao RailApp: o projeto é independente dos dois.
- Adotar a especificação do kvsync v0.4 como está: cada aspecto foi discutido de novo na entrevista.
- Descartar o kvsync por completo: o conceito de servidores independentes com cópia completa continua útil.

## Consequências

- Nenhum agente justifica uma escolha com base nesses projetos.
- Os documentos em `tmp/` são material de consulta e não têm valor normativo.
