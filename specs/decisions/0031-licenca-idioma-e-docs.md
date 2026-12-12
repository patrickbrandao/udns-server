# D-0031 — Apache 2.0, inglês e docs no repositório

Status: aceita
Data: 2026-12-11

## Contexto

O projeto é aberto e público no GitHub.

## Decisão

Licença Apache 2.0. Interface e documentação de uso só em inglês, em Markdown, na pasta `docs/`. As specs seguem em português.

## Motivo

Facilita a adoção, com cláusula de patentes, e mantém um só idioma de uso.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- MIT: sem cláusula expressa de patentes.
- AGPL 3.0 e GPL 3.0: algumas empresas evitam usar.
- Português, ou os dois idiomas: mais textos para manter.
- Site no GitHub Pages, ou ajuda embutida: mais ferramentas para manter.

## Consequências

- Mensagens de erro da API e da CLI também são em inglês.
