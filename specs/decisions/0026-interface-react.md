# D-0026 — React e TypeScript

Status: aceita
Data: 2026-12-11

## Contexto

A interface web vai embutida no binário.

## Decisão

Aplicação em React e TypeScript, que consome a API e é compilada para dentro do binário. Node.js LTS só na compilação.

## Motivo

Interação rica e muitos componentes prontos.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- HTML gerado pelo servidor com htmx: não escolhido pelo usuário.
- Svelte: menos componentes e colaboradores familiarizados.

## Consequências

- O projeto mantém duas cadeias de ferramentas.
