---
id: "078"
status: em-andamento
responsavel: agente web (opus)
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/, CHANGELOG.md]
---

# Protótipo navegável das telas

## O que fazer

Todas as telas da tabela da specs/011, navegáveis, com dados simulados atrás de uma camada que a F2 troca pela API.

- Cobrir as regras da spec: edição recusada com o valor atual ao lado, exclusão com o nome da zona, registro inativo com
  motivo, aviso de servidor isolado, horas locais com UTC, tema claro e escuro, papéis que escondem ações.
- Estados de carga, vazio e erro em cada tela. Nenhum recurso externo. Dados simulados só com nomes reservados.
- O binário de versão não pode apresentar o protótipo como funcional: aviso visível enquanto os dados forem simulados.

## Critérios de aceite

- [ ] Cada tela tem teste em navegador do fluxo principal e de um erro, e verificação de acessibilidade sem falha grave.
- [ ] 360 px de largura sem rolagem horizontal; uso completo por teclado; primeiro acesso dentro de 500 KB.
- [ ] Definition of Done (specs/002) atendida
