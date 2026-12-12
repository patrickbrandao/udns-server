---
id: "006"
status: em-andamento
responsavel: sub-agente web (sessão autônoma)
reservada-em: 2026-12-11
papel: web
fase: F0
spec: specs/011-interface-web.md
depende-de: ["001"]
arquivos: [web/]
---

# Esqueleto da interface web

## O que fazer

1. Criar o projeto React e TypeScript em `web/`, com Node.js LTS e versões fixadas.
2. Configurar ESLint, Prettier, tsc, testes de unidade e cobertura.
3. Criar a estrutura da página: navegação, tema claro e escuro, página inicial e página não encontrada.
4. Gerar a saída em `web/dist/` e expor um pacote Go em `web/` que a embuta no binário.

Biblioteca de componentes e de rotas: escolher conferindo a documentação atual e registrar no commit. Nenhum recurso
pode ser carregado de terceiros.

## Critérios de aceite

- [ ] `npm ci && npm run build` funciona em máquina limpa.
- [ ] O pacote Go compila mesmo sem `web/dist/` gerado, com uma página de aviso.
- [ ] O primeiro acesso fica abaixo de 500 KB comprimidos.
- [ ] Definition of Done (specs/002) atendida.
