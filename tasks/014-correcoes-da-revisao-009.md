---
id: "014"
status: em-andamento
responsavel: sub-agente web (sessão autônoma)
reservada-em: 2026-12-11
papel: web
fase: F0
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md]
---

# Correções da revisão da tarefa 009

Achados da revisão do commit `15d8678`, todos de severidade baixa.

## O que fazer

1. `web/scripts/serve.go` tem `//go:build ignore`: fica fora do lint, do `go vet`, do govulncheck e do build, e hoje
   tem um achado que o `make check` rejeitaria (`net.Listen` sem contexto, noctx). Se a API de `web` mudar, ele quebra
   sem aviso. Colocá-lo ao alcance da verificação (por exemplo, como pacote `main` normal em pasta própria de `web/`)
   e corrigir o achado. Nada dele pode entrar no binário do produto.
2. A inserção do nonce usa a primeira ocorrência textual de `<head` (`web/handler.go`): um comentário com `<head>` antes
   da tag, ou um atributo com `>`, deixa a página sem nonce ou com HTML quebrado, e isso só apareceria no teste em
   navegador. Tornar a inserção exata (marcador explícito gerado no build, ou análise do HTML) e fazer um teste de
   unidade falhar quando o `index.html` embutido não tiver o ponto de inserção.
3. O `index.html`, que leva um nonce por resposta, sai com `Cache-Control: no-cache`. Trocar por `no-store`, para que
   nenhum cache intermediário guarde uma resposta com nonce.

## Critérios de aceite

- [ ] `go vet` e o lint alcançam o programa de teste; `make check` passa.
- [ ] Os dois casos de `index.html` forjado têm teste e falham de forma explícita, em vez de servir página sem nonce.
- [ ] `npm run test:browser` passa.
- [ ] Definition of Done (specs/002) atendida.
