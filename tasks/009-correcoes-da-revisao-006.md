---
id: "009"
status: em-andamento
responsavel: sub-agente web (sessão autônoma)
reservada-em: 2026-12-11
papel: web
fase: F0
spec: specs/011-interface-web.md
depende-de: ["003"]
arquivos: [web/, go.mod, docs/web-interface.md]
---

# Correções da revisão da tarefa 006

Achados da revisão do commit `8a5daf4`.

## O que fazer

1. **Severidade média.** A CSP (`style-src 'self'`, em `web/handler.go`) bloqueia um `<style>` que o react-aria
   injeta (`usePress`: `react-aria-pressable-style`; `usePreventScroll` fará o mesmo com diálogos). Em navegador real,
   `/no/such/page` registra violação de CSP, e a regra `touch-action` não é aplicada. Os testes não pegam porque a
   biblioteca pula a injeção com `NODE_ENV=test`. Corrigir sem `'unsafe-inline'`: por nonce (o react-aria lê
   `<meta name="csp-nonce">`) ou por hash dos estilos conhecidos, o que for mais robusto a atualizações da biblioteca.
2. Criar um teste em **navegador real** que abra as páginas servidas por `web.Handler()` e falhe com qualquer
   violação de CSP ou erro no console. Expor como script npm `test:browser`. A ligação ao `make check-full` é da
   tarefa 010.
3. **Severidade baixa.** `//go:embed dist*` descarta arquivos iniciados por `_` ou `.` (um chunk `_x.js` ficaria fora
   do binário e responderia 404) e embute qualquer entrada de `web/` que comece com `dist`. Usar padrão que embuta
   tudo de `dist` (`all:`) e só o necessário, com teste.
4. **Severidade baixa.** O contorno `postinstall`, que grava `web/node_modules/go.mod`, some com
   `npm ci --ignore-scripts`: aí `go list ./...` passa a incluir código Go de terceiros (`flatted`). Trocar pela
   diretiva `ignore` no `go.mod` da raiz, se a versão de Go fixada a suportar, e remover o script. Conferir que
   `go list ./...` não lista nada de `node_modules` com e sem os scripts de instalação.
5. Corrigir em `docs/web-interface.md` o que mudar.

Não medidos na revisão e a medir aqui, em navegador real: contraste de cores (WCAG AA) nos dois temas e uso em 360 px
de largura.

## Critérios de aceite

- [ ] Nenhuma violação de CSP no console em todas as páginas, provado pelo teste em navegador.
- [ ] Um arquivo `_x.js` em `dist/assets` é servido pelo binário.
- [ ] `go list ./...` não inclui `node_modules`, com `npm ci` e com `npm ci --ignore-scripts`.
- [ ] Definition of Done (specs/002) atendida.
