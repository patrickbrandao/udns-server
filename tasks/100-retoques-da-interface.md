---
id: "100"
status: em-andamento
responsavel: web
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Retoques da interface

Achados da revisão da 093 (`e44ca65`, aprovada).

## O que fazer

1. **Média, `raw()`** (`eslint.config.js:24-32`): o lint só recusa as formas diretas; uma variável, um apelido do import, `.trim()`, um
   ternário ou uma concatenação passam. `raw()` devolve um tipo opaco, que não é `string` nem `ReactNode`, aceito só por quem envia,
   compara, copia ou usa como chave. `JSON.stringify` de texto livre também é recusado. `docs/web-interface.md` diz o que vale.
2. **Média, resposta de sucesso malformada** (`api/client.ts:140`): `null`, `{}`, `{"items":null}` ou item de tipo errado em um 200
   derruba a página inteira, e o texto digitado se perde. Conferir a forma mínima de cada resposta e tratar o desvio como
   `foreign_answer`. Um 204 onde se espera lista também. O que escapar mostra o erro dentro do `Layout`. Na F2, os tipos virão do
   `openapi.yaml`: deixar a conferência em um só lugar.
3. **Média, testes** (15 de 51 mutações escaparam):
   - `ui/fields.tsx`, `value={input.type === "password" ? undefined : value}`: sem isso, o aviso de caracteres invisíveis escreve a senha
     na tela, e nada reprova. É o mais importante;
   - `ui/Data.tsx:51` e `:18`; `ui/unsaved.ts:39`; `layout/Layout.tsx:21` e `:49`; `pages/PasswordPage.tsx:37`; `layout/Root.tsx:28`;
     `layout/access.ts:28`; `layout/StatusBanner.tsx:106`; `ui/Dialog.tsx:50`; `api/problem.ts:56`; `untrusted.ts:56` e `:61`;
     `eslint.config.js:9`.
4. **Baixa, `destination`** (`layout/destination.ts:8`): recusar caracteres de controle, `/login` e `/sign-out`.
5. **Baixa, caracteres** (`untrusted.ts:54-62`): marcar U+1D159, U+16FE4, U+FFFC e sinal combinante no início; ZWJ depois de virama só
   antes de letra da mesma escrita; `plain()` sem ambiguidade entre o caractere real e o nome que escreve `[U+200B]` com letras.
   Nome legítimo que ganha marca (espaço francês, mongol, khmer) fica como está, dito na documentação.
6. **Baixa, avisos** (`browser/harness.mjs:182`): em 320x256 e 320x200 (zoom de 400%), os avisos tomam 60% da tela. Não fixá-los abaixo de
   cerca de 400 px de altura, e incluir essas telas no teste de navegador.
7. **Baixa, mensagens de erro:** 500 com `detail` vazio fica sem texto; `detail` muito longo é cortado; 429 diz quando tentar de novo,
   por `Retry-After`.
8. **Baixa, lint:** `import "./x.test.js"` e `"./main.js"` passam (`eslint.config.js:93`); recusar `eval` e `new Function`. Contorno
   deliberado, por chave computada ou `Reflect`, não é alvo.

As linhas citadas são do commit revisado.

## Critérios de aceite

- [ ] As 15 mutações que escaparam são mortas, e cada correção tem teste que reprova sem ela.
- [ ] As formas do item 1 reprovam por tipo ou por lint, cada uma com teste.
- [ ] Nenhuma resposta malformada da lista da revisão tira a página do `Layout` nem perde texto digitado.
- [ ] `make web-browser` passa.
- [ ] Definition of Done (specs/002) atendida
