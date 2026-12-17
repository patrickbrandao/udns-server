---
id: "196"
status: em-andamento
responsavel: agy/web-196
reservada-em: 2026-12-17
papel: web
fase: F5
spec: specs/011-interface-web.md
depende-de: []
arquivos:
  - web/src/routes.test.tsx
---

# Eliminar corrida de `401 wrong_account` em `web/src/routes.test.tsx:206-218`

## Contexto

Durante múltiplos `pre-push`, o teste `describe("the link to the own account") -> "has a name in which nothing is hidden"` em `web/src/routes.test.tsx:206-218` falhou intermitentemente (2× em rodadas sob carga): `screen.getByRole("link", { name: /^Your account, / })` não encontrava o link porque o modal `"Sign in again as ad[U+200B]min"` já havia aberto sobre a página.

## Causa raiz

O spy em `transportModule.transport` sobrescreve `username` para `"ad\u200bmin"` na resposta de `GET /api/v1/me`, mas não ajusta o cabeçalho `X-UDNS-Account` nas requisições subsequentes (como `GET /api/v1/zones`). Quando `GET /api/v1/zones` envia `X-UDNS-Account: ad\u200bmin` para o servidor simulado cuja sessão pertence a `"admin"`, o servidor responde `401 wrong_account`, disparando o diálogo de sessão expirada se essa resposta chegar antes da asserção na linha 215.

## O que fazer

1. Em `web/src/routes.test.tsx:206-218`, manter a injeção de `username: "ad\u200bmin"` em `/api/v1/me` **e** evitar o `401 wrong_account` espúrio no mock de `transport` (por ex., ao repassar a requisição para `transport(path, init)`, reescrever o cabeçalho `X-UDNS-Account: ad\u200bmin` de volta para `"admin"` — ou aguardar `/zones` carregar por inteiro sem erro — preservando integralmente o teste de que o link de conta renderiza `ad[U+200B]min` e `.mark[data-mark="U+200B"]`!).
2. Provar executando `npx vitest run src/routes.test.tsx` repetidamente (20×) e `make check`.

## Critérios de aceite

- [ ] `web/src/routes.test.tsx` passa 20/20 sem modal espúrio de sessão expirada.
- [ ] A asserção de `aria-label="Your account, ad[U+200B]min"` e `data-mark="U+200B"` permanece intacta.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
