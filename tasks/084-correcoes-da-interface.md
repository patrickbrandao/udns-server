---
id: "084"
status: em-andamento
responsavel: agente web (opus)
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Correções da interface, da revisão da 078

## O que fazer

Achados da revisão da 078 (`6aab37b`, aprovada). A primeira correção vem antes de qualquer tela da F2.

1. **Alta, ações fora do papel.** Leitor e editor que abrem `/zones/{zona}/settings` ou `/zones/{zona}/tsig-keys` pelo
   endereço veem ações que a API recusa: só a aba é escondida (`routes.tsx`, `SettingsPage.tsx`, `TsigKeysPage.tsx`). Guardar as
   rotas pelo papel na zona, e conferir em `web/scripts/browser/screens.mjs` TODAS as rotas para cada papel.
2. **Média, foco e teste instável.** `make web-browser` falhou 1 vez em 2 com a máquina carregada: `ui/Dialog.tsx:16` leva
   o foco ao título depois de 50 ms e disputa com a devolução do foco. Decidir o destino sem temporizador.
3. **Média, aviso de dados simulados** ausente na página de erro e fora da tela ao rolar.
4. **Média, conteúdo como texto.** Nenhum teste reprova se um registro virar HTML. Testar TXT, nome de zona e mensagem de
   erro com marcação.
5. **Média, camada da F2.** `layout/Root.tsx` e `pages/LoginPage.tsx` importam de `src/mock/`. Só o transporte e o ponto de
   entrada podem conhecer os dados simulados. Prever o cabeçalho contra requisição forjada (specs/010).
6. **Média, sessão expirada** mostrada como "The server is not answering" (`layout/StatusProvider.tsx:25`).
7. **Média, servidor isolado:** o aviso fica fixo também abaixo de 768 px, sem cobrir o conteúdo.
8. **Média, perda do digitado:** "Use another account", Escape no formulário de registro alterado, "Discard all" e os
   formulários comuns perguntam antes de descartar.
9. **Baixas:** foco depois de salvar cai no `body` (`RecordsPage.tsx:350`); nenhum teste confere o UTC na tela, e os nomes
   acessíveis do histórico não o têm; textos ("Delete zone: it did not work", erro de nome cortado no ponto, limite de
   24 h da sessão, conta inexistente no conflito); senha temporária sem como ver; campo de usuário no diálogo de sessão;
   endereços fora das faixas reservadas nos testes (`pages.test.tsx:150`, `dns.test.ts:88`); `docs/web-interface.md`
   promete mais do que existe; caixas de seleção de 18 px.

## Critérios de aceite

- [ ] Cada rota tem, para cada papel, teste em navegador do que aparece e do que não aparece.
- [ ] `make web-browser` passa 5 vezes seguidas com outra carga na máquina.
- [ ] Cada correção tem teste que reprova sem ela, inclusive as duas mutações que sobreviveram (HTML e UTC).
- [ ] Definition of Done (specs/002) atendida
