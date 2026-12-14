---
id: "141"
status: em-andamento
responsavel: web
reservada-em: 2026-12-14
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Sessão vencida e valor antigo na gravação — achados da revisão da 140

Antes da 128. Todos reproduzidos no Chrome com o servidor real, no commit 9b93017.

## O que fazer

1. **Alta: gravar com a sessão vencida trava a página e perde as alterações.** O 401 abre "Your session has ended" e o erro abre "Review pending changes"
   (`RecordsPage.tsx`, `catch` de `save`; `SessionExpired.tsx`): cada janela deixa a outra inerte, e só resta recarregar. Uma regra comum: nunca duas janelas modais ao
   mesmo tempo, com a de entrada na frente de qualquer outra, e a anterior de volta depois do login, com o que foi digitado. Vale para toda tela.
2. **Média: mudar só o TTL logo depois de gravar desfaz a gravação anterior.** Entre "1 change saved." e a lista nova, a linha ainda mostra o valor antigo, e a
   alteração nasce dele, com a versão nova (`rebase` e `put` em `drafts.ts`; `unchanged(set)` em `RecordsPage.tsx`). Depois de gravar, a linha já mostra o que foi
   gravado, mesmo que a releitura demore ou falhe.
3. **Média: quem perde o papel na zona continua vendo as ações** (specs/011, RF-03): depois de um 403, reler também `zone.role`, e não só `/me`.
   Corrigir `docs/web-interface.md`, que hoje afirma isso.
4. **Média, só teste:** cada regra abaixo, desfeita, passa em todos os testes:
   - `useEdits.ts`: leitura que chega durante a gravação não fecha o estado "sending"; e `settle` atualiza `from`;
   - `UserPage.tsx`: `edits.fail(mayBeDone(error))`; e `ResetDialog` não oferece a releitura depois de tentativa sem resposta;
   - `SessionProvider.tsx`: depois de um 403, não trocar de conta se outra entrou em outra aba;
   - `LoggingPage.tsx`: "Read what is there now" relê de fato.
5. **Baixa:** leitura atrasada sobrescreve o que acabou de ser gravado (`replace` em `useResource.ts`): cancelar ou ignorar a leitura iniciada antes da gravação.

## Critérios de aceite

- [ ] Os itens 1, 2, 3 e 5 têm teste que falha no código atual e passa no novo; 1 a 3 também no navegador, contra o servidor real.
- [ ] O teste de sequências aleatórias inclui mudança só de TTL ou só de valor, leitura atrasada em qualquer ponto e sessão vencida no meio.
- [ ] Cada regra do item 4, desfeita, reprova.
- [ ] Definition of Done (specs/002) atendida
