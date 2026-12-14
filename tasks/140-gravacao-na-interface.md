---
id: "140"
status: em-andamento
responsavel: web
reservada-em: 2026-12-14
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: ["136"]
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# A interface grava o que a pessoa pediu — achados da revisão da 113 e da 133

Antes da 128. As linhas citadas são do commit 635be9b; a 136 muda parte de `UserPage.tsx`.

## O que fazer

1. **Média: salvar uma conta desfaz em silêncio a mudança de outro administrador**, e pode devolver o papel de administrador a quem o perdeu. `UserPage.tsx:75-76` copia
   e-mail e papel só na primeira leitura, e o `PATCH` manda sempre os dois, com a versão nova. Enviar só o campo que a pessoa alterou, e atualizar na tela o que ela não
   tocou. Conferir o mesmo padrão em todo formulário que relê dados.
2. **Média: a última edição se perde** quando, durante a gravação, a pessoa volta ao valor anterior, usa "Undo" ou "Discard all" (`web/src/pages/zone/drafts.ts:157-171`).
   A comparação é com o que foi enviado, e não com a base antiga.
3. **Média: no conflito de conta, a tela mostra o valor antigo como se fosse o atual** (`UserPage.tsx:111` e `:125`). O 412 já traz `current`, que `readProblem` descarta.
4. **Média: 412 em permissão e em ativar ou desativar conta não tem saída na página** (`UserPage.tsx:268` e `:332`). Oferecer a releitura, sem recarregar.
5. **Baixas:**
   - sessão vencida na troca obrigatória de senha: sem janela de entrada nem link (`PasswordPage.tsx`);
   - quem tira o próprio papel de administrador continua vendo as ações de administrador até recarregar;
   - sem teste que as prenda: expiração do token digitada, papel "Administrator" oferecido ao editor, zonas do token, botão "Deactivate" na própria conta
     (`pages.test.tsx:515` procura antes de a conta carregar) e token guardado em `localStorage`;
   - simulador fora da compilação entregue: teste em Go sobre `dist/`, que rode em `make check`.
Da 136: a própria senha só muda em `/password`, com a atual, e token em rota só de sessão recebe 403 `credential_not_accepted`.

## Critérios de aceite

- [ ] Os itens 1 a 4 têm teste que falha no código atual e passa no novo; 1 e 2 também no navegador, contra o servidor real.
- [ ] Cada regra do item 5, desfeita, reprova em `make check`.
- [ ] Definition of Done (specs/002) atendida
