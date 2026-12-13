---
id: "093"
status: em-andamento
responsavel: agente web (opus)
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Ajustes da interface

## O que fazer

Achados da revisão da 084 (`934de6a`, aprovada). O item 3 dela, sobre o teste de lint, já saiu na 090.

1. **Média: texto digitado perdido ao voltar** (`ui/UnsavedProvider.tsx:19`, `ui/unsaved.ts:49`): qualquer endereço abaixo do atual conta
   como "nada se perde". Reproduzir: `/zones/example.net/history`, Records, "Add record set", digitar, Voltar. O mesmo em
   "New account" vindo de `/users/editor` e em "Change TTL". A regra do prefixo vale só para as alterações pendentes da zona.
2. **Média, segurança: nomes sem isolamento de direção** nem marca de caracteres invisíveis. Um token chamado `safe` + U+202E +
   `gnp.exe` inverte o texto do diálogo de revogação; `ad` + U+200B + `min` aparece como "admin". Isolar todo dado livre, marcar
   caracteres de controle e invisíveis, e incluí-los em `text.test.tsx`.
3. **Média: testes lentos** de `pages.test.tsx` ("opens a zone smaller than /24", "stops at the first reverse zone") falharam com a
   máquina carregada: 30 s e botão não encontrado. Dividir ou aliviar os fluxos; não basta aumentar o prazo.
4. **Baixa:** título e seção errados em `/zones/x/settings/` e em maiúsculas (`ZoneLayout.tsx:38`): usar a rota casada.
5. **Baixa:** "Something went wrong" depois de entrar vindo de `//example.com/x` (`LoginPage.tsx:14`, `Layout.tsx:29`): `from` só aceita
   caminho com uma única `/` no início.
6. **Baixa, sem teste que reprove:** `ZoneLayout.tsx:67`, `RecordsPage.tsx:465` (pergunta do "Change TTL"), `UsersPage.tsx:96`,
   `SessionProvider.tsx:60`, `Root.tsx:38`.
7. **Baixa, lint contornável** (`eslint.config.js:7`): `Object.assign(el, { innerHTML })`, `setHTMLUnsafe`, `parseFromString`,
   `createContextualFragment`, `srcdoc`, `dangerouslySetInnerHTML` entre aspas; e, para os dados simulados, `src/test/`,
   `import.meta.glob` e reexportação por `api/transport.ts`.
8. **Baixa:** com quatro avisos fixos de administrador, um sai da tela em 320x568. Todos ficam alcançáveis.
9. **Baixa** (`api/client.ts:86`): usar sempre o código HTTP da resposta, conferir os tipos do corpo e dar mensagem própria para
   resposta que não é JSON.
10. **Baixa:** esperas fixas em `Dialog.test.tsx:96,130`; página fora de `Layout` sem guarda de papel; padrão livre demais em
    `scripts/browser/screens.mjs:50`; nenhum teste em navegador abre cada rota sem sessão; foco vai ao título, e não ao botão,
    depois de fechar o diálogo do segredo.

11. **Baixa, da revisão da 090** (`498cbfb`, aprovada): editar outro campo do SOA muda a caixa do domínio do contato
    (`dns/mailbox.ts:93`, `RecordDialog.tsx:52`); a criação de zona não mostra o nome que vai para o registro
    (`AuthorityFields.tsx:38`); `a\@example.net.` é aceito e vira outro contato (`mailbox.ts:23`); e um contato existente que o campo
    recusa impede editar os demais campos do SOA (`mailbox.ts:75`).

As linhas citadas são do commit revisado.

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela.
- [ ] Todo texto livre vindo da API é testado com direção invertida e caracteres invisíveis.
- [ ] `make web-browser` passa 3 vezes seguidas com a máquina carregada.
- [ ] Definition of Done (specs/002) atendida
