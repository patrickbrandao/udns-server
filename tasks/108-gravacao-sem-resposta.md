---
id: "108"
status: em-andamento
responsavel: web
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Gravação sem resposta e estado do servidor na revisão

Achados das tarefas 106 e 103 e da revisão da 106 (`0bc06fa`, aprovada com ressalvas). As linhas citadas são desse commit.

## O que fazer

1. **Média, gravação sem resposta nenhuma** (rede caída) ou com 502 ou 504 de um proxy ainda mostra "Nothing was saved", embora possa ter
   sido feita. Dizer que pode ter sido feita, como já é com a resposta ilegível, sem apagar o que foi digitado: recarregar a página
   não pode ser a única saída. A nova tentativa não pode repetir às cegas: a versão lida (specs/009) acusa o que já foi gravado.
   Falha anterior ao envio, quando for possível saber, continua "nothing was saved".
2. **Baixa, teste que estoura o prazo com a máquina carregada** (`web/src/pages/zone/zone.test.tsx:74`, "shows the current value beside the
   typed one when somebody else saved first"): passou dos 30 s de `testTimeout` em um gancho. Ver primeiro por que é o mais lento; o
   prazo serve só para acusar travamento, e pode crescer, com a medida em comentário.

Da revisão da 106:

3. **Média, servidor isolado fora de vista na revisão** (`web/src/styles.css:362-364`, `:1363-1371`): abaixo de 768 px o diálogo ocupa a tela
   toda e cobre os avisos, e com as barras fixas a linha de estado dele fica escondida (360x800, 412x915). Mostrar a linha sempre que o
   diálogo cobre os avisos; a specs/011 agora diz isso. `reviewWithoutNotices`, em `web/scripts/browser/flows.mjs`, exige o contrário:
   corrigir o teste. Conferir também o aviso de dados simulados.
4. **Baixa, "The server accepted the change"** é afirmado quando um 200 traz uma página que não é da API (`web/src/api/client.ts:115-124`). Dizer só
   o que se sabe.
5. **Baixa, 500 e 503 com corpo ilegível** em gravação dizem "Nothing was saved" (`ReviewDialog.tsx:78`). Mesma regra do item 1 para toda resposta
   de erro que não seja um problema da API.
6. **Baixa, várias zonas reversas** (`Async.tsx:43`, `NewReverseZonePage.tsx:116-121`): com a segunda resposta ilegível, some o "Created 1 of 4 zones".
   Manter o que se sabe: as criadas, a incerta e as não enviadas.
7. **Baixa, aviso novo fora de vista** (`bars.ts:25-37`, `styles.css:343`): com algo aberto nos avisos, o que chega fica abaixo da dobra da caixa.
8. **Baixa, testes:** sobreviveram o tom da linha sempre `warning`, minutos de fuso até 99 (`+03:75`), `t` minúsculo, a retirada do seletor
   `NewExpression` do lint, a linha de estado dentro da barra medida e os controles do protótipo sem `data-opened`.
9. **Baixa, `docs/web-interface.md`:** o ESLint não recusa todo `String` entregue a outra função; pôr na lista de limites as formas que passam
   (`map(on ? String : String)`, conversão de tipo, propriedade de objeto, parâmetro padrão).
10. **Baixa:** o texto do erro é usado como `key` (`ReviewDialog.tsx:84`), e textos iguais geram aviso do React.

## Critérios de aceite

- [ ] Rede caída, 502 e 504 em cada gravação: a mensagem não afirma o que não se sabe, e o texto digitado continua lá.
- [ ] Tentar de novo depois de uma gravação que tinha sido feita não grava por cima em silêncio, com teste.
- [ ] Em 360x568, 360x800, 412x915 e 767x800, com o servidor isolado, a revisão antes de gravar mostra o estado, com teste no navegador.
- [ ] Cada defeito do item 8 reprova, plantado sozinho.
- [ ] Definition of Done (specs/002) atendida
