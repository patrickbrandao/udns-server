---
id: "106"
status: em-andamento
responsavel: web
reservada-em: 2026-12-13
papel: web
fase: F1
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Telas estreitas e erros da interface

Achados da revisão da 100 (`cf87c29`, aprovada). As linhas citadas são desse commit.

## O que fazer

1. **Média, foco encoberto** (`styles.css:320`, `:331`, `:1131`): em 320 e 360 px de largura, a barra de pendências tem 124 px e a folga de
   rolagem é de 96 px. O controle que recebe foco por Tab fica atrás dela (36 controles em 360x568). Medir a barra, como já se faz com os
   avisos.
2. **Média, espaço entre 400 e 567 px de altura em tela estreita** (`styles.css:317`): em 320x400 sobram 44 px para a página. Avisos e barra
   só ficam fixos quando sobra espaço útil, pela altura e pela largura.
3. **Média, servidor isolado fora da tela:** quando os avisos rolam com a página, a barra de pendências repete em uma linha que o servidor
   está isolado ou atrasado, e a revisão antes de gravar também. Vale specs/011.
4. **Baixa, gravação com resposta ilegível** (`client.ts:147-150`, `ReviewDialog.tsx:73`): um 2xx que não passa na conferência, em escrita,
   aparece como "Nothing was saved". Dizer que a alteração pode ter sido feita e recarregar antes de repetir.
5. **Baixa, mensagem do canto** cobre "Save changes" em telas de 400 px ou mais de altura.
6. **Baixa, formas que mostram texto livre sem marca:** `map(String)`, `Array.from(x, String)`, `JSON.stringify` com `replacer`,
   `String.raw`, `Object.values().join()`, `window.alert`. Fechar as que o lint ou os tipos permitirem; as demais vão para a lista de limites
   da documentação, cuja frase sobre `JSON.stringify` promete demais.
7. **Baixa, instantes** (`shapes.ts:50-51`): aceitar só RFC 3339 com fuso, sem depender do navegador.
8. **Baixa, erros** (`problem.ts:14-19`, `:55`): `detail` que vira só "…" cai no título; a lista `errors` tem teto.
9. **Testes que faltam:** os do B7 da revisão: chave do plano de restauração, texto do DS a copiar, nome de conta com caractere invisível,
   `keyOf` sem `padStart`, `administrator` como papel de permissão, `Retry-After: 30s` e os limites de 6000 s e 240 horas.

## Critérios de aceite

- [ ] `checkTabOrder` com pendência e servidor isolado sem falhas em 320x400, 320x450, 320x568, 360x400, 360x568 e 360x800.
- [ ] Cada item tem teste que reprova sem a correção.
- [ ] Definition of Done (specs/002) atendida
