---
id: "128"
status: em-andamento
responsavel: web
reservada-em: 2026-12-16
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: ["137", "144"]
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Interface ligada à API

## O que fazer

1. Trocar o simulador pela API nas telas de zonas, registros, zona reversa, histórico, restauração e DNSSEC. Login, contas e tokens ficam prontos na 133.
2. Telas da F3 e da F4 saem do menu até a API existir. O simulador fica só para testes e desenvolvimento, fora da compilação final.
3. Simular antes de restaurar ou de gravar um lote, com os problemas ao lado de cada alteração.

Da 133: zonas, registros e histórico já pedem à API real, mas só foram testados com o simulador; o teste com o servidor real fica em
`web/scripts/browser/real.mjs`. O simulador ainda usa o autor `system`, e a API manda autor vazio. Os menus de F3 e F4 continuam visíveis.

Da 124: a origem `server` do histórico e a lista `conflicts` de um lote, que pode vir só com os primeiros.

Da 127: mostrar `warnings`, o erro `not_enough_memory` e `available_at` nulo (a espera não começou); `wait_until` pode oscilar alguns segundos até a 137 entrar;
em `replace_ds`, a API devolve dois DS (`new` e `current`), e o simulador, só um.

Da 140: formulário que relê dados usa `useEdits`; erro de mudança usa `<ChangeError onRead>`; arquivo novo em `web/src/mock/` precisa de marca em
`web/simulated_test.go`; em `real.mjs`, "outra pessoa" usa sessão própria, por causa do limite de 20 requisições por segundo.

Da 141: janelas sempre por `<Dialog>`; listas de conjuntos passam por `drafts.current`; depois de uma mudança, `resource.replace(...)` com a resposta, ou `resource.drop()` se ela
não veio. Falta teste próprio para o botão de DNSSEC retirado quando o papel se perde, e para duas abas reais no navegador.

Da 129: por HTTP, a senha atravessa a rede antes de o servidor recusar o login. Antes de enviar, a tela de entrada avisa e não envia quando `window.isSecureContext` é falso.
`web/scripts/browser/server.mjs` já pode usar o binário direto.

## Critérios de aceite

- [ ] Cada tela da F2 tem teste em navegador contra o servidor real, no fluxo principal e em um de erro.
- [ ] Editor e leitor não veem ação que a API recusaria, conferido contra a matriz do contrato.
- [ ] Primeiro acesso em até 500 KB; acessibilidade sem falha grave.
- [ ] Nenhum dado de zona ou token fica guardado no navegador.
- [ ] Definition of Done (specs/002) atendida
