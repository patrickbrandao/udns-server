---
id: "172"
status: em-andamento
responsavel: agy/web-172
reservada-em: 2026-12-17
papel: web
fase: F3
spec: specs/011-interface-web.md
depende-de: []
arquivos:
  - web/scripts/browser-test.mjs
---

# Corrigir corrida assíncrona no teste `keyboard` em `web/scripts/browser-test.mjs`

## O que fazer

Durante o `make check-full` de fechamento da F3 em `25d4a2e`, `make web-browser` falhou uma vez com:
`FAIL keyboard (1280px): Tab never reaches "Edit www AAAA"` (`web/scripts/browser-test.mjs:196`), passando em seguida quando reexecutado isoladamente.

Causa raiz: em `web/scripts/browser-test.mjs:192-197`, após `expectFocus("example.net Records", "after opening the zone")` (e igualmente após `expectFocus("Zones", "after the sign-in")` antes de `tabTo("example.net")`), o teste começa a pressionar `Tab` imediatamente sem aguardar o carregamento assíncrono das linhas da tabela (`example.net` / `Edit www AAAA`). Quando a resposta simulada atrasa alguns milissegundos sob abas paralelas no Chrome, os 250 `Tab` de `tabTo` esgotam antes do botão existir no DOM.

1. Em `web/scripts/browser-test.mjs`, aguardar explicitamente a presença dos elementos alvo da página carregada (`example.net` antes de `tabTo("example.net")` e `Edit www AAAA` antes de `tabTo("Edit www AAAA")`) sem alterar o foco nem mascarar problemas reais de ordem de tabulação (o `tabTo` continua percorrendo via `Tab` a partir do foco real colocado pela página).
2. Verificar também se há outras chamadas `tabTo(...)` em `web/scripts/browser-test.mjs` sujeitas à mesma corrida de carregamento assíncrono.
3. Executar `make web-browser` e `make check` completos confirmando estabilidade.

## Critérios de aceite

- [ ] `web/scripts/browser-test.mjs` aguarda o carregamento dos dados da tabela antes de `tabTo(...)` sem alterar o foco da página.
- [ ] `make web-browser` e `make check` passam por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
