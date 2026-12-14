---
id: "128"
status: aberta
responsavel:
reservada-em:
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: ["113", "127"]
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Interface ligada à API

## O que fazer

1. Trocar o simulador pela API nas telas da F2: login e troca de senha, zonas, registros, zona reversa, DNSSEC, contas e tokens. Tipos gerados do
   `openapi.yaml`; arquivo gerado diferente do contrato reprova em `make check`.
2. Telas da F3 e da F4 saem do menu até a API existir. O simulador fica só para testes e desenvolvimento, fora da compilação final.
3. Conferir as diferenças entre protótipo e contrato listadas pela 119.
4. Simular antes de restaurar ou de gravar um lote, com os problemas ao lado de cada alteração.

## Critérios de aceite

- [ ] Cada tela da F2 tem teste em navegador contra o servidor real, no fluxo principal e em um de erro.
- [ ] Editor e leitor não veem ação que a API recusaria, conferido contra a matriz do contrato.
- [ ] Primeiro acesso em até 500 KB; acessibilidade sem falha grave.
- [ ] Nenhum dado de zona ou token fica guardado no navegador.
- [ ] Definition of Done (specs/002) atendida
