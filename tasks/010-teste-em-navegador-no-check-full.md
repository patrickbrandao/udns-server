---
id: "010"
status: aberta
responsavel:
reservada-em:
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["002", "009"]
arquivos: [Makefile, scripts/]
---

# Teste em navegador no `make check-full`

## O que fazer

1. Ligar o script npm `test:browser` de `web/` (tarefa 009) ao `make check-full`.
2. Garantir que `make check` roda `npm run build` antes dos testes Go e **falha** se `TestFirstLoadBudget` for pulado
   quando `web/` existe: o limite de 500 KB (specs/011, RNF-01) não pode passar em silêncio.
3. Garantir que o `make check` não depende de scripts de instalação do npm.

## Critérios de aceite

- [ ] `make check-full` falha quando o teste em navegador falha.
- [ ] `make check` falha se o teste do tamanho do primeiro acesso não rodar.
- [ ] Definition of Done (specs/002) atendida.
