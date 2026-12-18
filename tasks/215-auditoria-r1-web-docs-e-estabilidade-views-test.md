---
id: "215"
status: em-andamento
responsavel: agy/web-215
reservada-em: 2026-12-18
papel: web
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["203"]
arquivos:
  - web/src/pages/zone/views.test.tsx
  - docs/web-interface.md
---

# Auditoria Pós-F7 (Rodada 1 — `web`): corrigir `/api/v1` em `docs/web-interface.md` e estabilizar `views.test.tsx:33`

## Contexto

Polimentos finais da Rodada 1 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `web`.

## O que fazer

1. **[Baixa — 1D D-10a] `docs/web-interface.md:12`:**
   - Corrigir `"the API that it uses is at /api"` para `"the API that it uses is at /api/v1"` (alinhado com as linhas 4 e 445 do próprio documento).
2. **[Estabilidade — nota da 214] `web/src/pages/zone/views.test.tsx:33`:**
   - Substituir `getByText` síncrono (logo após `findByRole("heading")` enquanto a zona ainda pode estar carregando sob contenção de CPU) por `await screen.findByText(...)` (verificar também outras asserções síncronas pós-navegação no mesmo arquivo para garantir 0 flakes!).
   - Comprovar rodando `cd web && for i in 1 2 3 4 5; do npx vitest run src/pages/zone/views.test.tsx || exit 1; done`.

## Critérios de aceite

- [ ] `docs/web-interface.md:12` corrigido para `/api/v1`.
- [ ] `web/src/pages/zone/views.test.tsx` passa 5/5 consecutivo e `make check` completo aprovado.
- [ ] Tarefa removida no commit da entrega e Definition of Done (specs/002) atendida.
