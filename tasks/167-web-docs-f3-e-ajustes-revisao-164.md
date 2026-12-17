---
id: "167"
status: em-andamento
responsavel: agy/web-167
reservada-em: 2026-12-16
papel: web
fase: F3
spec: specs/011-interface-web.md
depende-de: []
arquivos:
  - web/src/pages/zone/ZoneLayout.tsx
  - web/src/layout/StatusBanner.tsx
  - web/scripts/browser/real.mjs
  - web/src/
  - docs/web-interface.md
  - CHANGELOG.md
---

# Polimento da interface web da F3 e atualização de docs (achados da revisão 164)

## O que fazer

Fechar todos os achados da revisão independente da tarefa 164 (`eba139c`):

1. **[Médio] Atualizar documentação (`docs/web-interface.md` e `CHANGELOG.md`):**
   - Atualizar `docs/web-interface.md` (linhas 9–13, 249 e demais menções residuais) removendo a afirmação de que as telas da F3 (`Servers` e `TSIG keys`) estão ocultas: elas já estão conectadas à API real e visíveis conforme papel, permanecendo ocultas apenas as telas da F4 (`query logging`, `debug mode`, `audit and access logs`).
   - Adicionar a linha da F3 da interface web em `CHANGELOG.md` sob `## [Unreleased]`.
2. **[Baixo] Aviso `stale_challenges` para `viewer` (`web/src/pages/zone/ZoneLayout.tsx:204-219`):**
   - Quando o usuário na zona não pode editar (`!canEdit`, papel `viewer`), não exibir instrução imperativa `"Delete it..."` / `"Delete them..."`; usar texto informativo adequado a quem apenas lê (ex.: `"Ask an editor to delete it if the client that created it has finished."` ou similar coerente com o tom da interface), mantendo o link `Show it` / `Show them`. Adicionar/atualizar teste unitário cobrindo `viewer` vs `editor`.
3. **[Baixo] Pluralidade de `isolated` com `peers_total === 0` (`web/src/layout/StatusBanner.tsx:27-37`):**
   - Tratar `peers_total === 0` explicitamente (em vez de cair no plural `"reaches none of the other 0 servers"`), ex.: `"{server} is isolated: it does not reach any other server."`. Adicionar teste unitário cobrindo `peers_total === 0`, `1` e `2`.
4. **[Baixo] Comentários residuais `"F2"` em `web/scripts/browser/real.mjs:1,197`:**
   - Atualizar os comentários em `web/scripts/browser/real.mjs` para refletir F2 + F3.

## Critérios de aceite

- [ ] `docs/web-interface.md` e `CHANGELOG.md` refletem exatamente que as telas da F3 estão ativas e apenas as da F4 seguem ocultas.
- [ ] `ZoneLayout.tsx` não instrui `viewer` a excluir desafios ACME vencidos; `StatusBanner.tsx` trata `peers_total === 0` sem `"0 servers"`; comentários de `real.mjs` atualizados.
- [ ] Testes unitários novos/atualizados em `web/src/` cobrem ambos os comportamentos (testes falham sem a correção).
- [ ] `make check` passa por inteiro (mantendo cobertura >= 70% e primeiro acesso dentro do orçamento) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
