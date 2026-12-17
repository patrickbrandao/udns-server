---
id: "178"
status: em-andamento
responsavel: agy/web-178
reservada-em: 2026-12-17
papel: web
fase: F4
spec: specs/011-interface-web.md
depende-de: ["177"]
arquivos:
  - web/
  - docs/web-interface.md
  - CHANGELOG.md
---

# Interface web da F4: logs de consulta, modo debug, auditoria, acessos e avisos operacionais

## O que fazer

Conectar todas as telas e controles restantes da F4 à API real e remover completamente o estado de telas ocultas (`future`), cumprindo `specs/011-interface-web.md` e `specs/014-logs-e-metricas.md`:

1. **Ativar todas as telas e controles da F4 na interface real (`web/src/`):**
   - Habilitar no menu de administradores a seção **Logs** (`Query log`, `Debug mode`, `Audit`, `Access`) conectada às rotas reais (`GET/PUT /query-log`, `GET /query-log/entries`, `GET/PUT /debug`, `GET /audit`, `GET /access-log`).
   - Habilitar na aba **Settings** da zona (`SettingsPage.tsx`) o controle real de **Query logging** da zona (`PUT /zones/{zone}/query-log`, por prazo de 1–72 h ou sem prazo) e o link no banner `ZoneLayout.tsx` quando o registro de consultas da zona estiver ligado.
   - Tratar `409 log_unavailable` em `GET /query-log/entries` de forma clara (ex.: informando que os logs de consulta vão para syslog/stdout e devem ser lidos lá).
   - Exibir avisos claros no banner de status quando registro de consultas ou modo debug estiverem ligados (informando que gravam endereços IP e até quando), quando backup automático estiver sem `backup.key` ou com falha, e quando renovação do certificado TLS falhar.
   - Remover flags `future` remanescentes na navegação e nos componentes (todas as telas do produto agora falam com a API real!).
2. **Testes Vitest e navegador real (`web/src/`, `web/scripts/browser/real.mjs`):**
   - Cobrir com testes Vitest + axe-core todos os fluxos da F4 (ligar/desligar query-log global e por zona, `409 log_unavailable`, lista paginada/filtrada de queries, ligar/desligar modo debug com conflito `412`, filtros e paginação de `Audit` e `Access`, restrições por papel — `editor` e `viewer` não veem `Logs`).
   - Atualizar `web/scripts/browser/real.mjs` para exercitar também as telas da F4 contra o `udns-server` real em light 1280px e dark 360px (0 violações WCAG AA, 0 erros de console/CSP) e confirmar que nenhuma tela fica oculta para administradores.
   - Atualizar `docs/web-interface.md` (removendo o aviso de "Screens waiting for F4 routes") e `CHANGELOG.md`.

## Critérios de aceite

- [ ] Todas as telas da `specs/011` conectadas à API real; zero telas ocultas por flag `future`.
- [ ] `make web-browser` (incluindo `real.mjs` com telas F4) passa sem erros nem violações de acessibilidade.
- [ ] Orçamento de primeiro acesso continua bem abaixo de 500 KB; cobertura `web/ >= 70%` (mantendo padrão >= 95%); `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
