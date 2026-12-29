# D-0073 — Navegação avançada: listagem completa, paginação configurável, árvore e busca global

Status: aceita
Data: 2026-12-28

## Contexto

Com centenas de domínios, grupos de registros, múltiplas views e regras `$GENERATE`, listas baseadas exclusivamente em cursor incremental ("Load more") dificultam a visão global e a localização rápida de registros específicos.

## Decisão

Adotar na API, na Interface Web e no MCP: (1) listagem completa (`per_page=all` / `limit=all`, protegida por teto configurável `api.max_all_items`, padrão 10.000, com virtualização na Web UI); (2) paginação numerada configurável (`25`/`50`/`100`/`250`/`500`/`1000`/`All` + `total_count`/`total_pages`, preservando `cursor`/`limit`); (3) visualização em **árvore de domínios** (*Domain Tree*, carregamento *lazy* via `/api/v1/tree*`, WAI-ARIA `role="tree"`) integrando TLDs, domínios, views visíveis, hosts, registros próprios/herdados/`$GENERATE` e **Grupos de registros**; e (4) **busca global cross-zone** (`/api/v1/search/records` e MCP `search_records`) suportando FQDN exato, substring, wildcard (`*`, `?`) e regex linear **RE2** (Go `regexp`, imune a ReDoS), com respeito estrito ao isolamento multi-tenant (`D-0070`) e navegação direta para o domínio/view/registro.

## Motivo

Elimina fricção operacional em instalações com centenas de domínios mantendo o teto de 500 KB gzip na interface web, acessibilidade WCAG 2.2 AA e imunidade a ataques ReDoS ou vazamentos cross-tenant.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Indexador externo (Elasticsearch/OpenSearch) ou motor regex PCRE com backtracking: rejeitados por violarem o princípio de binário único autossuficiente e introduzirem risco de ReDoS.
- Remover paginação por cursor: rejeitada para preservar retrocompatibilidade de clientes existentes da API (`D-0034`).

## Consequências

- Cria a spec `024-navegacao-arvore-paginacao-e-busca-global.md` (fase F22, versão `0.19.0`).
- Atualiza `000`, `009`, `011`, `012`, `016` e `PLAN.md`.
