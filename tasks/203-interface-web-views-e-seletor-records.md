---
id: "203"
status: em-andamento
responsavel: agy/web-203
reservada-em: 2026-12-18
papel: web
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["202"]
arquivos:
  - web/
  - docs/web-interface.md
---

# Interface web de Views por IP e país (`/zones/:zone/views`, seletor em Records, aviso GeoIP e testes Chrome)

## Contexto

Onda 3 da **Fase F6 — Views (`0.2.0`)** conforme `specs/017-views-e-geoip.md`, `specs/011-interface-web.md` e `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md`.
A API HTTP da tarefa 202 v2 (`abcb149`) já expõe:
- `GET/POST /api/v1/zones/{zone}/views` e `GET/PUT/DELETE /api/v1/zones/{zone}/views/{view}` (papéis `viewer`/`editor`/`administrator`, `ETag`/`If-Match`, campos `name`, `priority` `1..10000`, `networks`, `countries`, `sets`, `inactive`, `version`).
- `?view=<name>` em `GET /zones/{zone}/rrsets`, `GET/PUT/DELETE /zones/{zone}/rrsets/{name}/{type}` e `POST /zones/{zone}/batches` (listando e editando apenas os conjuntos sobrescritos daquela view, proibindo `SOA` e tipos DNSSEC).
- `GET /api/v1/status` com `geoip: {configured, loaded, updated_at}` e aviso `geoip_unavailable` (para administradores quando existir view por país sem base GeoIP carregada).

## O que fazer

1. **Aba e página `Views` dentro da zona (`/zones/:zone/views`):**
   - Adicionar a aba `Views` em `ZoneLayout` (visível para `viewer`, `editor` e `administrator`, respeitando a ordem e estética existentes).
   - Listar as views nomeadas da zona em ordem de prioridade (`priority ASC, name ASC`) mostrando: `name`, `priority`, `networks` (CIDRs), `countries` (códigos ISO alpha-2), contagem de conjuntos sobrescritos (`sets`, com indicação de `inactive` se houver) e link rápido para abrir os registros dessa view (`Records` com `?view=<name>`).
   - Explicar claramente na tela a ordem de avaliação (primeira view correspondente por rede ou país vence; se nenhuma corresponder, vale a view padrão; apenas conjuntos sobrescritos ficam na view e o resto herda da padrão; e o limite de origem ser o IP do resolvedor conforme `specs/017:24-25`).
   - **Aviso GeoIP na tela de Views (`specs/017:26`):** quando a zona tiver alguma view com `countries.length > 0` e o status do servidor indicar `!status.geoip.loaded` (ou `geoip_unavailable`), exibir aviso claro e acessível (`Notice` warning) explicando que não há base GeoIP válida carregada, portanto condições por país não correspondem a ninguém até o operador configurar/corrigir `geoip.file`. (Manter também `StatusBanner` exibindo `geoip_unavailable` para administradores com texto claro e humano!)
   - **CRUD completo para `editor` e `administrator` (somente leitura para `viewer`):**
     - Criar view (`POST /zones/{zone}/views`): diálogo/formulário validando nome (`[a-z0-9][a-z0-9_-]{0,62}`, nunca `"default"`), prioridade (`1..10000`), redes CIDR (uma por linha ou vírgula, normalizando espaços vazios) e países ISO alpha-2 (2 letras, convertendo para maiúsculas ou validando), exigindo ao menos uma rede ou um país, respeitando teto de 32 views e tratando erros `422` (`findings`), `409 name_in_use`, `409 limit_reached`.
     - Editar view (`PUT /zones/{zone}/views/{view}` com `If-Match`): altera `priority`, `networks`, `countries`, tratando `412 version_conflict` (conflito de versão) com recarga segura.
     - Excluir view (`DELETE /zones/{zone}/views/{view}` com `If-Match`): diálogo de confirmação (`ConfirmDialog`) explicando que a exclusão remove a view e seus registros sobrescritos (a zona padrão não é afetada).
   - Todos os dados vindos da API tratados como `Untrusted` (zero HTML/XSS inseguro, `AccountName`/escapes preservados).

2. **Seletor de view em `RecordsPage` (`/zones/:zone/records` com suporte a `?view=<name>`):**
   - Quando a zona tiver views nomeadas (ou quando `?view=<name>` estiver na URL), exibir um seletor acessível de view no topo de `RecordsPage` (`Default` + cada view nomeada em ordem de prioridade).
   - Se houver alterações pendentes não salvas ao trocar de view, usar a proteção de saída/alterações não salvas existente (`unsaved`) antes de descartar!
   - Quando uma view nomeada estiver selecionada:
     - Carregar e salvar conjuntos passando `?view=<name>` (`GET /zones/{zone}/rrsets?view=...`, `PUT`/`DELETE`, `POST /zones/{zone}/batches?view=...`).
     - Mostrar aviso informativo discreto explicando que esta view armazena apenas os registros sobrescritos e herda todos os demais conjuntos (incluindo `SOA` e `DNSSEC`) da view `Default`.
     - Não oferecer `SOA` (nem tipos DNSSEC gerenciados) na criação/edição de registros dentro de uma view nomeada (prevenindo erros `422` antes mesmo de enviar, além de exibir `findings` se ocorrer).
     - Se `?view=<name>` apontar para uma view inexistente (`404`), mostrar estado claro com botão para voltar à view `Default` ou ir para a aba `Views`.

3. **Simulador/mock, cliente API e testes:**
   - Atualizar `web/src/api/` (cliente HTTP com métodos `listViews`, `createView`, `getView`, `updateView`, `deleteView` e parâmetro `view?: string` nos métodos de `rrsets`/`batches`).
   - Atualizar `web/src/mock/server.ts` para suportar as rotas de views e `?view=` nos testes de unidade/simulador (mantendo o simulador fora de `web/dist/`!).
   - Escrever testes Vitest abrangentes cobrindo `ViewsPage` (criação, edição, conflito 412, exclusão, validação, aviso GeoIP ausente, somente leitura para `viewer`), seletor de view em `RecordsPage` (troca com e sem alterações pendentes, envio de `?view=`, bloqueio de `SOA`, view inexistente), mantendo cobertura `>= 95%` (mínimo 70%) e orçamento primeiro acesso `<= 500 KB` (`TestFirstLoadBudget`).
   - Atualizar `web/scripts/browser/real.mjs` para cobrir a tela `Views` (criação de view com rede + país, aviso GeoIP ausente, edição, seleção da view em `Records` + adição de override, exclusão) em light 1280px e dark 360px contra o `udns-server` real, executando `make web-browser` com `No problems found.` e 0 violações WCAG AA!
   - Atualizar `docs/web-interface.md` em inglês documentando a aba `Views`, o seletor de view em `Records` e o aviso de base GeoIP indisponível.

## Critérios de aceite

- [ ] Aba `/zones/:zone/views` (CRUD + aviso GeoIP + `viewer` read-only) e seletor de view em `RecordsPage` (`?view=`) implementados e acessíveis (WCAG AA).
- [ ] `make web-format`, `make web-lint`, `make web-types`, `make web-build`, `make web-budget` (`<= 500 KB`), `make web-test` (`>= 90%`) e `make web-browser` (`No problems found.`) aprovados.
- [ ] `docs/web-interface.md` atualizado em inglês.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
