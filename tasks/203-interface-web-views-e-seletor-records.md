---
id: "203"
status: em-andamento
responsavel: agy/web-203-v2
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

## Achados da revisão independente da 1ª tentativa (`b411c4c`, revertida) — obrigatórios na v2

A base da 1ª tentativa (`b411c4c`) passou em `1321/1321` Vitest (`97,22%`), `make web-budget` (`180.070 B`), `8/8` mutações e `make web-browser` (`68` light + `68` dark -> `No problems found.`). Reaproveite via `git cherry-pick -n b411c4c` e corrija TODOS os 4 achados abaixo com testes dedicados:

1. **[Alta] Vazamento e envio de mudanças pendentes (`drafts`) para a view errada na mudança de `?view=` fora do `<select>` (`web/src/ui/UnsavedProvider.tsx:61-69`, `web/src/ui/unsaved.ts:45-48`, `web/src/pages/zone/ZoneLayout.tsx:69-75, 229`, `web/src/pages/zone/RecordsPage.tsx`):**
   - **Problema:** `useBlocker` / `isLost` avaliavam apenas `pathname` contra `keptBelow`, ignorando `location.search` (`?view=...`). Navegar via histórico (`Back`/`Forward` entre `/zones/:zone?view=internal` e `/zones/:zone`) ou clicar em `Show it` no aviso de `_acme-challenge` (`ZoneLayout.tsx:229`) trocava a view sem acionar `Discard what was not saved?`, e em `RecordsPage.tsx` o `saveBatch`, `ReviewDialog`, `RecordDialog`, `added` e `SetRow` usavam `view` da URL em vez de `draftView`, **gravando rascunhos da view `internal` dentro da view `Default`**!
   - **Correção obrigatória:**
     - Em `UnsavedProvider.tsx` / `unsaved.ts` (ou registrando uma função/condição opcional ou `keptSearch`/`blocked` no registro de `useUnsaved`), fazer `useBlocker` também bloquear navegações que alterem `?view=` para a rota de registros (ex.: de `/zones/:zone?view=internal` para `/zones/:zone` ou `/zones/:zone?view=other`, ou vice-versa), mantendo livres as navegações entre abas da mesma zona (ex.: `/zones/:zone/views`, `/zones/:zone/dnssec`) e mantendo a volta à aba `Records` preservando `?view=<draftView>`!
     - Em `ZoneLayout.tsx:229`, garantir que o link `Show it` de `_acme-challenge` acione o bloqueio/diálogo se houver alterações pendentes em uma view nomeada (o que o `useBlocker` já garantirá automaticamente!).
     - **Defesa em profundidade em `RecordsPage.tsx`:** nunca renderizar, editar nem enviar rascunhos de `draftView !== view` (se por qualquer motivo a URL mudar para outra view após o usuário confirmar descarte, limpar `drafts` com `drafts.reset()` e alinhar `draftView = view`, garantindo invariante estrita `draftView === view` antes de qualquer `saveBatch` / `ReviewDialog` / `RecordDialog`!).
   - **Teste obrigatório em `views.test.tsx`:** reproduzir exatamente o cenário da revisão (`leaked A 192.0.2.250` pendente em `/zones/example.net?view=internal` -> `router.navigate(-2)` / histórico `Back` para `/zones/example.net` -> confirmar que o diálogo `"Discard what was not saved?"` aparece e bloqueia a troca; cancelar mantém em `internal`; confirmar descarta o rascunho e deixa `Default` limpo sem gravar nada na view errada!).
2. **[Média] Condição de corrida ao descartar/trocar de view com `saveBatch` em voo (`RecordsPage.tsx:120-145`, `drafts.ts:286-314`):**
   - Vincular cada execução de `save.run()` a um contador de geração/época (ex.: `epochRef` incrementado em `drafts.reset()` / troca de view) — OU desabilitar a troca de view enquanto `drafts.saving` for verdadeiro E ainda checar `epoch` antes de chamar `drafts.settle` / `drafts.fail` / abrir `ReviewDialog`, garantindo que a resolução tardia de uma requisição da view anterior NUNCA contamine o estado da nova view!
   - Adicionar teste em `views.test.tsx` com `saveBatch` pendente (Promise controlada) provando que trocar/descartar não contamina a nova view (ou bloqueia troca durante salvamento + ignora resposta obsoleta se a view mudou).
3. **[Baixa] Desempate de ordenação de views via ordem ASCII igual ao servidor Go (`ViewsPage.tsx:31`, `RecordsPage.tsx:74`, `mock/server.ts:638`):**
   - Trocar `a.name.localeCompare(b.name)` por comparação ASCII (`a.name < b.name ? -1 : a.name > b.name ? 1 : 0`) idêntica a `cmp.Compare(a.View, b.View)` em `internal/store/views.go:344` (ex.: `a0` antes de `a_1`). Testar em `views.test.tsx`!
4. **[Baixa] Higiene ao excluir a view com rascunhos pendentes e limpeza de erro mútuo em `ViewDialog` (`ViewsPage.tsx:252-261, 480-501`):**
   - Ao excluir em `ViewsPage` uma view onde `hasUnsaved && draftView === deleting.name`, mencionar no `ConfirmDialog` que as alterações pendentes dessa view serão descartadas e limpar `drafts.reset()` após a exclusão bem-sucedida!
   - Em `ViewDialog`, ao editar `countries` (ou `networks`), limpar também o erro de obrigatoriedade mútua `"Enter at least one network or country."` em `errors.networks`. Testar ambos os casos em `views.test.tsx`!
