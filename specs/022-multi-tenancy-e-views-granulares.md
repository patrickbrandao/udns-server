# 022 — Multi-tenancy e permissões granulares por domínio, grupo e view

Status: aprovada (fase F19, versão `0.16.0`, aprovada pelo usuário em 2026-12-28 — D-0070)
Depende de: 007, 009, 010, 011, 012, 017, 021

## Contexto

O modelo atual de controle de acesso ([010](010-contas-e-acesso.md), `D-0021`) suporta apenas três papéis fixos: Administrador global, Editor por zona e Leitor por zona. Embora isole zonas entre usuários (`D-0067`), ele não atende cenários completos de DNS autoritativo **multi-tenant**:

- Não há controle de acesso por **View** dentro de um mesmo domínio: quem tem acesso a `example.com.` enxerga e/ou edita todas as views (padrão e nomeadas) dessa zona.
- Não há controle de acesso para **Grupos de registros** ([021](021-grupos-de-registros.md)), impossibilitando separar quem apenas visualiza/vincula um grupo compartilhado de quem pode editar os registros dele.
- Não existe delegação de administração por domínio/tenant (DNSSEC, gestão de views, transferências, `$GENERATE`, criação de zonas dentro de uma cota) sem conceder privilégio de Administrador global do servidor.
- Gerenciar permissões de centenas de domínios para dezenas de clientes e equipes exige repetir atribuições zona a zona em cada conta.

Esta especificação estende [010](010-contas-e-acesso.md) e [017](017-views-e-geoip.md) com um modelo multi-tenant granular por **domínio**, **view** e **grupo de registros**, preservando o princípio *fail-closed* e ausência de oráculos (`404`) de `D-0067`.

## Requisitos

- RF-01: permitir atribuir permissões independentes por **domínio específico** (visualizar, editar registros ou administrar a zona com capacidades granulares opcionais).
- RF-02: permitir atribuir permissões independentes por **view específica** dentro de um mesmo domínio (distinguindo a view padrão `default` e cada view nomeada), de modo que um usuário possa editar uma view sem conseguir enxergar nem editar outras views do mesmo domínio.
- RF-03: permitir atribuir permissões independentes por **grupo de registros específico** ([021](021-grupos-de-registros.md)): invisível, somente leitura/vínculo (`viewer`), edição (`editor`) ou administração do grupo (`group_admin`).
- RF-04: suportar opcionalmente **Tenants** (agrupamento lógico de domínios, views, grupos de registros e usuários) para simplificar operação multi-tenant com centenas de domínios, mantendo compatibilidade total com permissões atribuídas diretamente à conta.
- RF-05: estender o escopo de **tokens de API e MCP** para restringir por views específicas e grupos de registros específicos, nunca ultrapassando o alcance da conta proprietária.
- RF-06: manter isolamento estrito em todas as superfícies — API HTTP, Interface Web, MCP, histórico, auditoria, busca global ([024](024-navegacao-arvore-paginacao-e-busca-global.md)), árvore de domínios, `sync_ptr`, `alias_of`/`template`, grupos e `$GENERATE` — sem vazar existência de domínios, views ou grupos fora do escopo (`404 not_found`).
- RF-07: manter retrocompatibilidade completa na migração de bancos existentes e na sincronização P2P com versões vizinhas (`D-0034`).

## Comportamento

### 1. Dimensões de permissão

O **Administrador Global** mantém acesso irrestrito ao servidor (contas globais, cluster P2P, backups, logs globais, chaves do sistema e todos os domínios/views/grupos/tenants). Para todas as demais contas, o acesso é **negado por padrão** (*fail-closed*) e concedido explicitamente nas três dimensões abaixo:

#### A. Permissão por domínio (zona)

Cada atribuição `(conta, zona)` define:

- **Papel base da zona (`role`):** `viewer` | `editor` | `zone_admin` (ou `none` quando a conta só possui permissão em views específicas da zona).
- **Capacidades opcionais da zona (`capabilities`, aplicáveis a `editor`/`zone_admin`):**
  - `manage_dnssec`: ativar, trocar/importar/exportar chaves (conforme [020](020-gestao-de-chaves-privadas.md)), confirmar DS, desativar e trocar NSEC/NSEC3 naquela zona.
  - `manage_views`: criar, editar definição (redes/países/prioridade/`private`) e excluir views nomeadas daquela zona.
  - `manage_transfers`: configurar `allow_transfer`, `also_notify`, `primaries`, `allow_notify`, `zonemd_validation`, `update_forwarding` e disparar `resync`/`notify` naquela zona.
  - `manage_tsig`: criar, importar, editar, rotacionar e revogar chaves TSIG daquela zona.
  - `manage_groups_binding`: vincular, reordenar e desvincular grupos de registros na zona (requer ao menos `viewer` no grupo vinculado).
  - `manage_generate`: criar, editar e excluir regras `$GENERATE` ([023](023-generate-dinamico-direto-e-reverso.md)) naquela zona.
  - `manage_options`: alterar `disabled`, `alias_of`, `template`, `auto_ptr`, `ecs_enabled`, `confine_to_zone`, `report_channel` e `query_log` daquela zona.
  - `manage_certificates` *(F23, [025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`)*: ativar/desativar emissão automática e `dns01_enabled` na zona, configurar SANs/perfil/algoritmo, gerenciar chaves identificadas da zona, renovar, revogar e fazer upload manual de certificados.
  - `download_certificates` *(F23, [025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`)*: baixar a chave privada (`privkey.pem` / bundle completo) dos certificados da zona e criar tokens restritos com `download_zone_certificates: true` (implícita para quem possui `manage_certificates`).
  - Em `zone_admin`, todas as capacidades acima vêm habilitadas por padrão (podendo ser restringidas individualmente). Em `editor`, vêm habilitadas por padrão apenas `manage_tsig` (compatibilidade com `010`) e `manage_groups_binding` (se aprovado), com as demais desligadas por padrão — **ressalva F23:** quando a zona tem `dns01_enabled: true`, um `editor` com poder de edição sobre um registro específico na view padrão `@default` (respeitando `record_rules`) ganha poder self-service para solicitar, configurar, subir, renovar e baixar o certificado dedicado exclusivamente àquele FQDN (sem acesso ao certificado wildcard da zona nem a registros fora do seu escopo).
- **Restrição opcional por padrão de registros (`record_rules`):** mesma sintaxe de `rules` da F11 (`exact` ou `*.sub` + lista de tipos), aplicável agora também diretamente na permissão da conta (além de tokens/TSIG), permitindo conceder edição a subdomínios específicos dentro de uma zona.

#### B. Permissão granular por View dentro de um mesmo domínio

Dentro da atribuição `(conta, zona)`, o acesso às views segue dois modos:

1. **`views_mode: "all"` *(modo legado / compatível)*:** o papel da zona (`viewer` ou `editor`) aplica-se igualmente à view padrão (`""`) e a todas as views nomeadas da zona (presentes e futuras). Todas as permissões existentes antes desta spec operam neste modo.
2. **`views_mode: "explicit"` *(modo granular)*:** define um mapa explícito `views`:
   - chave `"@default"` (representando a view padrão `""` da zona): `none` | `viewer` | `editor`;
   - chave `"<nome-da-view>"` (ex.: `"internal"`, `"latam"`, `"clientes"`): `none` | `viewer` | `editor`.
   - Qualquer view não listada no mapa (inclusive novas views criadas posteriormente por outros administradores) tem papel efetivo **`none`** (*fail-closed*).

**Regras de segurança e isolamento entre views:**

- **Ausência de oráculo para views nomeadas:**
  - `GET /api/v1/zones/{zone}/views` devolve **exclusivamente** as views nomeadas em que o usuário possui papel `>= viewer`. Nenhuma outra view aparece, nem contagens totais de views ocultas.
  - Qualquer requisição para `/zones/{zone}/views/{view}` ou com `?view={view}` onde o usuário tem papel `none` responde **`404 not_found`** (indistinguível de uma view inexistente).
- **Acesso à view padrão (`@default`):**
  - Se o usuário tem papel `none` em `@default`, mas tem acesso (`viewer` ou `editor`) em pelo menos uma view nomeada da zona `example.com.`:
    - A zona aparece em `GET /zones` com `accessible_views: ["internal"]` e `default_view_role: null` (sem expor `rrset_count` da view padrão — mostra apenas a contagem das views que ele pode ver).
    - Tentar ler ou editar registros na view padrão (sem `?view=`) responde **`403 view_access_denied`**.
    - Na tela da Zona na Web UI, o usuário abre automaticamente sua primeira view permitida e o seletor exibe apenas suas views permitidas (sem a aba/opção "Default view").
- **Isolamento de herança (sem vazamento da view padrão):**
  - Na resolução DNS, uma view nomeada continua herdando registros não sobrescritos da view padrão ([017](017-views-e-geoip.md)).
  - **Na API, Web UI, MCP e busca global**, um usuário que tem `none` na view padrão (`@default`) **nunca** enxerga registros herdados da view padrão ao listar a view `internal` — vê exclusivamente os registros da própria view `internal` (e grupos vinculados àquela view a que tenha acesso). Somente quem possui `>= viewer` em `@default` vê o indicador/mesclagem de registros herdados da view padrão.
- **Proteção contra sequestro de tráfego entre views:**
  - Um usuário com `editor` apenas em uma view específica (`views_mode: "explicit"` sem `manage_views`) **pode editar apenas os registros (e vínculos de grupos daquela view)** — **não** pode criar, excluir nem alterar `priority`, `networks`, `countries` ou `private` da definição da view (impedindo que ele amplie a rede da sua view para `0.0.0.0/0` ou mude a prioridade para interceptar consultas destinadas a outra view!).
- **Histórico, restauração, exportação e busca:**
  - `GET /zones/{zone}/history` filtra os itens de lote de modo que alterações feitas em views fora do escopo do usuário sejam completamente omitidas (lotes que só tocaram views ocultas não aparecem no histórico dele).
  - `POST /zones/{zone}/restore`, `POST /zones/{zone}/import` e `GET /zones/{zone}/export` aceitam o parâmetro `view` e exigem a permissão correspondente naquela view (exportação/restauração de zona inteira sem restrição de view exige acesso à view padrão e às views incluídas).
  - A busca global ([024](024-navegacao-arvore-paginacao-e-busca-global.md)) varre exclusivamente as views em que o usuário possui `>= viewer`.

#### C. Permissão granular por Grupo de Registros

Cada atribuição `(conta, record_group)` (`KindGroupPermission`) define um papel independente:

| Papel no grupo | Ver grupo e registros | Vincular/desvincular em zonas onde é editor | Editar registros e restaurar histórico do grupo | Alterar metadados / excluir grupo |
|---|---|---|---|---|
| `none` (ausente) | não (`404`) | não | não | não |
| `viewer` | sim | sim | não | não |
| `editor` | sim | sim | sim | não |
| `group_admin` | sim | sim | sim | sim |

- Na listagem de domínios vinculados a um grupo (`GET /record-groups/{group}/zones`), cada usuário enxerga **somente os domínios aos quais ele tem acesso** (para evitar vazamento cross-tenant quando um grupo compartilhado como `std-site-01` é usado por múltiplos clientes).

### 2. Tenants (agrupamento multi-tenant opcional)

Para ambientes com centenas de domínios e vários clientes/equipes:

- Um **Tenant** (`KindTenant`, identificado por `slug` `^[a-z0-9][a-z0-9_-]{0,62}$`) agrupa logicamente:
  - um conjunto de zonas atribuídas ao tenant (`tenant_id` opcional em `ZoneData`);
  - um conjunto de grupos de registros atribuídos ao tenant (`tenant_id` opcional em `RecordGroup`);
  - cotas opcionais (`max_zones`, `max_rrsets`, `max_record_groups`, `max_views_per_zone`, e na F23 `max_zone_certificates` conforme [025](025-certificados-automaticos-e-chaves-pqc.md));
  - membros (`KindTenantMember`: conta + papel no tenant: `tenant_viewer`, `tenant_editor` ou `tenant_admin`).
- Um `tenant_admin` pode, **exclusivamente dentro do seu tenant** e respeitando as cotas configuradas pelo Administrador Global (`D-0070`):
  - criar e excluir zonas do próprio tenant (opcionalmente restrito a sufixos permitidos `allowed_zone_suffixes`, se configurados);
  - criar e gerenciar grupos de registros do próprio tenant;
  - gerenciar views, DNSSEC, TSIG e `$GENERATE` nas zonas do próprio tenant;
  - atribuir permissões de zonas, views e grupos do próprio tenant **exclusivamente a contas já criadas pelo Administrador Global e associadas ao mesmo tenant** (nunca criando/excluindo contas globais, nunca elevando privilégio além do próprio escopo nem tocando contas ou recursos de outros tenants — preservando RF-01 de [010](010-contas-e-acesso.md)).
- **Cálculo da permissão efetiva:**
  - Para cada recurso (zona, view ou grupo), a permissão efetiva da conta é a união das permissões diretas da conta com as permissões herdadas dos tenants de que ela participa, prevalecendo o maior papel aplicável — **exceto** quando houver uma restrição explícita de view na conta ou no token.
  - Um token de API/MCP aplica sempre a **interseção** (o menor papel/escopo) entre a permissão efetiva da conta e o `Scope` do token.

### 3. Escopo estendido de Tokens de API e MCP

O `Scope` de um token ([010](010-contas-e-acesso.md)) passa a aceitar opcionalmente:

- `zones`: lista de zonas (ou `all_zones`).
- `views`: mapa opcional `zone -> []view_name` (incluindo `"@default"`), restringindo o token a views específicas mesmo quando a conta acessa outras views.
- `record_groups`: lista de grupos de registros permitidos (ou `all_record_groups`).
- `capabilities`: subconjunto opt-in de capacidades (ex.: `manage_keys`, `export_private_keys` conforme [020](020-gestao-de-chaves-privadas.md), `download_zone_certificates` e `manage_certificates` conforme [025](025-certificados-automaticos-e-chaves-pqc.md), `manage_views`, `manage_generate`, etc.); na F23 aceita opcionalmente `certificates` (lista de `cert_id` / FQDNs permitidos ao token).
- `acme_only` e `rules` continuam suportados e preservam a restrição atual à view padrão quando usados sem `views` explícitas.

## Interfaces e contratos

### Armazenamento e sincronização (`007`, `008`) — *Fail-closed* em rolling upgrade (`D-0034`, `D-0070`)

- **Segregação *fail-closed* para restrições de view/capacidades:**
  - Permissões simples no modo `views_mode: "all"` sem restrições adicionais continuam gravadas em `KindPermission`, mantendo compatibilidade plena com versões anteriores.
  - Permissões com `views_mode: "explicit"`, capacidades `zone_admin` ou `record_rules` são gravadas em **`KindScopedPermission`** (`scoped-permission`, identificado por `Zone`, `Account`), removendo qualquer `KindPermission` legado aberto para aquele par `(conta, zona)`! Dessa forma, durante um rolling upgrade (`D-0034`), um nó da versão minor anterior que ainda não entende `KindScopedPermission` enxerga **zero permissão** (*fail-closed*, `404`) para contas com restrição de view até ser atualizado, eliminando qualquer risco de vazamento entre views no nó antigo.
- Demais tipos de item versionado sincronizados via P2P:
  - `KindGroupPermission` (`group-permission`, identificado por `Account` + `ID = group_name`);
  - `KindTenant` (`tenant`, identificado por `ID = tenant_slug`);
  - `KindTenantMember` (`tenant-member`, identificado por `Account` + `ID = tenant_slug`).
- A validação de permissão na gravação (`Caller.Edit` / `Store.Commit`) continua reavaliando no momento exato da escrita todas as dimensões (zona, view, grupo, tenant e capacidade).

### API HTTP (`/api/v1`)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET/PUT/DELETE /users/{user}/permissions/{zone}` | gerenciar permissão da zona, `views_mode`, mapa `views`, `capabilities` e `record_rules` | administrador global (ou `tenant_admin` para zonas/usuários do próprio tenant) |
| `GET/PUT/DELETE /users/{user}/group-permissions/{group}` | gerenciar permissão por grupo de registros | administrador global (ou `tenant_admin` no próprio tenant) |
| `GET/POST /tenants`, `GET/PUT/DELETE /tenants/{tenant}` | gerenciar tenants e cotas | administrador global (leitura do próprio tenant para membros) |
| `GET/PUT/DELETE /tenants/{tenant}/members/{user}` | gerenciar membros e papéis no tenant | administrador global ou `tenant_admin` do tenant |
| `GET /me` | passa a incluir resumo das permissões efetivas (`tenants`, capacidades e contagem de grupos acessíveis) | qualquer |
| `GET /zones` | inclui `default_view_role`, `accessible_views` e `capabilities` efetivas para o chamador | leitor |

### Interface Web (`011`) e MCP (`012`)

- **Web UI:**
  - Na tela `UserPage`: três seções claras — **Zone & view permissions** (com matriz expandível por zona permitindo escolher `All views` ou `Specific views` marcando `Default view` + cada view nomeada com papel independente `None` / `Viewer` / `Editor`, além de checkboxes de capacidades), **Record group permissions** (papel por grupo) e **Tenants**.
  - Nova tela **Tenants** para administradores gerenciarem clientes/equipes, cotas e associação de domínios/grupos.
  - Em `RecordsPage` e `ViewsPage`: exibe apenas as views acessíveis à conta; oculta botões de edição/configuração quando o papel na view atual é `viewer` ou sem `manage_views`.
- **MCP:**
  - Todas as ferramentas existentes (`list_zones`, `list_records`, `apply_changes`, `get_history`, `restore`, etc.) e as novas ferramentas de grupos ([021](021-grupos-de-registros.md)), chaves ([020](020-gestao-de-chaves-privadas.md)), `$GENERATE` ([023](023-generate-dinamico-direto-e-reverso.md)) e busca/árvore ([024](024-navegacao-arvore-paginacao-e-busca-global.md)) aplicam integralmente a matriz multi-tenant de zona + view + grupo + capacidades.
  - Ferramenta de leitura `list_views` adicionada ao MCP para listar apenas as views acessíveis ao token em uma zona.

## Dados

Ver [004-dados-e-retencao.md](004-dados-e-retencao.md):

- Permissões granulares por zona/view (`KindScopedPermission`), permissões por grupo de registros (`KindGroupPermission`), definições de tenants (`KindTenant`) e associação de membros (`KindTenantMember`): dados vitais, sincronizados via P2P.
- Alterações de permissões de view, grupo e tenant na tabela `audit`: 1 ano (mesma retenção da auditoria).

## Critérios de aceite

- [ ] Um usuário com `editor` apenas na view `internal` de `example.com.` edita registros em `?view=internal`, recebe `404` em `?view=external` e `/views/external`, recebe `403` na view padrão, não vê `external` em `/views`, não vê histórico nem resultados de busca de `external` e não consegue alterar CIDRs ou prioridade da view `internal`.
- [ ] Um usuário com `none` na view padrão e `viewer` na view `internal` não vê registros herdados da view padrão ao listar `?view=internal`.
- [ ] Durante rolling upgrade com nó da versão anterior (`D-0034`), uma conta com `views_mode: "explicit"` (`KindScopedPermission`) falha fechado (`404`) no nó antigo sem jamais ganhar acesso indevido a outras views.
- [ ] Um usuário com `viewer` no grupo `std-site-01` e `editor` na zona `cliente-a.com.` consegue vincular `std-site-01` à sua zona, recebe `403` ao tentar editar os registros do grupo e não vê domínios de outros clientes vinculados ao mesmo grupo.
- [ ] Um `tenant_admin` gerencia exclusivamente zonas, views, grupos e permissões de contas associadas ao próprio tenant dentro das cotas configuradas, não consegue criar contas globais e recebe `404`/`403` ao tentar tocar recursos ou contas fora do seu tenant.
- [ ] A matriz completa de papéis (Global Admin, Tenant Admin, Zone Admin, Editor de view única, Viewer de view única, Editor de grupo, Viewer de grupo, Token restrito por view/grupo) passa integralmente na API, na Web UI e no MCP sem nenhum oráculo cross-tenant.

## Fora de escopo

- Criação ou desativação de contas locais por `tenant_admin` (permanece exclusiva do Administrador Global, RF-01 de `010`, `D-0070`).
- Autocadastro público de clientes, cobrança/faturamento e OIDC/SSO (mantidos fora de escopo em `000` e `010`).
- Permissões granulares diferentes para consulta DNS pública (o servidor DNS continua respondendo autoritativamente conforme a seleção de view por IP/país/ECS de `017`).

## Decisões relacionadas

D-0020, D-0021 (emendada por D-0070), D-0034, D-0053, D-0057, D-0067, D-0070, D-0074
