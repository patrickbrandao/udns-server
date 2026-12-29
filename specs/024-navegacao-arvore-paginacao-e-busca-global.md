# 024 — Navegação avançada: listagem completa, paginação, árvore de domínios e busca global

Status: aprovada (fase F22, versão `0.19.0`, aprovada pelo usuário em 2026-12-28 — D-0073)
Depende de: 009, 010, 011, 012, 017, 021, 022, 023

## Contexto

Na interface web atual ([011](011-interface-web.md)) e na API ([009](009-api-http.md)), a navegação e localização de recursos em instalações com centenas de domínios e milhares de registros têm limitações operacionais:

- Todas as listas na interface web usam exclusivamente carregamento incremental por cursor com botão **"Load more"** (padrão de 100 itens), sem opção de exibir todos os domínios de uma vez nem de escolher quantos itens ver por página.
- Não existe visualização hierárquica em **árvore de domínios** para expandir galhos de TLDs, domínios, subdomínios, hosts e grupos de registros.
- A busca atual funciona apenas dentro de uma lista isolada (parte do nome da zona em `/zones` ou parte do nome relativo dentro de uma única zona já aberta em `/zones/{zone}/rrsets`), sem busca global cross-zone por FQDN, wildcard ou expressão regular que leve o usuário diretamente ao domínio e ao registro.

Esta especificação define esses quatro aprimoramentos de navegação e produtividade na **API HTTP**, na **Interface Web** e no **MCP**, mantendo as metas de desempenho (`<= 500 KB` gzip na interface web, `WCAG 2.2 AA`, `360 px`) e o isolamento estrito multi-tenant de [022](022-multi-tenancy-e-views-granulares.md).

## Requisitos

- RF-01: permitir **listar todos os domínios de uma vez** (modo `All`), eliminando a obrigatoriedade de clicar repetidamente em "Load more".
- RF-02: oferecer **paginação configurável** em listas de domínios, registros e grupos de registros, permitindo escolher a quantidade de itens por página (`25`, `50`, `100`, `250`, `500`, `1000` ou `All`), navegar diretamente entre páginas numeradas e visualizar o total de itens.
- RF-03: oferecer visualização em **árvore de domínios (*Domain Tree*)** expansível por galhos (TLDs → domínios → subzonas → views visíveis → subdomínios/hosts → registros), integrando também os **Grupos de registros** ([021](021-grupos-de-registros.md)) e indicando registros herdados e regras `$GENERATE` ([023](023-generate-dinamico-direto-e-reverso.md)).
- RF-04: oferecer **busca global de registros** em todos os domínios, views e grupos visíveis ao usuário, aceitando **FQDN completo**, **parte do nome (substring)**, **wildcard** (`*`, `?`) ou **expressão regular (regex)**, levando o usuário diretamente ao domínio, view e registro correspondente.
- RF-05: aplicar integralmente as permissões multi-tenant de [022](022-multi-tenancy-e-views-granulares.md) em todas as listagens, nós da árvore e resultados de busca, sem revelar a existência de zonas, views ou grupos fora do escopo.
- RNF-01: manter o bundle da interface web dentro do teto de **500 KB comprimidos** ([011](011-interface-web.md)), responsivo a partir de **360 px** e acessível em **WCAG 2.2 AA** (incluindo navegação por teclado `role="tree"`).
- RNF-02: busca global em 500 zonas / 50.000 registros conclui em ≤ 150 ms no p99, imune a ataques ReDoS (engine linear RE2).

## Comportamento

### 1. Listagem completa ("Listar todos") e Paginação configurável

#### Contrato de paginação da API (`/api/v1`)

As rotas `GET /zones`, `GET /zones/{zone}/rrsets`, `GET /record-groups` e `GET /record-groups/{group}/rrsets` preservam retrocompatibilidade total com `cursor` + `limit` e passam a suportar:

- **Paginação numerada:**
  - `page` (inteiro ≥ 1, padrão `1`) e `per_page` (inteiro entre `1` e `1000`, padrão `100`).
  - `page` e `cursor` são mutuamente exclusivos (`400` se ambos forem informados).
- **Modo listagem completa (`limit=all` ou `per_page=all`):**
  - Retorna todos os itens correspondentes em uma única resposta, protegido por teto de segurança configurável no servidor (`api.max_all_items`, padrão **`10000`**; se o total exceder o teto, retorna os primeiros `max_all_items` itens com `truncated: true` e `total_count` real para a interface avisar e oferecer filtro ou paginação).
  - Na rota `GET /zones`, permite ainda `?fields=compact` para respostas ultraleves em listas grandes.
- **Metadados de paginação retornados em todas as respostas paginadas:**
  - `items`: lista de itens da página atual;
  - `total_count`: total exato de itens que atendem ao filtro **dentro do escopo visível ao chamador**;
  - `page`, `per_page`, `total_pages` (quando em modo numerado ou `all`);
  - `next_cursor` (mantido para compatibilidade com clientes baseados em cursor).

#### Comportamento na Interface Web (`011`)

- Nas telas **Zones**, **Records** (de uma zona/view) e **Record groups**:
  - **Seletor de itens por página:** `25`, `50`, `100`, `250`, `500`, `1000` e **`All`** (listar tudo de uma vez).
  - **Navegação de páginas:** barra com resumo (`Showing 1–100 of 428 zones`), botões `First`, `Previous`, números de página (com salto rápido), `Next` e `Last`. Quando `All` está selecionado, todos os itens aparecem em uma lista única com **virtualização de linhas** (mantendo rolagem suave a 60 fps mesmo com milhares de itens sem travar o DOM).
  - **Persistência local:** a escolha de `per_page` / `All` por tela é salva apenas em `localStorage` do navegador (preferência de UI, sem dados sensíveis, conforme [011](011-interface-web.md)).
  - Filtros e página atual permanecem sincronizados com os parâmetros da URL (`?page=2&per_page=50` ou `?per_page=all`), permitindo favoritar ou compartilhar links internos.

### 2. Visualização em Árvore de Domínios (*Domain Tree*)

#### Estrutura hierárquica

A árvore organiza todos os recursos visíveis ao usuário em dois ramos integrados na raiz (ou alternáveis por filtro):

1. **Domínios DNS (hierarquia por rótulos, da direita para a esquerda):**
   - **TLDs / raízes virtuais** (ex.: `com.`, `com.br.`, `net.`, `in-addr.arpa.`, `ip6.arpa.`): pastas agrupadoras exibindo a contagem de zonas visíveis abaixo delas. Um nó intermediário só existe na árvore se contiver pelo menos uma zona visível ao usuário.
   - **Zonas hospedadas** (ex.: `example.com.`, com subzonas delegadas/hospedadas aninhadas como `api.example.com.`): exibem badge de `kind` (`primary`/`secondary`/`catalog`), estado DNSSEC, status `disabled` e contagem de registros.
   - **Views visíveis** (quando a zona possui views nomeadas acessíveis ao usuário conforme [022](022-multi-tenancy-e-views-granulares.md)): nós filhos `Default view` (se acessível) e cada view nomeada permitida (`internal`, `eu`, etc.). Quando há apenas a view padrão acessível, a árvore expande diretamente os hosts para economizar um clique.
   - **Subdomínios e hosts internos** (ex.: `www`, `mail`, `k8s` → `prod` → `app`): rótulos relativos agrupados hierarquicamente até as folhas com os tipos de registro (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, etc.), diferenciando visualmente:
     - registro próprio da zona/view;
     - registro herdado de **Grupo de registros** (badge clicável levando ao grupo);
     - indicador de regras **`$GENERATE`** ativas na zona (com botão de preview).
   - **Grupos vinculados à zona:** pasta opcional `Linked record groups` dentro da zona mostrando os grupos ativos na ordem de prioridade (`std-site-01`, `mail-m365`), expansíveis para inspecionar os registros que cada grupo fornece.
2. **Grupos de Registros (`Record groups`):**
   - Nó raiz dedicado expandindo cada grupo visível ao usuário (ex.: `std-site-01`) em dois sub-ramos:
     - `Records`: hosts e tipos definidos no grupo (`@`, `www`, `mail`, etc.);
     - `Linked domains`: lista dos domínios (visíveis ao usuário) que incluem aquele grupo, com link direto para abrir o domínio.

#### Carregamento sob demanda (*Lazy loading*) e API

Para não transferir 50.000 registros ao abrir a tela de árvore:

- `GET /api/v1/tree`: retorna a estrutura de alto nível (TLDs, zonas visíveis e grupos de registros visíveis, com contagens agregadas).
- `GET /api/v1/tree/zone/{zone}` (parâmetros opcionais `view`, `prefix`, `depth`, `include_inherited`): expande sob demanda os galhos de subdomínios/hosts de uma zona (e views acessíveis), agrupando nós intermediários e limitando filhos por página quando um nó único tiver centenas de irmãos (`limit` / `cursor` no nó).
- `GET /api/v1/tree/group/{group}`: expande sob demanda os registros e domínios vinculados (filtrados por permissão) de um grupo de registros.

#### Experiência na Interface Web (`011`)

- Na tela **Zones**, alternador **List** | **Tree** (com preferência lembrada localmente; também acessível diretamente em `/tree`).
- Layout em painel dividido em telas largas (árvore navegável à esquerda + painel de inspeção/ações rápidas do nó selecionado à direita, com botão **Open full view**); em telas estreitas (≥ 360 px), navegação empilhada com *breadcrumb*.
- Filtro rápido na árvore para destacar e auto-expandir galhos correspondentes.
- Acessibilidade completa **WAI-ARIA TreeView** (`role="tree"`, `role="treeitem"`, `aria-expanded`, navegação pelas setas do teclado, `Home`/`End` e `Enter`).

### 3. Busca Global de Registros (FQDN, Substring, Wildcard e Regex)

#### Modos de correspondência (`match`)

A busca global (`GET /api/v1/search/records`) aceita o parâmetro `q` (1 a 255 caracteres) e `match`:

| Modo (`match`) | Comportamento | Exemplos |
|---|---|---|
| `auto` *(padrão)* | Detecta automaticamente: `/padrao/` → `regex`; contém `*` ou `?` → `wildcard`; caso contrário combina correspondência exata de FQDN (priorizada no topo) + `substring` case-insensitive no FQDN completo. | `www.example.com`, `*.api.example.com`, `/^web-[0-9]+\.prod\./` |
| `exact` | Correspondência exata de FQDN (normalizado em minúsculas, com ou sem ponto final). | `mail.empresa.com.br` |
| `substring` | Parte do FQDN ou nome relativo (case-insensitive). | `staging`, `acme-challenge` |
| `wildcard` | Padrão curinga case-insensitive onde `*` casa qualquer sequência de caracteres (incluindo pontos entre rótulos) e `?` casa exatamente 1 caractere. | `*.internal.*.example.com`, `ns?.example.net` |
| `regex` | Expressão regular compilada com **RE2** (`regexp` da biblioteca padrão Go, garantidamente linear $O(n)$, sem backtracking exponencial), case-insensitive por padrão (sensível opcional via `(?-i)`). Expressão inválida retorna `422 invalid_regex` com mensagem segura. | `^app-(eu|us)-[0-9]{2}\.corp\.example\.com$` |

#### Alcance e filtros

- `scope`:
  - `name` *(padrão)*: aplica o padrão sobre o FQDN do registro (e nome relativo em grupos de registros);
  - `value`: aplica o padrão sobre o texto dos dados do registro (`RDATA`, ex.: buscar qual domínio aponta para o IP `192.0.2.55` ou para o CNAME `cdn.provedor.net.`);
  - `both`: casa se corresponder ao nome **ou** ao valor.
- Filtros opcionais combináveis:
  - `type`: tipo de registro (`A`, `AAAA`, `CNAME`, `PTR`, `MX`, `TXT`, etc.);
  - `zone`: restringir a uma zona específica;
  - `view`: restringir a uma view específica (`@default` ou nomeada);
  - `source`: `all` *(padrão)* | `direct` (próprios da zona) | `group` (herdados de grupo de registros ou definições do grupo) | `generate` (sintetizados por regra `$GENERATE`).
  - `include_disabled`: incluir registros/zonas/grupos marcados como `disabled` (padrão `true`).
  - `page` / `per_page` (padrão `50`, máximo `500`) ou `cursor` / `limit`.

#### Integração com Grupos de Registros e `$GENERATE`

- **Registros herdados de Grupos:** encontrados na busca e marcados com `origin: "group"`, `source_group: "<nome>"`, além de `overridden: true|false` (para que o usuário veja imediatamente se um registro vem de `std-site-01` ou foi sobrescrito na zona). Quando `source` incluir grupos, também pode retornar a própria definição dentro do grupo (`kind: "group_record"`).
- **Registros sintetizados por `$GENERATE` ([023](023-generate-dinamico-direto-e-reverso.md)):** quando `q` for um FQDN concreto (em `auto`/`exact`) ou um IP concreto (em `scope=value`/`both`), o buscador testa o matcher $O(1)$ das regras `$GENERATE` das zonas visíveis. Se houver correspondência e **não** houver override explícito, devolve o resultado sintético com `origin: "generate"`, `generate_rule_id`, e o valor sintetizado; se houver override explícito, devolve o registro explícito (sem duplicar).

#### Segurança, limites e isolamento

- **Isolamento multi-tenant:** o buscador percorre **apenas** a lista pré-filtrada de `(zona, view)` e `record_groups` em que o chamador possui papel `>= viewer` ([022](022-multi-tenancy-e-views-granulares.md)). Uma consulta em modo `exact` por um FQDN pertencente a outro tenant retorna lista vazia (`total_count: 0`), indistinguível de um registro inexistente.
- **Proteção contra abuso / DoS:**
  - `q` limitado a 255 caracteres; regex compilada exclusivamente via Go RE2 (tempo linear, zero risco de ReDoS);
  - Prazo limite de execução por requisição de busca (`2 s`, cancelável pelo contexto HTTP) e teto de varredura/resultados por consulta (`max_search_results`, padrão `5000`, sinalizando `truncated: true` se ultrapassado);
  - Sujeita aos mesmos limites de taxa (`20 req/s`) e concorrência de [009](009-api-http.md).

#### Navegação direta na Interface Web (`011`)

- **Campo de busca global** disponível no cabeçalho em todas as telas (com atalho de teclado `/` ou `Ctrl+K` / `Cmd+K`) abrindo pesquisa rápida com sugestões instantâneas e link para a tela completa `/search`.
- Cada resultado exibe: **FQDN completo**, **Tipo**, **Resumo dos valores**, **Domínio**, **View**, **Badge de origem** (`Direct`, `Group: std-site-01`, `$GENERATE`) e status (`Active`/`Inactive`/`Disabled`).
- Clicar no resultado leva diretamente para:
  - `/zones/<zone>?view=<view>&highlight=<relative_name>:<type>` (para registros diretos ou herdados na zona, rolando até a linha, destacando-a visualmente e oferecendo abertura direta do editor se o usuário tiver papel `editor`);
  - `/record-groups/<group>?highlight=<relative_name>:<type>` (para resultados de definição de grupo ou clique no badge do grupo);
  - `/zones/<zone>/generate?rule=<id>&test=<fqdn>` (para resultados sintetizados por `$GENERATE`, já pronto para inspecionar ou criar um override explícito).

## Interfaces e contratos

### API HTTP (`/api/v1`)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /zones` | estendida com `page`, `per_page` (`1..1000` ou `all`), `fields=compact`, `total_count`, `total_pages` | leitor |
| `GET /zones/{zone}/rrsets` | estendida com `page`, `per_page` (`1..1000` ou `all`), `total_count`, `total_pages`, `include_inherited` | leitor da zona/view |
| `GET /tree` | raiz da árvore de domínios (TLDs, zonas visíveis e grupos de registros visíveis) | leitor |
| `GET /tree/zone/{zone}` | expansão sob demanda dos galhos de subdomínios, views e hosts de uma zona | leitor da zona |
| `GET /tree/group/{group}` | expansão sob demanda de registros e zonas vinculadas visíveis de um grupo | leitor do grupo |
| `GET /search/records` | busca global cross-zone por FQDN, substring, wildcard ou regex (RE2) | leitor (filtrado pelo escopo) |

### Servidor MCP (`012`)

- `list_zones` e `list_records`: aceitam `page`/`per_page` (e `limit: "all"` dentro do teto seguro) e retornam `total_count`.
- `get_domain_tree`: retorna a árvore hierárquica (raiz ou expansão de uma zona/grupo específico), respeitando permissões.
- `search_records`: expõe a busca global (`q`, `match`, `scope`, `type`, `zone`, `view`, `source`, `limit`) para que agentes localizem rapidamente qualquer registro em centenas de domínios.

## Dados

Nenhum dado persistente novo no banco. Preferências de exibição (`per_page`, modo `All`, modo `List`/`Tree` e galhos expandidos) ficam exclusivamente no `localStorage` do navegador ([011](011-interface-web.md)). Em [004-dados-e-retencao.md](004-dados-e-retencao.md), nada novo exige retenção além do registro padrão de acesso HTTP em `access_log` (sem gravar segredos).

## Critérios de aceite

- [ ] Em uma instalação com 500 zonas, escolher `All` na tela de Zonas exibe todas as 500 zonas de uma vez sem exigir cliques em "Load more", mantendo responsividade e uso de memória estável.
- [ ] Alterar `per_page` entre `25`, `50`, `100`, `250`, `500`, `1000` e `All` funciona nas telas de Zonas, Registros e Grupos de Registros, preserva a escolha após recarregar o navegador e mantém os testes de acessibilidade WCAG 2.2 AA e o limite de 500 KB gzip do bundle.
- [ ] Na árvore de domínios, expandir `.com` → `example.com` → `sub` → `api` exibe os registros próprios, os registros herdados de `std-site-01` (com link para o grupo) e as regras `$GENERATE`; expandir `Record groups` → `std-site-01` exibe os registros do grupo e apenas os domínios vinculados que a conta pode enxergar.
- [ ] A busca global encontra o registro exato informando FQDN (`api.sub.example.com`), substring (`sub.example`), wildcard (`*.sub.*.com`) e regex (`^api\.[a-z]+\.example\.com$`), inclusive registros herdados de grupo e sintetizados por `$GENERATE`, e clicar no resultado abre o domínio/view correto com o registro destacado.
- [ ] A busca global nunca retorna registros de zonas, views ou grupos fora do escopo do usuário/token e recusa regex inválida com `422` sem degradação de CPU/latência (RE2).

## Fora de escopo

- Motor de busca externo (Elasticsearch/OpenSearch) ou indexação em disco separada do snapshot em memória.
- Expressões regulares PCRE com *lookahead*/*backreferences* (recusadas para garantir tempo linear RE2 e imunidade a ReDoS).

## Decisões relacionadas

D-0018, D-0026, D-0031, D-0054, D-0057, D-0067, D-0070, D-0073
