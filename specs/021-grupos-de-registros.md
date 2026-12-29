# 021 — Grupos de registros reutilizáveis

Status: aprovada (fase F18, versão `0.15.0`, aprovada pelo usuário em 2026-12-28 — D-0069)
Depende de: 005, 006, 007, 008, 009, 011, 012, 017

## Contexto

Na fase F11 (`D-0057`), foi introduzido o recurso de `template` por zona, que permite a uma zona herdar registros padrão de **uma única** outra zona `primary`. Na operação real com dezenas ou centenas de domínios (por exemplo, hospedagem de sites, provedores de e-mail ou ambientes multi-tenant), esse modelo tem limites práticos:

- Obriga criar uma zona DNS completa (com `SOA`, `NS` e FQDN válido) apenas para guardar um conjunto reutilizável de registros.
- Permite vincular apenas **um** template por domínio, impedindo compor perfis modulares (ex.: `std-site-01` + `mail-m365` + `spf-marketing`).
- Não permite delegar permissões de leitura ou edição especificamente sobre um grupo compartilhado sem expor uma zona DNS inteira.

Esta especificação introduz **Grupos de registros (*Record Groups*)** como entidade de primeira classe sincronizada no grupo P2P: ao editar um grupo (ex.: `std-site-01` contendo `www`, `mx`, `cname`, `txt`, etc.), as alterações propagam-se automaticamente para todos os domínios vinculados, sem duplicar os registros no banco de cada zona.

## Requisitos

- RF-01: criar, editar, listar, versionar, auditar, restaurar pelo histórico e excluir **Grupos de registros** independentes de zonas DNS.
- RF-02: vincular **N grupos** (com ordem explícita de prioridade) a cada zona `primary` e, opcionalmente, a views nomeadas específicas da zona.
- RF-03: ao editar um grupo, propagar automaticamente as respostas DNS, assinaturas DNSSEC pré-calculadas, seriais SOA locais (`019`), diffs IXFR e `DNS NOTIFY` para todas as zonas vinculadas, sem copiar os RRsets para o banco de cada zona.
- RF-04: garantir precedência determinística e sem duplicatas entre registros próprios da zona e registros herdados de um ou mais grupos.
- RF-05: oferecer gestão completa na **API HTTP**, na **Interface Web**, no **MCP** e na **CLI**, incluindo pré-visualização de impacto (`dry_run`) e vínculo/desvínculo em massa de domínios.
- RF-06: integrar-se ao modelo multi-tenant de [022](022-multi-tenancy-e-views-granulares.md), permitindo conceder permissões por grupo específico sem vazar nomes de domínios de outros clientes vinculados ao mesmo grupo.
- RNF-01: editar um grupo vinculado a 500 zonas mantém o uso de memória dentro dos limites de [003](003-infraestrutura-e-operacao.md) (256 MB) e a latência de consulta DNS dentro de [000](000-visao-geral.md) (sem resolução de grupo no hot path).

## Comportamento

### 1. Estrutura de um Grupo de registros

Um grupo de registros possui:

- **Identificador (`name`):** único na instalação, `^[a-z0-9][a-z0-9_-]{0,62}$` (ex.: `std-site-01`, `mail-google-workspace`).
- **Metadados:** `description` (opcional, até 500 caracteres), `disabled` (booleano; quando `true`, o grupo para temporariamente de fornecer registros às zonas vinculadas sem perder os vínculos), `created_at`, `updated_at`, `version` (HLC).
- **Conjuntos de registros do grupo (`group_rrsets`):**
  - Cada item segue a mesma estrutura de um RRset de zona (`owner` relativo — `@`, `www`, `_dmarc`, `*`, etc. —, `type`, `ttl`, `records` e metadados opcionais `disabled`, `comment`, `expires_at`, `auto_hints`, `weights`, além da flag `merge` descrita abaixo).
  - **Tipos permitidos:** todos os RRtypes editáveis de `D-0054` e `TYPEnnn`, **exceto `SOA`** (cada zona mantém seu próprio `SOA`). `NS` no ápice (`@`) é permitido apenas se explicitamente habilitado no grupo (`allow_apex_ns: false` por padrão), para evitar sobrescrever acidentalmente delegações de nomes.
  - **Nomes relativos e placeholder `{{zone}}`:**
    - Em campos de nome DNS (`CNAME`, `MX`, `SRV`, `PTR`, `NS`, `DNAME`, `SVCB`, `HTTPS`, `NAPTR`, `KX`, `AFSDB`, `RP`), nomes sem ponto final (ex.: `mail`, `@`) são resolvidos automaticamente em relação à zona vinculada (ex.: `mail.cliente1.com.`, `mail.cliente2.com.`). Nomes com ponto final (ex.: `proxy.cdn.net.`) permanecem absolutos.
    - Em campos de texto/valor onde o DNS não reescreve nomes automaticamente (`TXT`, `CAA`, `URI`, `RESINFO`, `SVCB`/`HTTPS` params), o placeholder opcional `{{zone}}` (sem ponto final, ex.: `cliente1.com`) e `{{zone_fqdn}}` (com ponto final, ex.: `cliente1.com.`) é substituído na compilação da zona vinculada (útil para registros SPF, DMARC `rua=mailto:dmarc@{{zone}}`, verificações, etc.). Para inserir literalmente `{{zone}}`, escapa-se como `\{{zone}}`.

### 2. Vínculo a domínios (zonas e views)

- Cada zona `primary` (sem `alias_of`) possui a lista ordenada `record_groups: []string` (máximo de **32 grupos** por zona e **32 grupos** por view nomeada).
- Grupos podem ser vinculados:
  - **Na zona (view padrão):** aplicam-se à view padrão e são herdados pelas views nomeadas (salvo sobrescrita).
  - **Em uma view nomeada específica:** aplicam-se somente àquela view (ex.: grupo `internal-office-apps` vinculado apenas à view `internal` de vários domínios).
- Zonas `secondary`, `catalog` e `secondary_catalog` não aceitam `record_groups` (`409 zone_read_only`).
- Não há herança aninhada de grupo dentro de grupo (composição ocorre apenas na lista ordenada da zona/view), eliminando ciclos por construção.

### 3. Regras de precedência, composição (`merge`) e resolução de conflitos

Na compilação do snapshot imutável de cada zona/view, os conjuntos são combinados nesta ordem estrita de precedência (do mais forte para o mais fraco):

1. **Registros explícitos da view nomeada** (quando compilando uma view nomeada).
2. **Grupos vinculados à view nomeada**, na ordem definida em `view.record_groups` (índice `0` vence índice `1`).
3. **Registros explícitos da zona (view padrão).**
4. **Grupos vinculados à zona (view padrão)**, na ordem definida em `zone.record_groups` (índice `0` vence índice `1`).
5. **Zona `template` legada (F11)**, se configurada (mantida por retrocompatibilidade `D-0034`).

Regras de sobrescrita e mesclagem (`D-0069`):

- **Modo padrão (`merge: false`):** sobrescrita simples por `(owner, type)` — o primeiro nível de maior precedência que define `(owner, type)` vence, e definições em níveis inferiores são sombreadas (*overridden*) sem duplicação.
- **Modo mesclagem explícito (`merge: true` no RRset do grupo):**
  - Aplicável apenas a tipos multi-valor (recusado em `CNAME`, `DNAME` e `SOA`, que admitem um único registro por conjunto conforme [005](005-protocolo-dns.md)).
  - Quando um RRset de grupo possui `merge: true`, seus registros (após expansão de nomes relativos e `{{zone}}`) são **somados e deduplicados** ao conjunto já acumulado para aquele `(owner, type)` nos níveis de maior precedência — permitindo, por exemplo, somar múltiplos `@ TXT` (SPF + verificações de domínio + DMARC) ou `CAA` vindos de vários grupos e da própria zona.
  - **TTL na mesclagem:** prevalece o TTL do nível de maior precedência (RFC 2181 §5.2 exige TTL único por RRset); se o resultado somado ultrapassar o teto de 32 KB de um RRset, os registros adicionais excedentes são omitidos com aviso operacional local (`group_record_invalid`).
  - **Override total na zona:** um RRset explícito da zona/view pode opcionalmente definir `override_groups: true` em seu `meta` para bloquear mesmo RRsets de grupos com `merge: true` naquele `(owner, type)`.
  - Se um RRset com `merge: true` em grupo tentar somar pesos de `Weighted Round Robin`, os registros mesclados de grupos sem pesos explícitos ficam fora de pools ponderados (ou adotam peso padrão 1 apenas quando todos os registros mesclados declararem pesos; caso contrário, prevalece a definição do nível mais alto com aviso).
- **Exclusividade de `CNAME` (RFC 1034 §3.6.2):** se a zona (ou um grupo de maior prioridade) define `CNAME` em `www`, registros incompatíveis (`A`, `AAAA`, `TXT`, etc.) vindos de grupos de menor prioridade em `www` são omitidos naquela zona com aviso local (`shadowed_by_cname`). Inversamente, se a zona já define `A` em `www`, um `CNAME` vindo de um grupo é omitido com aviso local (`cname_conflict_suppressed`), **nunca** quebrando a zona nem bloqueando a edição do grupo (`D-0067` / `DEC-P11`).
- **Teto de tamanho de RRset e validação:** se a substituição de `{{zone}}` ou a combinação resultar em nome > 255 bytes ou erro específico em uma zona dependente, apenas o conjunto problemático naquela zona é suprimido com aviso operacional (`group_record_invalid`), sem impedir a gravação do grupo e sem vazar o nome de zonas fora do escopo do editor do grupo (`D-0067`).

### 4. Propagação, DNSSEC, Transferências e Desempenho

- **Armazenamento normalizado (sem cópia):** no SQLite (`007`), um grupo é armazenado uma única vez (`KindRecordGroup` para metadados + `KindGroupRRset` para cada conjunto `(group, owner, type)`), e cada zona/view guarda apenas a lista de nomes em `record_groups`. Editar um grupo gera **um único lote HLC** propagado pelo P2P (`008`).
- **Compilação reativa em memória:** ao aplicar um lote que altere `KindRecordGroup` ou `KindGroupRRset`, o `Store` consulta o índice reverso em memória (`group -> []zone/view`) e recompila em lote os snapshots imutáveis das zonas afetadas, aplicando:
  - re-resolução de `auto_hints` (`SVCB`/`HTTPS`) e pesos de `Weighted Round Robin`;
  - **DNSSEC pré-assinado (`006`):** cada zona vinculada com DNSSEC ativo é reassinada em segundo plano (usando NSEC3 incremental da F16 sempre que possível) antes de trocar seu snapshot em memória; se alguma zona exceder o limite de memória do servidor, aplica-se o tratamento padrão de memória de `006` apenas àquela zona;
  - **Serial SOA, IXFR e NOTIFY (`019`):** cada zona `primary` efetivamente alterada avança seu `local_zone_serial`, registra diff IXFR (calculado sobre a visão materializada antes/depois) e dispara `DNS NOTIFY` com debounce de 5 segundos.
- **Hot path DNS zero-overhead:** durante consultas DNS, o motor lê diretamente a árvore imutável `*dns.Zone` já compilada; não existe nenhuma consulta a grupos durante o atendimento de pacotes UDP/TCP/DoT/DoH/DoQ.

### 5. Operações de exclusão e proteção

- Excluir um grupo ainda vinculado a uma ou mais zonas é recusado por padrão (`409 group_in_use`, informando a contagem total de zonas vinculadas e listando apenas as zonas visíveis ao chamador).
- Exclusão forçada (`?force=true` / confirmação explícita na UI e MCP) ou desvinculação prévia (`detach`) remove o vínculo apenas quando o chamador tiver permissão para editar todas as zonas vinculadas (ou for administrador global). Caso existam zonas de outros tenants vinculadas, somente o administrador global pode forçar a exclusão.
- **Materialização (desvincular mantendo registros):** ao desvincular um grupo de uma zona, a API/Web/MCP oferece a opção `materialize: true`, que copia os registros atualmente efetivos daquele grupo para registros próprios da zona em um lote atômico, garantindo zero interrupção no DNS.

## Interfaces e contratos

### Armazenamento e sincronização (`007`, `008`)

- Novos tipos de item versionado em `internal/store`:
  - `KindRecordGroup` (`record-group`, identificado por `ID = group_name`): metadados do grupo (`description`, `disabled`, `allow_apex_ns`).
  - `KindGroupRRset` (`group-rrset`, identificado por `ID = group_name`, `Name = relative_owner`, `Type = rrtype`): registros e `meta` do conjunto no grupo.
- Campo opcional `record_groups: []string` em `ZoneData` e `ViewData` (omitido quando vazio; retrocompatível com versões vizinhas via `D-0034`).
- Histórico e restauração (`store.History`, `store.Restore`) funcionam para grupos exatamente como para zonas (restaurar um RRset do grupo, um lote ou um instante inteiro do grupo).

### API HTTP (`/api/v1`)

| Rota | Função | Permissão mínima |
|---|---|---|
| `GET /record-groups` | listar grupos visíveis (com busca, paginação e modo `all`, [024](024-navegacao-arvore-paginacao-e-busca-global.md)) | leitor do grupo |
| `POST /record-groups` | criar grupo de registros | administrador global (ou tenant admin, [022](022-multi-tenancy-e-views-granulares.md)) |
| `GET /record-groups/{group}` | metadados, contagem de registros e contagem de zonas vinculadas | leitor do grupo |
| `PUT /record-groups/{group}` | alterar metadados (`description`, `disabled`, `allow_apex_ns`) | editor/admin do grupo |
| `DELETE /record-groups/{group}` | excluir grupo (recusa se em uso salvo `force=true`) | admin do grupo / administrador global |
| `GET /record-groups/{group}/rrsets` | listar conjuntos de registros do grupo | leitor do grupo |
| `PUT /record-groups/{group}/rrsets/{name}/{type}` | criar/editar um conjunto no grupo | editor do grupo |
| `DELETE /record-groups/{group}/rrsets/{name}/{type}` | remover um conjunto do grupo | editor do grupo |
| `POST /record-groups/{group}/batches` | alterar vários conjuntos em lote atômico (com suporte a `dry_run: true` retornando preview de impacto) | editor do grupo |
| `GET /record-groups/{group}/zones` | listar zonas (e views) vinculadas ao grupo visíveis ao chamador | leitor do grupo |
| `POST /record-groups/{group}/attach` | vincular o grupo a uma ou várias zonas/views em lote | leitor do grupo + editor das zonas/views alvo |
| `POST /record-groups/{group}/detach` | desvincular o grupo de uma ou várias zonas/views (opção `materialize: true`) | editor das zonas/views alvo |
| `GET /record-groups/{group}/history`, `POST /record-groups/{group}/restore` | histórico e restauração do grupo | leitor; editor do grupo |
| `PUT /zones/{zone}/options` e `PUT /zones/{zone}/views/{view}` | definir/reordenar `record_groups` da zona ou view | editor da zona/view + leitor dos grupos vinculados |

Na listagem `GET /zones/{zone}/rrsets`, o parâmetro opcional `include_inherited=true` (padrão `true` na UI com filtro por origem) devolve tanto os registros próprios quanto os herdados de grupos (marcados com `origin: "group"`, `source_group: "std-site-01"`, `overridden: true|false`), permitindo visualizar o estado efetivo da zona e criar um override local em um clique.

### Interface Web (`011`)

- Nova entrada de navegação **Record groups** com lista pesquisável, paginação configurável e criação/edição de grupos usando os mesmos formulários de registros da tela de Zona.
- Na tela de um Grupo: abas **Records**, **Linked zones** (com vinculação/desvinculação em lote e pré-visualização de impacto antes de salvar) e **History**.
- Na tela de uma Zona (e por View): seção para vincular e reordenar grupos (`record_groups`), visualização clara de registros próprios vs herdados (badge com o nome do grupo) e botão **Override locally** para sobrescrever pontualmente um registro herdado sem alterar o grupo.
- Integração na visualização em árvore de domínios ([024](024-navegacao-arvore-paginacao-e-busca-global.md)).

### Servidor MCP (`012`) e CLI (`016`)

- **MCP:** `list_record_groups`, `get_record_group`, `create_record_group`, `update_record_group`, `delete_record_group`, `list_group_records`, `apply_group_changes` (com `dry_run`), `attach_record_group`, `detach_record_group`, `get_group_history`, `restore_group`.
- **CLI:** `udns-server group list|show|create|delete|attach|detach`.

## Dados

Ver [004-dados-e-retencao.md](004-dados-e-retencao.md):

- Grupos de registros (`KindRecordGroup` e `KindGroupRRset`) e lista `record_groups` em zonas/views: dados vitais, sincronizados via P2P.
- Histórico de alterações de grupos de registros: 90 dias padrão (`retention.history`).

## Critérios de aceite

- [ ] Criar o grupo `std-site-01` com `www` (`A`), `@` (`MX`), `blog` (`CNAME`) e `TXT` usando `{{zone}}`, vinculá-lo a 200 zonas e editar o IP de `www` no grupo propaga o novo IP para todas as 200 zonas dentro da meta de propagação e em todos os nós do cluster P2P.
- [ ] Um registro explícito na zona (ex.: `www A 203.0.113.99`) sobrescreve o do grupo (`merge: false`) sem duplicação; removê-lo faz o registro do grupo voltar imediatamente.
- [ ] Dois grupos vinculados com `@ TXT` marcado como `merge: true` combinam e deduplicam os valores na zona resultante; um RRset explícito na zona com `override_groups: true` substitui integralmente o resultado mesclado.
- [ ] Com dois grupos vinculados na ordem `[g1, g2]`, um `(owner, type)` com `merge: false` definido em ambos usa o de `g1`; inverter a ordem para `[g2, g1]` passa a servir `g2`.
- [ ] Zonas vinculadas com DNSSEC ativo re-assinam automaticamente com assinaturas válidas aprovadas por validador independente após edição no grupo.
- [ ] Um conflito de CNAME em uma zona dependente gera aviso apenas naquela zona sem impedir a edição do grupo nem vazar o nome da zona para usuários sem acesso a ela (`D-0067`).
- [ ] `detach` com `materialize: true` preserva todas as respostas DNS da zona sem janela de indisponibilidade.

## Fora de escopo

- Aninhamento recursivo de grupo dentro de grupo (composição é feita na lista ordenada da zona/view).
- Grupos aplicados a zonas `secondary` ou `catalog`.

## Decisões relacionadas

D-0008, D-0017, D-0034, D-0054, D-0057, D-0062, D-0067, D-0068, D-0069
