# 009 — API HTTP

Status: aprovada
Depende de: 007, 010

## Contexto

A API é o único caminho de administração: a interface web e o MCP usam as mesmas regras e permissões.

## Requisitos

- RF-01: cobrir todas as operações de zonas, registros, histórico, DNSSEC, contas, tokens, servidores e logs.
- RF-02: aplicar a permissão da conta em toda rota.
- RF-03: recusar edição baseada em versão antiga.
- RF-04: publicar o contrato em OpenAPI 3.1.
- RNF-01: 99% das leituras em até 100 ms e das gravações em até 300 ms, na escala de referência.

## Comportamento

- Base `/api/v1`, JSON em UTF-8, textos em inglês.
- Autenticação por sessão web (cookie) ou por token (`Authorization: Bearer`).
- Toda leitura de item devolve a versão em `ETag`; toda alteração exige `If-Match`. Sem ele, 428; com versão
  antiga, 412 e o valor atual.
- Uma zona que a conta não pode ver responde 404, e não 403, para não revelar que existe.
- Listas são paginadas por cursor, com 100 itens por padrão e 1000 no máximo; a partir da F22 ([024](024-navegacao-arvore-paginacao-e-busca-global.md), `D-0073`), zonas, registros e grupos também suportam paginação numerada (`page`/`per_page` com `total_count`/`total_pages`) e listagem completa (`per_page=all` / `limit=all`, limitada por `api.max_all_items`).
- Erros seguem a RFC 9457 (`application/problem+json`), com código estável para programas.
- Corpo de até 1 MB (`32 KB` em `POST /session`, `PUT /me/password` e `POST /tokens`; `128 KB` em
  `POST /tools/tlsa-from-pem`). O orçamento compartilhado de memória de corpos em trânsito (`16 MB` autenticados,
  `4 MB` anônimos) é cobrado incrementalmente conforme os bytes chegam, sem pré-reserva de `Content-Length`, com
  sub-limite por conta (`4 MB`) e por origem anônima (`64 KB`), e prazo de leitura reduzido (`5 s`) em
  `POST /session`.
- Limite de 20 requisições por segundo e 20 requisições simultâneas por token, sessão ou origem anônima (com a vaga retida durante toda a escrita da resposta e gravação de debug).
- Cada ouvinte HTTP/HTTPS aceita até `256` conexões globais e `64` por prefixo (`/32` IPv4 ou `/56` IPv6), exceto proxies confiáveis. Em saturação global (`256`), uma nova conexão evicta a conexão ociosa mais antiga ou — quando todas estão ativas (`busy > 0`) — preempta de forma justa a conexão ativa mais antiga do peer não confiável com maior contagem estritamente maior que `1` e maior que a contagem da origem entrante (proxies confiáveis nunca são preemptados enquanto ativos). Acima de 50% de ocupação (`> 128` conexões), o prazo de escrita de respostas reduz adaptativamente de `60 s` para `5 s` em todos os handlers montados (API, interface web, MCP e erros).

## Interfaces e contratos

| Rota | Função | Papel mínimo |
|---|---|---|
| `POST /session`, `DELETE /session` | entrar e sair | — |
| `GET /me`, `PUT /me/password` | conta atual e troca de senha | qualquer |
| `GET /status` | estado do servidor e avisos; não renova a sessão | qualquer |
| `GET /zones` | zonas visíveis à conta | leitor |
| `POST /zones`, `DELETE /zones/{zone}` | criar e excluir zona | administrador |
| `GET /zones/{zone}` | dados e estado da zona | leitor |
| `GET /zones/{zone}/rrsets` | registros, com filtro por nome e tipo | leitor |
| `GET /zones/{zone}/rrsets/{name}/{type}` | um conjunto | leitor |
| `PUT /zones/{zone}/rrsets/{name}/{type}` | criar ou substituir um conjunto | editor |
| `DELETE /zones/{zone}/rrsets/{name}/{type}` | excluir um conjunto | editor |
| `POST /zones/{zone}/batches` | várias alterações em um lote | editor |
| `GET /zones/{zone}/history` | histórico | leitor |
| `POST /zones/{zone}/restore` | restaurar conjunto, lote ou instante | editor |
| `GET /zones/{zone}/dnssec` | estado e DS | leitor |
| `POST /zones/{zone}/dnssec/{action}` | ativar, confirmar DS, trocar, cancelar, desativar, escolher NSEC ou NSEC3 | administrador |
| `PUT /zones/{zone}/query-log` | ligar ou desligar o registro de consultas | administrador |
| `GET /query-log`, `PUT /query-log`, `GET /query-log/entries` | registro de consultas do servidor inteiro e leitura dele | administrador |
| `/zones/{zone}/tsig-keys` | chaves TSIG da zona | editor |
| `/tokens` | tokens da própria conta | qualquer |
| `/users`, `/users/{user}/permissions` | contas e permissões | administrador |
| `/servers` | estado do grupo e retirada de servidor | administrador |
| `/debug` | modo debug | administrador |
| `/audit`, `/access-log` | auditoria e registros de acesso | administrador |

`GET /api/v1/openapi.json` devolve o contrato. O arquivo `openapi.yaml`, na raiz do repositório, é
a referência exata de campos; esta tabela define o alcance.

Exemplo de conjunto de registros:

```json
{
  "name": "www",
  "type": "A",
  "ttl": 300,
  "records": ["192.0.2.1", "192.0.2.2"],
  "active": true
}
```

`active: false` indica um conjunto preterido pela regra de incompatibilidade ([008](008-sincronizacao.md)).

Na F6 ([017](017-views-e-geoip.md) e `D-0053`), o contrato `openapi.yaml` acrescenta as rotas de views (`/zones/{zone}/views`, `/zones/{zone}/views/{view}`), o parâmetro opcional `?view=` em conjuntos e lotes (`/batches`) e o bloco `geoip` / aviso `geoip_unavailable` em `GET /status`. Na F7 ([018](018-dot-e-doh.md)), o endpoint DoH RFC 8484 atende em `/dns-query` fora de `/api/v1`. Nas fases F8–F11 (`D-0054`–`D-0057`), o contrato incorpora: todos os tipos de registro de RFCs ativas e `TYPEnnn` (F8); exportação NDJSON/CSV de query logs em `/query-log/export` (F9); importação/exportação universal (`/zones/{zone}/import`, `/zones/{zone}/export`), clonagem (`/zones/{zone}/clone`), helper PEM→TLSA (`/tools/tlsa-from-pem`), `disabled`, `comment`, `expires_at`, `auto_hints` e `sync_ptr` (F10); políticas granulares em TSIG/tokens, DDNS HTTP (`request-ip`), Weighted RR, Auto-PTR dinâmico, Zone Alias e Templates (F11). Em `PUT /zones/{zone}/options`, definir `alias_of` ou `template` exige permissão de leitura (`ReadRecords`) sobre a zona alvo e sobre todos os saltos transitivos de sua cadeia `alias_of`/`template`, verificada antes da existência, do estado ou de ciclos de cada salto (respondendo `404 not_found` quando qualquer zona da cadeia está fora do alcance da credencial ou o alvo direto não existe, sem oráculo de existência ou ciclo), aceita exclusivamente zonas alvo diretas `primary` ativas (`disabled: false`) e deixa imediatamente de materializar a referência caso o alvo passe posteriormente a `disabled: true`, seja excluído ou mude de `kind`. Em `sync_ptr: true` (em `PUT /zones/{zone}/rrsets/{name}/{type}`, `POST /zones/{zone}/batches` e MCP `apply_changes`), somente zonas reversas `primary` ativas (`disabled: false`, sem `alias_of`) são consideradas: zonas reversas fora do alcance da conta ou token são ignoradas silenciosamente, sem leitura nem alteração (resposta idêntica à de zona reversa não hospedada, sem oráculo de existência ou destino PTR), enquanto credenciais que já veem a zona reversa sem permissão de edição (`Viewer` ou token `acme_only`) recebem `403` antes de inspecionar o registro PTR existente. Nas fases F12–F16 (`D-0059`–`D-0063`), acrescentam-se: escolha de algoritmo DNSSEC (`8`, `10`, `13`, `14`, `15`, `16`), tamanho RSA, DS SHA-256/SHA-384 e estado de *Algorithm Rollover* nas rotas `/zones/{zone}/dnssec` (F12); flags opt-in `ecs_enabled` e `private` em zonas/views (F13); tipo de zona (`kind`: `primary`, `secondary`, `catalog`, `secondary_catalog`), configuração de transferências (`allow_transfer`, `also_notify`, `primaries`, `allow_notify`, `zonemd_validation`, `update_forwarding`, `group_profiles`) e rotas `/zones/{zone}/transfer-status`, `/zones/{zone}/resync`, `/zones/{zone}/notify` e `/zones/{zone}/catalog-members` (F15, [019](019-transferencias-secundarias-e-catalogo.md)); e sobrescritas opcionais por zona `confine_to_zone` (booleano) e `report_channel` (nome de domínio RFC 9567), além de limites `[min, max]` de timers SOA (`refresh`/`retry`/`expire`) em zonas Secondary (F16, `D-0063`). Nas fases F18–F22 (`D-0069`–`D-0073`), acrescentam-se: rotas `/record-groups*` e vínculos `record_groups` (F18, [021](021-grupos-de-registros.md)); permissões granulares por zona/view/grupo e rotas `/tenants*` (F19, [022](022-multi-tenancy-e-views-granulares.md)); gestão unificada de chaves privadas em `/keys*`, importação/exportação DNSSEC/TSIG, TLS gerenciado + CSR e `rotate-master-key` (F20, [020](020-gestao-de-chaves-privadas.md)); regras `$GENERATE` em `/zones/{zone}/generate*` e preview (F21, [023](023-generate-dinamico-direto-e-reverso.md)); e paginação numerada/`all`, `/tree*` e busca global `/search/records` (F22, [024](024-navegacao-arvore-paginacao-e-busca-global.md)). Na fase F23 (`D-0074`, [025](025-certificados-automaticos-e-chaves-pqc.md)), acrescentam-se: rotas de certificados de zona e de registros (`/zones/{zone}/certificate*` e `/zones/{zone}/certificates*`, com `/bundle`, `/files/{file}`, `SHA256SUMS`, `ETag`/`If-None-Match` → `304`, `/config`, `/renew`, `/revoke`, `/upload`, `/history`, `/history/{version}`), cofre de chaves privadas identificadas e versionadas (`/zones/{zone}/keys*`, `/versions`, `/rotate`, `/csr`), inventários globais (`/keys/zone-certificates`, `/keys/zone-certificates/profiles`, `/keys/zone-certificates/accounts/{profile}/roll-key`, `/keys/managed`), opção `auto_certificate` em criação de zona e metadados de registro (`RRsetMeta`) e controles configuráveis de download sem senha por padrão (`keys.*`).

## Dados

Registros de acesso com conta, IP, hora, rota e resultado, sem o corpo da requisição.

## Critérios de aceite

- [ ] Cada rota tem teste para cada papel, inclusive sem permissão.
- [ ] As respostas reais são validadas contra o `openapi.yaml`.
- [ ] Duas edições simultâneas do mesmo conjunto, no mesmo servidor: uma grava, a outra recebe 412.

## Fora de escopo

- GraphQL, webhooks e SDKs.

## Decisões relacionadas

D-0018, D-0021, D-0043, D-0059, D-0060, D-0062, D-0063, D-0067, D-0069, D-0070, D-0071, D-0072, D-0073, D-0074
