---
id: "202"
status: em-andamento
responsavel: agy/api-202-v2
reservada-em: 2026-12-18
papel: api
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["198", "199", "200"]
arquivos:
  - openapi.yaml
  - internal/api/
  - web/src/api/contract.ts
  - web/src/
  - test/roles/matrix.go
  - docs/api.md
  - docs/views.md
  - docs/dot-doh.md
  - docs/README.md
---

# API HTTP de Views (F6), endpoint DoH RFC 8484 `/dns-query` (F7), matriz de papéis e documentação

## Contexto

Onda 2 das fases paralelas **F6 — Views (`0.2.0`)** e **F7 — DoT/DoH (`0.3.0`)**, conforme `specs/017-views-e-geoip.md`, `specs/018-dot-e-doh.md` e os contratos registrados em `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md`.
A tarefa 198 (`1ae2362`) já disponibilizou `internal/geoip` (`Status`) e `internal/store` (`ViewData`, `ViewInfo`, `ListViews`, `ViewInfo`, `HasCountryViews`, `ZoneViewKey`, `RRsetViewKey`, `ValidViewName`, `EncodeViewData`, `ParseViewData`).
A tarefa 200 (`fc17085`) já disponibilizou `(*server.Responder).RespondDoH(ctx, source, port, query) (reply []byte, limited bool, ok bool)`.

## O que fazer

1. **Contrato OpenAPI (`openapi.yaml`, `internal/api/openapi.json`, `web/src/api/contract.ts`):**
   - Adicionar ao `openapi.yaml` (seguindo rigorosamente o estilo e regras de `contractcheck`):
     - `GET /zones/{zone}/views` (`listViews`, papéis `viewer`/`editor`/`administrator` da zona; `acme_only` recusado com `403`): retorna `{items: View[]}` ordenado por `(priority ASC, name ASC)`.
     - `POST /zones/{zone}/views` (`createView`, papéis `editor`/`administrator`; `acme_only` recusado com `403`): cria view nomeada (`{name, priority, networks, countries}`) -> `201 Created` com `ETag` e objeto `View`.
     - `GET /zones/{zone}/views/{view}` (`getView`, papéis `viewer`/`editor`/`administrator`): retorna objeto `View` com `ETag`.
     - `PUT /zones/{zone}/views/{view}` (`putView`, papéis `editor`/`administrator`, `If-Match` obrigatório): atualiza `{priority, networks, countries}` -> `200 OK` com novo `ETag` e objeto `View`.
     - `DELETE /zones/{zone}/views/{view}` (`deleteView`, papéis `editor`/`administrator`, `If-Match` obrigatório): exclui a view nomeada -> `204 No Content`.
     - Schema `View`: `{name, priority, networks, countries, sets, inactive, version}` (com `networks` e `countries` arrays de strings, nunca null — use `[]` quando vazio, e `priority` integer `1..10000`).
     - Parâmetro query opcional `view` (string, `ValidViewName`, omitido = view padrão) em:
       - `GET /zones/{zone}/rrsets` (`listRRsets`)
       - `GET /zones/{zone}/rrsets/{name}/{type}` (`getRRset`)
       - `PUT /zones/{zone}/rrsets/{name}/{type}` (`putRRset`)
       - `DELETE /zones/{zone}/rrsets/{name}/{type}` (`deleteRRset`)
       - `POST /zones/{zone}/changes` (`applyChanges`)
       - (Se `view` for informado e inválido -> `422 invalid_input`; se a view não existir -> `404 not_found`; para `acme_only` com `?view=` especificado -> `403 forbidden`, pois ACME DNS-01 atua somente na view padrão!)
     - Em `Status` (`GET /status`):
       - Adicionar campo `geoip` (objeto `{configured: bool, loaded: bool, updated_at: string|null}` — sempre presente em `GET /status`!).
       - Adicionar código de aviso `"geoip_unavailable"` ao enum de avisos (`StatusWarning`) emitido quando `store.HasCountryViews() == true` e `!geoip.Loaded` (`specs/017:26`, `D-0053`).
   - Executar `make contract-write` para atualizar `internal/api/openapi.json` e `go test ./web -run Contract -update-contract` para regenerar `web/src/api/contract.ts`.
   - **Atenção aos testes web existentes:** se adicionar `geoip` a `Status` ou `"geoip_unavailable"` a `StatusWarning` causar erro de tipo em mocks/switch em `web/src/` (ex.: `web/src/sim/` ou testes), faça apenas o ajuste mínimo de compatibilidade para `web-types`/`web-test`/`web-build` continuarem 100% verdes (a interface completa de Views virá na tarefa 203 `web` da Onda 3!).

2. **Handlers HTTP de Views e GeoIP em `internal/api/`:**
   - Implementar `views.go` (`listViews`, `createView`, `getView`, `putView`, `deleteView`), validando nome (`store.ValidViewName`), `priority` (`1..10000`), `networks` (CIDRs), `countries` (ISO alpha-2), limite de 32 views (`422` / `409` coerente com o contrato), `If-Match` (`412 conflict`), `409 already_exists` ao criar view duplicada, e audit log (`view.create`, `view.update`, `view.delete`).
   - Atualizar `rrsets.go` e `zones.go` para suportar `?view=<name>` em `listRRsets`, `getRRset`, `putRRset`, `deleteRRset` e `applyChanges`:
     - Em `listRRsets` com `?view=v`: listar os conjuntos **da view nomeada** (overrides da view `v`), retornando `404` se a view `v` não existir! (Conferir também se é útil manter `inherit`/somente overrides — conforme `specs/017:23`, "Uma view contém só os conjuntos que mudam; o resto vem da padrão", logo `?view=v` lista/edita/exclui apenas os overrides da view `v`, e tentar colocar `SOA` ou tipos DNSSEC na view retorna `422 invalid_input`!).
     - Em `putRRset`/`deleteRRset`/`applyChanges` com `?view=v`: usar `store.RRsetViewKey(zone, v, name, t)` e validar se a view existe (`404 not_found` se não existir) e recusar `SOA`/`DNSKEY`/`RRSIG`/`NSEC`/`NSEC3`/`NSEC3PARAM` com `422 invalid_input`.
     - Garantir que `acme_only` não acessa `/views` nem `?view=<name>` (`403 forbidden`).
   - Adicionar `GeoIPProvider` opcional em `api.Options` (`Status() geoip.Status`), preencher `status.geoip` em `GET /status` e emitir o aviso `geoip_unavailable` (para administradores, como os demais avisos de `/status`) quando `store.HasCountryViews()` e `!geoip.Loaded`.
   - Atualizar `internal/api/matrix_test.go` e `test/roles/matrix.go` cobrindo TODAS as novas operações (`/zones/{zone}/views`, `/zones/{zone}/views/{view}`) para todos os 12 atores!

3. **Endpoint DoH RFC 8484 `/dns-query` em `internal/api/` (`internal/api/doh.go`, `internal/api/doh_test.go`):**
   - Definir interface `DoHResponder` em `internal/api/`:
     ```go
     type DoHResponder interface {
         RespondDoH(ctx context.Context, source netip.Addr, port uint16, query []byte) (reply []byte, limited bool, ok bool)
     }
     ```
     (assinatura idêntica a `(*server.Responder).RespondDoH`!).
   - Adicionar em `api.Options`: `DoH DoHResponder` (quando `nil`, `/dns-query` não é atendido / retorna 404 normalmente).
   - Montar `/dns-query` (somente exatamente `/dns-query`, fora de `/api/v1`, SEM autenticação e SEM logar em `access_log` nem contar como rota da API — as consultas DoH são registradas em `query.log` e métricas DNS com transporte `"doh"` pelo `Responder`!):
     - **Segurança de transporte (`specs/018:20`, `specs/003`):**
       - Seguir os modos HTTP do servidor: recusar HTTP plano quando NÃO for loopback (`127.0.0.0/8`, `::1`) e NÃO vier atrás de proxy confiável (`http.trusted_proxies`) com `X-Forwarded-Proto: https` (retornando `403 Forbidden` em texto simples ou JSON — sem nunca servir DoH em HTTP plano aberto!).
       - Atrás de proxy confiável (`http.trusted_proxies`), extrair o IP real do cliente (`client.ip`, mesma lógica `clientOf` já usada na API!) e passá-lo como `source` para `RespondDoH` — assim views por IP/país e rate-limit usam o IP real do cliente (`specs/018:21-22`)! Sem proxy confiável, ignorar cabeçalhos `X-Forwarded-*` forjados e usar `RemoteAddr`!
     - **RFC 8484 estrito (`GET` e `POST`):**
       - `GET /dns-query?dns=<base64url-sem-padding>`: exigir query param `dns` único, decodificar com `base64.RawURLEncoding.DecodeString` (recusando padding `=` ou caracteres inválidos com `400 Bad Request`), limite de tamanho até `dns.MaxMessageLen` (`65535` bytes; se exceder -> `413 Payload Too Large` ou `414 URI Too Long`).
       - `POST /dns-query`: exigir `Content-Type` com media type `application/dns-message` (via `mime.ParseMediaType`; ausente/outro -> `415 Unsupported Media Type`), ler corpo limitado a `dns.MaxMessageLen` (`65535` bytes + 1 para detectar excesso -> `413 Payload Too Large`), rejeitar corpo vazio (`400 Bad Request`).
       - Outros métodos HTTP (`PUT`, `DELETE`, `PATCH`, `HEAD`? Nota: `HEAD` pode ser `405` com `Allow: GET, POST` conforme RFC 8484 §4.1 que define apenas `GET` e `POST`): responder `405 Method Not Allowed` com `Allow: GET, POST`.
       - Cabeçalho `Accept`: se presente e não aceitar `application/dns-message` nem `*/*` nem `application/*`, responder `406 Not Acceptable` (se ausente, aceitar normalmente).
       - Chamar `DoH.RespondDoH(ctx, clientIP, clientPort, wireQuery)`:
         - Se `limited == true`: responder `429 Too Many Requests`.
         - Se `!ok` (mensagem malformada silenciosa < 12 B ou `QR=1`): responder `400 Bad Request`.
         - Se `ok`: responder `200 OK`, `Content-Type: application/dns-message`, `Content-Length`, e `Cache-Control: max-age=<minTTL>` (ou `no-cache` se não houver registros com TTL ou erro; extrair ou usar `Cache-Control: max-age=0` / `no-store`? Melhor: RFC 8484 §5.1 recomenda `Cache-Control` baseado no menor TTL da resposta ou `no-cache` quando 0/erro — calcular o menor TTL usando `internal/dns` sem biblioteca externa `D-0024` ou `max-age=0` quando sem registros!).
     - Garantir limites defensivos (timeout de requisição, corpo máximo 64 KiB, `X-Content-Type-Options: nosniff`, sem cookie/CORS inseguro).
   - **Nota sobre `test/roles/matrix.go`:** `/dns-query` não está no `openapi.yaml` da API administrativa (é protocolo DNS RFC 8484), então não quebra `contractcheck`, mas escreva testes completos em `internal/api/doh_test.go` cobrindo `GET`, `POST`, base64url inválido, `415`, `413`, `405`, `406`, `429`, `400`, `403` em HTTP plano fora de loopback, `X-Forwarded-For` confiável vs forjado, `REFUSED`, DNSSEC e propagação de IP para views!

4. **Documentação em inglês (`docs/views.md`, `docs/dot-doh.md`, `docs/api.md`, `docs/README.md`):**
   - Criar `docs/views.md`: explicando views por IP e por país, prioridade e desempate, herança da view padrão, limite de IP do resolvedor vs usuário final (`specs/017:24-25`), base MMDB local e recarga automática/`SIGHUP`, cada servidor usando sua própria base (`specs/017:28`), assinatura DNSSEC compartilhada com a mesma chave/DS e aviso `geoip_unavailable`.
   - Criar `docs/dot-doh.md`: explicando DoT (RFC 7858, porta 853 / 2853 no contêiner, TLS 1.2+, ALPN `dot`, sempre direto sem proxy reverso, rotação de certificado sem derrubar conexões) e DoH (RFC 8484, `/dns-query` `GET` e `POST`, modos HTTP/HTTPS e atrás de Traefik com `http.trusted_proxies` propagando IP para views e rate-limit), exemplos práticos com `kdig`/`doggo`/`curl` e registro de transporte `"dot"`/`"doh"` em logs e métricas.
   - Atualizar `docs/api.md` (rotas de views, `?view=`, `status.geoip`, `geoip_unavailable`) e `docs/README.md` (links para `views.md` e `dot-doh.md`).

## Critérios de aceite

- [ ] `openapi.yaml`, `internal/api/openapi.json` e `web/src/api/contract.ts` sincronizados (`make contract` e `web-types`/`web-test` verdes).
- [ ] Todas as 5 rotas de views + `?view=` em rrsets/changes + `status.geoip` + `geoip_unavailable` implementadas e cobertas em `internal/api/matrix_test.go` e `test/roles/matrix.go`.
- [ ] Endpoint DoH RFC 8484 `/dns-query` (`GET` e `POST`) implementado com validação estrita, proteção contra HTTP plano e propagação de IP confiável para views e rate-limit.
- [ ] `docs/views.md`, `docs/dot-doh.md`, `docs/api.md` e `docs/README.md` completos em inglês.
- [ ] Cobertura `internal/api >= 90%` em Linux `-race`, `make check` aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.

## Achados da revisão independente da 1ª tentativa (`f606efb`, revertida) — obrigatórios na v2

A base da 1ª tentativa (`f606efb`) passou em `contractcheck`, `web-test`, `9/9` mutações e cobertura `96,1%`. Reaproveite via `git cherry-pick -n f606efb` e corrija TODOS os 4 achados abaixo com testes dedicados:

1. **[Alta] `readViewInput` aceita strings vazias `""` dentro de `networks` e `countries`, violando o contrato OpenAPI (`internal/api/views.go:113-170`):**
   - `optionalTexts` usava `""` como sentinela para itens não-string, e `readViewInput` fazia `if s == "" { continue }`, ignorando silenciosamente `networks: ["", "192.0.2.0/24"]` e `countries: ["", "BR"]` (respondendo `201` em violação ao padrão regex de `openapi.yaml`!) e retornando `index: null` para `networks: [""]`.
   - **Correção:** diferenciar claramente "item não é string" (já registrado como finding por `optionalTexts`) de "string vazia `""`" (ex.: retornar `[]optionalText{{value string, ok bool}}` ou `[]*string` onde `nil` significa não-string), de modo que `""` seja validado como CIDR/país inválido com `422 invalid_request` apontando `field: "networks"/"countries"` e `index: i`.
   - Adicionar testes em `internal/api/views_test.go` cobrindo `networks: ["", "192.0.2.0/24"]`, `countries: ["", "BR"]` e `networks: [""]` (confirmando `422` com `index: 0` e validação pelo `contract.Check`!).
2. **[Média] `GET /api/v1/status` emite `geoip_unavailable` (e vaza caminho de arquivo no disco) para não-administradores (`internal/api/status.go:144-150`):**
   - Emitir o aviso `geoip_unavailable` SOMENTE quando `r.identity.Account.Administrator` for verdadeiro (e não incluir o caminho literal do arquivo `.mmdb` do erro do sistema de arquivos no `detail` — manter `detail` descritivo e seguro sem expor paths locais do servidor, coerente com `specs/001`).
   - Adicionar teste em `internal/api/views_test.go` provando que `viewer` e `editor` em `GET /status` NÃO recebem `geoip_unavailable` (nem vazamento do path `.mmdb`), enquanto `administrator` recebe `geoip_unavailable` quando `HasCountryViews() && !gs.Loaded`.
3. **[Média] Exemplo `curl` de `GET /dns-query` em `docs/dot-doh.md:105` tem wire-format DNS inválido (`FORMERR`):**
   - Substituir `'https://ns1.example.net/dns-query?dns=AAABAAABAAAAAAAABXd3dwtleGFtcGxlA2NvbQAAAQAB'` pelo base64url válido de `www.example.com A` (`AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB`), e adicionar verificação em teste de que o exemplo de `docs/dot-doh.md` decodifica em consulta DNS válida (`NOERROR`/`REFUSED`, nunca `FORMERR`)!
4. **[Baixa] Edge cases de parsing HTTP em `/dns-query` (`internal/api/doh.go`):**
   - Em `acceptsDNSMessage` (`doh.go:180-183`): rejeitar `q` inválido segundo RFC 9110 §12.4.2 (`math.IsNaN(q) || math.IsInf(q, 0) || q < 0 || q > 1` -> ignorar/rejeitar a mídia; se nenhuma mídia compatível restar -> `406 Not Acceptable`).
   - Em `readDoHGet` (`doh.go:113`): também rejeitar corpo em `GET` quando `h.ContentLength < 0` com `Transfer-Encoding` presente (ex.: ler 1 byte de `h.Body` quando `h.ContentLength != 0` e rejeitar se `n > 0` com `400`).
   - Em `writeDoHError` (`doh.go:101-110`): quando o erro ocorrer antes de drenar o corpo (ex.: `403`, `405`, `406`, `413`, `415`), definir `w.Header().Set("Connection", "close")` como faz `API.write` em `router.go`.
   - Adicionar testes unitários em `internal/api/doh_test.go` cobrindo `Accept: application/dns-message; q=NaN`, `q=Inf`, `q=2`, `GET` com corpo chunked e cabeçalho `Connection: close` em `413`/`415`.
