# D-0067 — Endurecimento de segurança, escopo de credenciais e isolamento multi-tenant

Status: aceita
Data: 2026-12-26

## Contexto

Durante as Rodadas 1 e 2 de auditoria de segurança e bugs (`RODADA-20261225-2145` e `RODADA-20261226-0859`), foram identificadas sete fronteiras de autorização, isolamento entre zonas/contas e exposição de protocolo em que a especificação original deixava margem para exfiltração cross-zone, oráculos de existência/destino, contornos de limites de memória ou bypass de autenticação. As correções foram aplicadas autonomamente como propostas reversíveis (`DEC-P01`, `DEC-P02`, `DEC-P03`, `DEC-P09`, `DEC-P10`, `DEC-P11` e `DEC-P12`, registradas em `tasks/PENDENCIAS.md` `P-11`/`P-12`) e aprovadas integralmente pelo usuário em 2026-12-26.

## Decisão

Ficam adotadas em definitivo as seguintes regras de segurança, escopo e isolamento multi-tenant:

1. **Alvos de `alias_of` e `template` (`DEC-P01`, tarefa `026`):** `PUT /api/v1/zones/{zone}/options` exige permissão `auth.ReadRecords` na zona alvo e em todos os saltos transitivos da cadeia `alias_of`/`template`, avaliada antes de revelar existência, estado ou ciclo (respondendo `404 not_found` quando qualquer salto está fora do alcance ou não existe). Alvos diretos devem ser zonas `primary` ativas (`disabled: false`, retornando `422` caso contrário) e deixam de materializar dependentes se passarem a `disabled`, forem excluídos ou mudarem de `kind`.
2. **Escopo estrito de chaves TSIG em transferências e `NOTIFY` (`DEC-P02`, tarefa `027`):** `PUT /api/v1/zones/{zone}/transfer` exige que toda `tsig_key_name` referenciada já exista como chave não-`acme_only` da própria zona (ou herdada de `owner_catalog` existente em membros `secondary`), sem consultar chaves de outras zonas; `POST /api/v1/zones` recusa referências TSIG (exigindo criar a zona e a chave antes de configurar transferências). Em runtime, chaves revogadas/expiradas ou fora de escopo falham fechado sem oráculo cross-zone.
3. **Verificação TSIG local obrigatória em `UpdateForwarding` sem `allow_cidrs` (`DEC-P03`, tarefa `028`):** em zonas `secondary` com `update_forwarding.enabled: true`, quando `allow_cidrs` estiver vazio exige-se verificação local bem-sucedida da chave TSIG (sem *passthrough* de chaves desconhecidas); *passthrough* fim-a-fim de chaves externas só é permitido quando `allow_cidrs` autoriza o cliente e a chave não existe localmente. Chaves locais expiradas, sem privada ou revogadas nunca entram em *passthrough*, e toda chave verificada localmente respeita escopo completo (`zone`, conta ativa `>= Editor`, `acme_only`/`acme_name` e `rules` sobre `Prerequisites` e `Updates`).
4. **Orçamento de corpos em voo por conta (`DEC-P09`, tarefa `061`):** o sub-limite de `4 MiB` simultâneos de corpos de requisição (`a.bodies` na API HTTP e `s.bodies` no MCP) é contabilizado **por conta** (`accountKey`), impedindo multiplicação de orçamento via múltiplos tokens ou sessões da mesma conta; o limite de taxa (`a.rate`/`s.rate`, `20 req/s`) permanece por credencial conforme `specs/009-api-http.md`.
5. **Isolamento público e `unique_id` aleatório em Catalog Producer (`DEC-P10`, tarefa `065`):** zonas `ZoneKindCatalog` ficam fora do índice público `snap.Zones` (índice dedicado `CatalogZone`) e respondem consultas regulares **exclusivamente** a `SOA` no ápice para origens/chaves/transportes autorizados por `allow_transfer` (`REFUSED` no restante, sem vazar membros, grupos ou `coo`). Novos membros criados sem `unique_id` explícito recebem identificador aleatório de 64 bits gerado com `crypto/rand` (`RFC 9432 §4.1`), preservando estáveis os IDs já persistidos.
6. **Não-bloqueio e isolamento de findings em `template`/`alias_of` (`DEC-P11`, tarefa `062`):** em edições diretas na zona pai (`template`/`alias_of`), problemas em zonas dependentes são degradados a avisos (`D-0017`) para impedir bloqueio cross-zone (mantendo validação estrita em edições diretas da zona filha e em `PUT /options`), e findings cross-zone (`otherZone`) são filtrados/sanitizados na API e no MCP para nunca vazar FQDNs de outras zonas.
7. **Skip silencioso sem oráculo em `sync_ptr: true` (`DEC-P12`, tarefa `069`):** em `PUT /rrsets`, `POST /batches` e MCP `apply_changes`, zonas reversas fora do alcance da credencial (`auth.ErrNotFound`) são ignoradas silenciosamente (`store.ErrSkipPTR` → `200 OK` sem alterar PTR, indistinguível de zona não hospedada), a autorização roda antes de ler o PTR existente na remoção (mantendo `403` para `Viewer` visível ou token `acme_only`) e zonas reversas `disabled` são ignoradas.

## Motivo

Fecha integralmente oráculos cross-tenant, exfiltração via encadeamento de zonas, enumeração pública de catálogos, bypass não autenticado de `require_tsig` e amplificação de RAM por conta única, mantendo 100% de compatibilidade com versões vizinhas (`D-0034`) e com os princípios de isolamento de `specs/009-api-http.md` e `specs/010-contas-e-acesso.md`.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Exigir `auth.ManageServer` global em vez de `auth.ReadRecords` para `alias_of`/`template`: quebraria legitimamente tokens administradores com acesso às duas zonas envolvidas.
- Permitir referências a chaves TSIG em `POST /zones` ou entre zonas distintas: introduz uso cross-zone de segredos e oráculo de existência de chaves.
- Permitir *passthrough* de TSIG desconhecido em `UpdateForwarding` com `allow_cidrs: []`: permite bypass não autenticado de `require_tsig: true` via bloco TSIG forjado.
- Manter `a.bodies`/`s.bodies` chaveado por credencial individual: permite a uma única conta `viewer` multiplicar a cota de `4 MiB` abrindo múltiplos tokens/sessões.
- Servir `ZoneKindCatalog` em consultas DNS públicas ou derivar `unique_id` de SHA-256 determinístico sem sal: expõe a lista de zonas hospedadas e permite enumeração/adivinhação de membros.
- Rejeitar (`422`) edições na zona modelo por conflito em zona filha dependente ou devolver FQDNs de outras zonas em `findings`: permite DoS cross-zone (inclusive bloqueando ACME) e vaza nomes de zonas terceiras.
- Retornar `404` em `sync_ptr: true` quando a zona reversa existe fora do escopo do chamador (comportamento legado da tarefa `021`): cria oráculo cross-tenant de existência de zonas reversas e destinos PTR.

## Consequências

- As regras já estão refletidas em `specs/009-api-http.md`, `specs/010-contas-e-acesso.md`, `specs/012-mcp.md`, `specs/013-acme-e-dns-update.md`, `specs/019-transferencias-secundarias-e-catalogo.md`, `openapi.yaml` e na documentação em `docs/`.
- Todas as 7 regras são retrocompatíveis no protocolo de sincronização (`D-0034`) e cobertas por testes de regressão nas tarefas `026`, `027`, `028`, `061`, `062`, `065` e `069`.
- Encerra a parte de segurança/multi-tenancy de `P-11` e `P-12` em `tasks/PENDENCIAS.md`.
