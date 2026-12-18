---
id: "198"
status: em-andamento
responsavel: agy/dados-198-v3
reservada-em: 2026-12-17
papel: dados
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: []
arquivos:
  - internal/geoip/
  - internal/store/
---

# Leitor MMDB puro Go (`internal/geoip/`) e suporte completo a Views em `internal/store/`

## Contexto

Início da **Fase F6 — Views (`0.2.0`)** conforme `specs/017-views-e-geoip.md` e `specs/decisions/0053-decisoes-menores-da-sessao-autonoma.md` ("Contratos da F6 — Views e GeoIP").

## O que fazer

1. **Pacote `internal/geoip/` (leitor MaxMind DB v2 puro Go, zero dependência externa — `D-0024`):**
   - Implementar decodificador completo do formato binário MaxMind DB (MMDB v2) em Go puro:
     - Localizar marcador `\xab\xcd\xefMaxMind.com` no final do arquivo e decodificar seção de metadados (versão major/minor, `node_count`, `record_size` 24/28/32 bits, `ip_version` 4/6, `database_type`, `build_epoch`).
     - Busca na árvore binária para IPv4 e IPv6 (incluindo mapeamento IPv4-in-IPv6 em bases IPv6, com detecção de laços/ponteiros fora dos limites e rejeição segura de arquivos corrompidos/truncados/grandes demais).
     - Extrair código de país ISO 3166-1 alpha-2 em maiúsculas (`country.iso_code`, com fallback para `registered_country.iso_code` quando `country.iso_code` estiver ausente).
     - `Open(path string) (*DB, error)` (abre sem seguir links? Não, operador pode usar symlink para base GeoIP trocada atomicamente como GeoLite2-Country.mmdb! Mas limitar tamanho máximo razoável, ex. 128 MiB, e validar integridade antes de publicar).
     - `(*DB).Country(ip netip.Addr) (string, bool)`: lock-free, **zero alocações no caminho quente** para consultas IPv4 e IPv6!
     - `Watcher`: carrega base inicial (se configurada; se ausente/inválida não impede partida, apenas marca `Loaded: false` + aviso no log — `specs/017:26`), recarrega atomicamente quando o arquivo muda (polling periódico configurável + `Reload()` explícito para `SIGHUP`), preservando a última base válida em caso de arquivo corrompido na troca, e expõe `Status() Status` (`Configured`, `Loaded`, `UpdatedAt`, `Err`) e `Country(ip netip.Addr) (string, bool)`.
   - Escrever gerador de arquivo MMDB v2 válido em `*_test.go` e cobrir: IPv4, IPv6, record sizes 24/28/32, `country.iso_code` + `registered_country.iso_code`, arquivo ausente/corrompido/truncado/ponteiro em loop, recarga ao vivo preservando base antiga sob corrupção, concorrência `-race`, **teste de 0 alocações em `Country(ip)`**, e `FuzzParseMMDB` para garantir resistência a entradas malformadas!

2. **Suporte completo a Views em `internal/store/` (compatível com bancos `0.1.0` sem migração destrutiva — `specs/017:42`):**
   - **Estrutura `ViewData` (JSON em `Value.Data` de `Key{Kind: KindZone, Zone: z, View: v}` onde `v != ""`):**
     - `Priority int` (`1..10000`), `Networks []string` (CIDRs IPv4/IPv6 normalizados canonicamente via `netip.ParsePrefix(s).Masked().String()`, máx. 1000), `Countries []string` (códigos ISO 3166-1 alpha-2 `[A-Z]{2}`, máx. 256, deduplicados/ordenados).
     - Validação: nome de view válido (`[a-z0-9][a-z0-9_-]{0,62}`, nunca `"default"` nem vazio; `ValidViewName(s string) bool`), pelo menos uma rede ou um país, máximo 32 views nomeadas por zona, e a zona padrão (`View == ""`) precisa existir antes de criar uma view nomeada (ou no mesmo lote!).
     - Helpers `ParseViewData`, `EncodeViewData`, `ZoneViewKey(zone dns.Name, view string) Key`, `RRsetViewKey(zone dns.Name, view string, name dns.Name, t dns.Type) Key`.
   - **Mesclagem de zona efetiva (`zones.go`, `edit.go`, `apply.go`, `dnssec.go`):**
     - Uma view nomeada guarda **apenas os conjuntos que mudam** (`specs/017:23`), proibindo sobrescrever `SOA` e tipos DNSSEC (`DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`) na view.
     - Montar a `*dns.Zone` efetiva de cada view nomeada mesclando os conjuntos ativos da view padrão (`View == ""`) com os conjuntos ativos sobrescritos da view (`View == v`): todo `(Name, Type)` presente na view substitui o da padrão (ou acrescenta novo conjunto); o resto vem da padrão!
     - Quando a view padrão muda (edição em `View == ""`), TODAS as views nomeadas daquela zona são reconstruídas/revalidadas e re-assinadas (quando DNSSEC estiver ativo na zona padrão) no mesmo ciclo!
     - Quando uma view nomeada muda (`View == v`), sua zona efetiva é reconstruída, validada (rejeitando novos problemas introduzidos na view!) e assinada usando **a mesma chave `KindDNSSECKey` e plano `KindDNSSEC` da zona padrão (`View == ""`)** (`specs/017:15`)!
     - Quando a zona padrão (`View == ""`) é excluída, garantir que views nomeadas órfãs não sejam servidas (e expor helper / suporte para excluir views nomeadas junto ou automaticamente).
   - **Exposição lock-free para `internal/server/` (`ZoneViews`):**
     - Expor no `Store` (lido do mesmo `s.copies.Load()` atômico, 0 alocações por consulta!):
       - `type ViewRule struct { Name string; Priority int; Networks []netip.Prefix; Countries map[string]struct{}; Zone *dns.Zone }`
       - `func (s *Store) ZoneViews(zone dns.Name) (*dns.Zone, []ViewRule)` (ou `ServedSnapshot` contendo `*dns.Zones` padrão + mapa `zoneLower -> []ViewRule` ordenado por `(Priority ASC, Name ASC)`).
     - Expor `HasCountryViews() bool` (para `GET /api/v1/status` emitir `geoip_unavailable` somente quando existir ao menos uma view ativa com `Countries`!).
     - Expor `ListViews(ctx, zone)` / `ViewInfo` (lista views nomeadas de uma zona com contagem de RRsets sobrescritos, inativos, versão, prioridade, redes e países) mantendo `ListZones(ctx)` listando apenas as zonas padrão (`View == ""`) para não duplicar zonas na API/UI!
   - **Testes em `internal/store/`:**
     - Testar banco existente sem views (simulando upgrade de `0.1.0`) adicionando views sem perda de dados (`specs/017:42`);
     - Testar criação/atualização/exclusão de views, sobrescrita de RRsets, herança da view padrão, atualização da padrão propagando para views, assinatura via `SetSigner` assinando padrão + views com a mesma chave, sincronização (`ExportSnapshot`/`ImportSnapshot` e `ApplyBatches`) e backup/restore preservando views, e manter cobertura de `internal/store >= 90%` e `internal/geoip >= 90%`!

## Critérios de aceite

- [ ] `internal/geoip` lê MMDB v2 (IPv4/IPv6, 24/28/32 bits) com 0 alocações em `Country(ip)`, auto-reload seguro e `FuzzParseMMDB` sem erros.
- [ ] `internal/store` suporta views mescladas sobre a padrão, assinadas via `SetSigner` com a chave da zona padrão, sincronizadas e compatíveis com bancos `0.1.0`.
- [ ] Cobertura `internal/geoip >= 90%` e `internal/store >= 90%` em Linux `-race`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.

## Achados da revisão independente da 2ª tentativa (`4e76741`, revertida) — obrigatórios na v3

A v2 (`4e76741`) fechou integralmente `internal/geoip/` (`95,4%`, `0 allocs/op`, 0 achados) e os achados 2, 3 e 4 da v1, além de ocultar views órfãs em leituras imediatas. Reaproveite a base da v2 via `git cherry-pick -n 4e76741` e corrija TODOS os 2 achados de severidade alta e 1 baixo abaixo em `internal/store/`, com testes dedicados reproduzindo os PoCs em `internal/store/views_test.go`:

1. **[Alta] Views órfãs e seus RRsets ressuscitam após exclusão da zona padrão + `Store.Purge` + nova criação da zona padrão:**
   - **Locais:** `internal/store/apply.go:719-760` (`void`), `internal/store/retention.go:407-485` (`purgeItemTombstones`, `purgeReserves`).
   - **Problema:** Ao excluir `ZoneKey(z)` (`View == ""`), `a.void(ZoneKey(z))` filtra `AND view = ?` (`view = ''`), deixando intactas as linhas das views nomeadas em `item`, seus RRsets em `rrset` e suas reservas. Após 7 dias (`DefaultRetentionSyncMin`), `purgeItemTombstones` remove a tombstone da zona padrão (`view = ''`) em `item`; ao criar a zona padrão novamente (`OpCreate`, `d.floor = 0`), a view antiga passa a satisfazer `v.created >= d.floor` e ressuscita com todos os seus RRsets!
   - **Correção necessária:**
     - Ao aplicar `void` de `ZoneKey(z)` (`View == ""`) com novo `floor` (exclusão/recriação da zona padrão), também anular/limpar os itens, reservas e RRsets de todas as views nomeadas daquela zona cujas criações precedam `floor` (movendo os RRsets removidos para `dropped_rrset` para preservar `ZoneAt` histórico pré-exclusão, e marcando/removendo/avançando `floor` da view na tabela `item` de forma consistente com `ApplyBatches` fora de ordem).
     - Em `retention.go` (`purgeItemTombstones` / `purgeReserves`), garantir que views órfãs e suas reservas/RRsets também sejam limpos e nunca possam ressuscitar após `Purge` + nova criação da zona padrão.
2. **[Alta] RRsets de view órfã ressuscitam na view recriada após convergência P2P (`OpCreate` concorrente) ou `ImportSnapshot`:**
   - **Locais:** `internal/store/apply.go:421-436` (`ownersOf`), `internal/store/apply.go:491-533` (`applyOwner`), `internal/store/apply.go:723-760` (`void`), `internal/store/snapshot.go:1132-1293` (Phase 1/2), `internal/store/snapshot.go:1468-1518` (`voidLocalUnderFloor`).
   - **Problema (PoC 2 e PoC 5):** Em partição (A e B em `T1` com zona `z`; A cria view `br` + `www` em `T2`, deleta `z` em `T3`, recria `z` em `T4`; B cria view `br` com `OpCreate` em `T5 > T4` + `api`):
     - Em A, `a.void(ZoneKey(z))` (`T3`/`T4`) não removeu `www` (`zone_created = T2`) nem avançou o `floor` da view `br`, então aplicar `T5` (`OpCreate`) faz `www` voltar!
     - Em B, ao aplicar `[T2, T3, T4]` depois de `T5`, `a.ownersOf(RRsetViewKey(z, "br", www, A))` consulta apenas o `floor` de `ZoneViewKey(z, "br")` (`0`), ignorando `def.floor` (`T4`), deixando `www` vivo.
     - Em `ImportSnapshot` (A exporta após `T4` e B importa sobre `T5`), `Phase 1`/`Phase 2` e `voidLocalUnderFloor` ignoram `def.floor` para views nomeadas, mantendo `www` ativo em `rrset`!
   - **Correção necessária:**
     - `ownersOf` para qualquer chave com `View != ""` deve combinar `max(viewFloor, defFloor)` (nunca permitir que um RRset ou item de view com `zone_created < defFloor` sobreviva!).
     - `void` em `apply.go` e `voidLocalUnderFloor` em `snapshot.go` quando `k.Kind == KindZone && k.View == ""` devem também aplicar a anulação abaixo de `floor` sobre TODAS as views nomeadas daquela zona (`rrset` -> `dropped_rrset`, `item`, `reserve`) e garantir que `ImportSnapshot` (Phase 1/2) aplique `max(viewFloor, defFloor)` para views nomeadas e seus RRsets, preservando convergência exata (comutativa/idempotente) entre pares independente da ordem de entrega de lotes ou snapshot!
3. **[Baixa] Normalização defensiva em `DNSSECKey.Item` (`internal/store/dnssec.go:178-180`):**
   - Retornar `Zone: zone.Zone.Lower()` em `DNSSECKey.Item(zone Key)`.
4. **[Testes obrigatórios em `internal/store/views_test.go`]:**
   - `TestPurgeAndRecreateDoesNotResurrectOrphanView`: cria zona + view `br` + `www` -> deleta padrão -> avança relógio `8*24h` -> `s.Purge` -> recria zona padrão -> verifica `Item(ZoneViewKey)`, `Item(RRsetViewKey)`, `Items`, `ZoneViews` retornam inexistente/vazio.
   - `TestConcurrentOpCreateViewAfterDefaultDeleteRecreateDoesNotResurrectRRset`: reproduz exatamente o cenário PoC 2 (A e B em `T1`; A faz `T2, T3, T4`; B faz `T5` `OpCreate` view `br` + `api`; trocam lotes em ambas as ordens A->B e B->A) verificando convergência exata em ambos os nós (`www` ausente / `ErrNotFound`, `api` presente, `ZoneViews` idênticos).
   - `TestSnapshotMergeDoesNotResurrectOrphanViewRRset`: reproduz exatamente o cenário PoC 5 (`ExportSnapshot` de A pós-`T4` importado em B sobre `T5`, e também inverso) verificando `www` ausente (`ErrNotFound`) e `api` presente.
   - Verificação de `DNSSECKey.Item(Key{Kind: KindZone, Zone: "EXAMPLE.TEST.", View: "br"})` com `Zone == "example.test."` e `View == ""`.
