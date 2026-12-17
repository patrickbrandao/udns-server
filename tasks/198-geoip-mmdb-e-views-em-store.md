---
id: "198"
status: em-andamento
responsavel: agy/dados-198-v2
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

## Achados da revisão independente da 1ª tentativa (`c6326b5`, revertida) — obrigatórios na v2

`internal/geoip/` foi aprovado sem achados (`95,4%`, `0 allocs/op`) — reaproveite a implementação base via `git cherry-pick -n c6326b5` e corrija TODOS os 4 achados abaixo em `internal/store/` com testes dedicados em `internal/store/views_test.go`:

1. **[Alta] Views órfãs e seus RRsets continuam expostos em `Store.Item`, `Store.Items`, `Store.SetDetails`, `Store.Restore`/`PreviewRestore` e `Store.ZoneAt` após exclusão ou recriação da zona padrão (`View == ""`):**
   - Em `internal/store/apply.go:707-734` (`void`) e/ou nos métodos de leitura/restauração que consultam SQLite (`internal/store/item.go:165-266` `zoneExists`/`listItems`/`eachRRset`, `internal/store/overview.go:335-340` `SetDetails`, `internal/store/restore.go:141-147` `restore`, `internal/store/read.go:727-764` `zoneAt`), garantir que views órfãs (`def == nil || view.created < def.floor`) e seus RRsets NUNCA sejam retornados após exclusão ou recriação da zona padrão (`Item`/`PreviewRestore`/`Restore`/`SetDetails` devem retornar `ErrNotFound`; `Items` deve omitir views órfãs e seus RRsets; `ZoneAt` deve respeitar exclusão/recriação da zona padrão).
   - Nota: avaliar também se `void` para `View == ""` pode limpar `rrset`/`item`/`reserve` órfãos de todas as views da zona (respeitando `floor` em recriações e consistência em `ImportSnapshot`/`ApplyBatches`) em conjunto com o filtro de leitura em SQLite.
2. **[Média] `DNSSECKey.Item(zone Key)` (`internal/store/dnssec.go:177-179`):**
   - Sempre retornar `View: ""` (`Key{Kind: KindDNSSECKey, Zone: zone.Zone, ID: k.ID}`), pois as chaves DNSSEC vivem exclusivamente na zona padrão (`View == ""`) e `SecureZones()`/`SecureZone()` expõem views nomeadas (`View != ""`), fazendo `sz.DNSSEC.Keys[0].Item(sz.Key)` funcionar em `Store.Private`.
3. **[Média] `ChangeDNSSEC` (`internal/store/dnssec.go:487-498`):**
   - Além de `vc.zone`, incluir `s.RememberedTTL(vcKey)` e `servedTTLs(vc.served)` para todas as views nomeadas ativas da zona (não só `View == ""`) ao calcular `ZoneTTL` (`EnableDNSSEC`/`RollDNSSECKey`) e `keyTTL` (`ConfirmDSRemoved`).
4. **[Média] `SetZoneQueryLog` (`internal/store/ops.go:457-497`) e `prepare` (`internal/store/batch.go:272-276`):**
   - Rejeitar `c.Zone.View != ""` em `SetZoneQueryLog` (como `ChangeDNSSEC` em `dnssec.go:441-443`).
   - Em `prepare` (`batch.go:272-276`), também checar `ErrOwnerDeleted` para `KindRRset && View != ""` quando `ZoneKey` da zona padrão for excluída no mesmo lote `Commit`.
5. **[Testes obrigatórios em `internal/store/views_test.go`]:**
   - Cobrir explicitamente os 4 achados acima (exclusão e recriação da zona padrão verificando `Item`, `Items`, `SetDetails`, `PreviewRestore`/`Restore`, `ZoneAt`; `sz.DNSSEC.Keys[0].Item(sz.Key)` em `Store.Private` para view nomeada de `SecureZones`; `RememberedTTL`/TTL reduzido em view refletido em `ChangeDNSSEC`; `SetZoneQueryLog` recusando view nomeada; e lote `Commit` excluindo zona padrão + alterando `RRsetViewKey` retornando `ErrOwnerDeleted`).
