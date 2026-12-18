---
id: "201"
status: em-andamento
responsavel: agy/dns-201
reservada-em: 2026-12-18
papel: dns
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["198", "200"]
arquivos:
  - internal/server/
---

# Seleção de views por IP/país no `Responder`, assinatura multi-view no `Signer` e ajustes da revisão 200

## Contexto

Onda 2 das fases paralelas **F6 — Views (`0.2.0`)** e **F7 — DoT/DoH (`0.3.0`)**.
A tarefa 198 (`1ae2362`) entregou `internal/geoip` (`Watcher`/`DB` com `Country(ip) (string, bool)`, `0 allocs/op`) e `internal/store` (`ServedSnapshot`, `ViewRule.Match`, `ZoneViews`, `SetSigner`/`Resign`/`SecureZones` já expondo views nomeadas com a chave DNSSEC da zona padrão).
A tarefa 200 (`fc17085`) entregou DoT RFC 7858 e `RespondDoH`, aprovada com 2 achados médios e 3 polimentos baixos a incorporar aqui em `internal/server/`.

## O que fazer

1. **Seleção de views no `Responder` (`internal/server/respond.go`, `internal/server/logging.go`, `internal/server/views_test.go`):**
   - Definir interfaces opcionais (mantendo compatibilidade 100% com chamadores que passam apenas `Source`):
     - `type ViewSource interface { Source; ServedSnapshot() store.ServedSnapshot }` (ou método opcional via type assertion sobre `ResponderOptions.Source` — `*store.Store` já implementa `ServedSnapshot() store.ServedSnapshot`!).
     - `type GeoIP interface { Country(ip netip.Addr) (string, bool) }` em `ResponderOptions.GeoIP` (quando `nil`, condições por país simplesmente não correspondem a ninguém — `specs/017:26`).
   - No caminho quente de `Responder.Respond` (para `QUERY`, em UDP, TCP, DoT e DoH — `specs/018:21` garante que atrás de proxy confiável DoH passa o IP real do cliente em `q.Source`!):
     - Ler um único snapshot atômico (`snap := vs.ServedSnapshot()` quando `Source` implementa `ViewSource`; senão `Zones()`).
     - Localizar a zona padrão para `m.Question.Name` (`zone := zones.Find(m.Question.Name)`).
     - Se `zone != nil`, consultar `views := snap.Views(zone.Name())`.
     - Se `len(views) > 0`: avaliar as regras em ordem (`Priority ASC, Name ASC`, já garantida por `store.ServedSnapshot`):
       - **Otimização crítica (zero alocações e sem consulta GeoIP desnecessária!):** só chamar `r.geoip.Country(q.Source)` uma única vez por consulta E somente se existir ao menos uma regra com `len(rule.Countries) > 0` e `r.geoip != nil` (se a primeira regra já casar por `Networks`, nem precisa consultar GeoIP!).
       - Primeira regra com `rule.Match(q.Source, country)` vence (`zone = rule.Zone`, `viewName = rule.Name`); senão permanece a zona padrão (`viewName = ""`).
       - Se `zone == nil` (ex.: view marcada como SERVFAIL enquanto aguarda assinatura com DS — verificar comportamento coerente com `store.ViewRule.Zone` e `SERVFAIL` quando a zona/view ainda não foi assinada!), responder `SERVFAIL` como na zona padrão!
     - **Atenção ao `QueryLogEvent.View` (`internal/server/logging.go`):**
       - Guardar o nome da view escolhida em `Reply.View` (vazio `""` para view padrão) e preencher `QueryLogEvent.View = reply.View` em `emitQueryLog` (`specs/014:49`, `specs/017`).
       - Verificar também `zoneQueryLog(reply.Zone.Name())` funcionando normalmente para views (pois `reply.Zone.Name()` é o nome da zona).
     - **Atenção a `UPDATE` (RFC 2136):** `UPDATE` continua operando na zona padrão (ACME DNS-01 e TSIG são da zona, não de views).
   - **Desempenho (`specs/017` RNF-01):**
     - Garantir **0 alocações extras** no caminho de seleção de views (`TestRespondViewsZeroAllocs` ou benchmark provando 0 allocs com redes e com `geoip.DB`!).
     - Adicionar benchmark `BenchmarkRespondWith5Views` (zona com 5 views por rede e por país + DNSSEC) comprovando impacto mínimo e conformidade com `RNF-01`.

2. **Assinatura DNSSEC multi-view no `Signer` (`internal/server/signer.go`, `internal/server/waits.go`, `internal/server/views_test.go`):**
   - Auditar e garantir que `Signer` assina, renova e gerencia todas as views nomeadas de uma zona usando a mesma chave DNSSEC (`View == ""`) da zona padrão (`specs/017:15`):
     - `store.SetSigner` e `store.Resign` já passam `store.ZoneToSign` com `Key.View != ""` e `Private` buscando em `View == ""`.
     - **Atenção crítica em `waits.go` / `signer.go`:** verificar `SecureZones()`, `count()`, `advance()`, `renew()`, `apart`, `shown`, `uncovered` e `report()`!
       - As esperas DNSSEC (`waitKey`), `ChangeDNSSEC`, `DS` e `shown` pertencem à **zona padrão (`View == ""`)**, NÃO devem ser duplicadas por view (pois todas as views compartilham o mesmo `KindDNSSEC` / `KindDNSSECKey` / DS da zona padrão!), enquanto a **assinatura e renovação de RRSIGs** (`sign`, `apart`, `renew`, `expired`, `NotSigned`) devem cobrir tanto a zona padrão quanto **todas as views nomeadas** (inclusive expiração de assinaturas de uma view e re-assinatura à parte de uma view grande)!
       - Escrever teste completo em `internal/server/views_test.go` usando `store.Store` + `server.Signer` + `server.Responder` + `internal/dnssec/validate` verificando que:
         - Zona com DNSSEC (NSEC e NSEC3) e múltiplas views responde diferentes registros A/AAAA/TXT por IP e por país (com MMDB real em memória/temp), e **todas as respostas positivas e provas de inexistência (`NXDOMAIN`, `NODATA`, curingas) de TODAS as views validam criptograficamente contra o mesmo DS da zona padrão**!
         - Atualização na zona padrão re-assina automaticamente todas as views; atualização em uma view re-assina a view mantendo mesmo DNSKEY/DS; renovação periódica (`renew`) renova assinaturas tanto da padrão quanto das views; e desativação/rotação de chave (`RollDNSSECKey`) atualiza padrão + views sem duplicar `ChangeDNSSEC` nem travar `waits`!

3. **Fechar todos os achados da revisão independente da tarefa 200 (`fc17085`) em `internal/server/`:**
   - **[Média #1] `dotLimiter` dedicado no `Listener` (`listen.go`, `tcp.go`):** separar o rate-limiter de DoT (`l.dotLimiter`) do rate-limiter de UDP (`l.limiter`) para que IP spoofing em UDP nunca possa esgotar o limite de conexões DoT legítimas (alinhando com `dohLimiter` em `Responder`). Somar `l.dotLimiter.dropped` em `Listener.Stats().AnswersDropped`. Adicionar teste em `dot_doh_test.go` provando que inundar UDP a partir de um IP não limita DoT do mesmo IP (e vice-versa).
   - **[Média #2] `TestMergeStats` (`dot_doh_test.go`):** validar explicitamente todos os campos escalares somados (`Connections`, `ConnectionsRefused`, `ConnectionsEvicted`, `AnswersTruncated`, `AnswersDropped`) e `Times[tr].Sum` para todos os transportes (`UDP`, `TCP`, `DoT`, `DoH`)!
   - **[Baixa #4] `prepareDoTConfig` (`listen.go`, `dot_doh_test.go`):**
     - Corrigir a mensagem de erro em `listen.go:149-150` quando `cfg.MaxVersion < cfg.MinVersion` (ex.: `"DoT TLS MaxVersion is below MinVersion"` quando `MinVersion > tls.VersionTLS12`, mantendo claro quando abaixo de TLS 1.2).
     - Testar que `Listen` NÃO muta o `*tls.Config` do chamador (nem `MinVersion` nem `NextProtos`).
     - Em `TestDoTRejectsOldTLSAndPlaintext`, testar rejeição de TLS 1.1 omitindo `MinVersion` no `TLSConfig` do servidor (exercitando o enforcement automático de `prepareDoTConfig`).
   - **[Baixa #5] `RespondDoH` (`dot_doh_test.go`):** testar `OpcodeUpdate` via `RespondDoH` verificando propagação de `ctx` (e cancelamento durante `ApplyUpdate`).
   - **[Baixa #6] Mensagem de eviction (`tcp.go:151`):** ajustar texto de log para refletir TCP/DoT quando aplicável (sem quebrar testes existentes).

## Critérios de aceite

- [ ] `Responder` seleciona views por IP (`Networks`) e país (`GeoIP.Country`) em ordem `(Priority ASC, Name ASC)` com fallback na padrão, 0 alocações extras no caminho quente, populando `QueryLogEvent.View` em UDP/TCP/DoT/DoH.
- [ ] `Signer` assina, renova e rotaciona chaves para a zona padrão e todas as views nomeadas com a mesma chave/DS sem duplicar esperas nem `ChangeDNSSEC`, validado com `internal/dnssec/validate` (incluindo `NXDOMAIN`/`NODATA`).
- [ ] Todos os achados da revisão 200 (2 médios + 3 baixos) fechados com testes que matam as respectivas mutações.
- [ ] `internal/server` cobertura `>= 90%` em Linux `-race`, zero dependências DNS externas (`D-0024`), `make check` aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
