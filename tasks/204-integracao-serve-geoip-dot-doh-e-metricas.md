---
id: "204"
status: em-andamento
responsavel: agy/api-204
reservada-em: 2026-12-18
papel: api
fase: F7
spec: specs/018-dot-e-doh.md
depende-de: ["198", "199", "200", "201", "202"]
arquivos:
  - cmd/udns-server/
  - internal/metrics/
  - docs/cli.md
  - docs/metrics.md
---

# Integração completa de GeoIP, Views, DoT e DoH em `cmd/udns-server/` e métricas `"dot"`/`"doh"`

## Contexto

Onda 3 das fases paralelas **F6 — Views (`0.2.0`)** e **F7 — DoT/DoH (`0.3.0`)**.
Todos os blocos fundamentais já estão entregues e revisados no `main`:
- `internal/geoip` (`Watcher`, `NewWatcher`, `Watch`, `Reload`, `Status`, `Country`) — tarefa 198 (`1ae2362`)
- `internal/config` (`GeoIP.File`, `DoT.Listen`, `DoH.Enabled`, `IsReloadable`, `RestartRequired`) — tarefa 199 (`a6ef733`)
- `internal/server` (`Options.DoTAddress`, `Options.TLSConfig`, `ResponderOptions.GeoIP`, `RespondDoH`, `DoHStats`, `MergeStats`, `QueryLogEvent.View`, `TransportDoT`, `TransportDoH`) — tarefas 200 (`fc17085`) e 201 (`ea4524e`)
- `internal/api` (`Options.GeoIP`, `Options.DoH`, `/zones/{zone}/views`, `?view=`, `/dns-query` RFC 8484) — tarefa 202 v2 (`abcb149`)

## O que fazer

1. **Métricas `"dot"` e `"doh"` (`internal/metrics/dns.go`, `internal/metrics/*_test.go`, `docs/metrics.md`):**
   - Atualizar `internal/metrics/dns.go` (`DNSCollector`):
     - Em `udns_dns_answer_seconds`, emitir distribuições para todos os 4 transportes (`server.UDP`, `server.TCP`, `server.DoT`, `server.DoH`) — ou emitir `UDP`/`TCP` sempre e `DoT`/`DoH` quando tiverem amostras ou sempre os 4 (conferir convenção de `docs/metrics.md` e `internal/metrics/metrics_test.go`: emitir todos os 4 `UDP`, `TCP`, `DoT`, `DoH` é limpo e consistente com Prometheus, ou atualizar o teste de métricas de forma clara!).
     - Garantir que `udns_dns_answers_total` já inclui `"dot"` e `"doh"` (via `a.Transport.String()`) e atualizar textos `HELP` onde ainda falavam apenas "over UDP" / "TCP connections" se necessário (sem quebrar nomes de séries existentes!).
   - Atualizar `docs/metrics.md` documentando os transportes `"dot"` e `"doh"` em `udns_dns_answers_total` e `udns_dns_answer_seconds`, e conexões/limites de DoT/DoH.

2. **Integração em `cmd/udns-server/` (`serve.go`, `api.go`, `f4.go`, `status.go` / novos arquivos se adequado):**
   - **Delegar `reloadableKeys` para `internal/config` (nota baixa da revisão 199!):**
     - Remover a lista duplicada `reloadableKeys` em `cmd/udns-server/serve.go:72-79` e delegar a `config.IsReloadable` / `config.RestartRequired` (garantindo que `geoip.file` seja recarregável via `SIGHUP` e que mudanças em `dot.listen` e `doh.enabled` emitam aviso claro de que exigem reinício!).
   - **F6 — `geoip.Watcher`:**
     - Instanciar `geoip.NewWatcher(geoip.WatcherOptions{File: cfg.GeoIP.File, Logger: logger})` no boot do `serve` (nunca bloqueia partida se arquivo estiver ausente/corrompido — `specs/017:26`).
     - Iniciar `watcher.Watch(watchCtx)` em goroutine gerenciada no ciclo de vida de `serve` (encerrada limpo no shutdown dentro do prazo de 10 s!).
     - Passar o watcher em `dnsserver.ResponderOptions.GeoIP` E em `api.Options.GeoIP`.
     - No `SIGHUP`: atualizar/recarregar `geoip.file` (`watcher.SetFile(newCfg.GeoIP.File)` ou `watcher.Reload()` — atenção: se `geoip.Watcher` só tiver `Reload()` e `file` mudar via `SIGHUP` em `config.yaml`, checar se `geoip.Watcher` já tem `SetFile` ou se devemos envolver com um `geoipHolder` atômico em `cmd/udns-server` que troca o `*geoip.Watcher` quando o caminho `cfg.GeoIP.File` muda e chama `Reload()` quando o caminho é o mesmo! Usar um holder em `cmd/udns-server` mantém escopo estrito sem tocar `internal/geoip/`!).
     - Em `udns-server status` (CLI, texto e `--json`): incluir estado de `geoip` (e aviso `geoip_unavailable` quando aplicável) alinhado com `GET /api/v1/status`!
     - Confirmar que `OnQueryLog` em `cmd/udns-server/` passa `View: ev.View` para `logger.LogQuery(ulog.QueryRecord{..., View: ev.View})`!
   - **F7 — `dot.listen` (RFC 7858):**
     - Quando `cfg.DoT.Listen != ""`, construir o `*tls.Config` com `GetCertificate: certManager.GetCertificate` (compartilhando o MESMO gerenciador de certificado do servidor HTTPS — seja `cert.File` com auto-reload ou `cert.ACME` — `specs/018:14,36`!).
     - **Atenção crítica:** o usuário pode configurar `dot.listen` + `https.cert_file`/`https.key_file` (ou `https.acme`) **mesmo quando `https.listen` estiver vazio** (ou com ambos ativos)! Garantir que o gerenciador de certificados (`cert.File` / `cert.ACME`) seja inicializado sempre que `https.listen != ""` OU `dot.listen != ""`!
     - Passar `DoTAddress: cfg.DoT.Listen` e `TLSConfig: dotTLSConfig` em `dnsserver.Options`.
     - Garantir que `SIGHUP` recarregando `https.cert_file`/`https.key_file` (ou troca automática de arquivo / renovação ACME) atualiza imediatamente o certificado servido por novas conexões DoT **sem derrubar conexões DoT já abertas** (`specs/018:36`)!
     - Emitir log claro de partida informando o endereço DoT escutado.
   - **F7 — `doh.enabled` (RFC 8484):**
     - Quando `cfg.DoH.Enabled` for verdadeiro, passar `DoH: responder` em `api.Options` (ativando `/dns-query` no servidor HTTP/HTTPS existente — atrás de `http.trusted_proxies` ou direto em HTTPS/loopback!).
     - Garantir que `metrics.DNSCollector` em `cmd/udns-server/` receba `func() dnsserver.Stats { return dnsserver.MergeStats(dnsListener.Stats(), responder.DoHStats()) }` para que respostas, latências e drops de DoH apareçam em `/metrics`!
     - Confirmar que `ResponderOptions` recebe `RateLimit`, `RateLimitNetwork` e `RateLimitExempt` (mesma configuração de limite por origem do `Listener`!) para que o rate-limit em DoH funcione no binário real (`specs/018:22`)!
   - **Documentação CLI (`docs/cli.md`):**
     - Atualizar `docs/cli.md` (`serve` / `SIGHUP` mencionando `geoip.file`, `dot.listen`/`doh.enabled` exigindo reinício, e `status` incluindo GeoIP).

3. **Testes integrados completos em `cmd/udns-server/` (`f6_f7_test.go`):**
   - Testar servidor completo (`serve` real em portas efêmeras):
     - **Views + GeoIP:** cria base MMDB real em `t.TempDir()`, inicia `serve` com `geoip.file`, cria view por rede + view por país via API, consulta via UDP/TCP/DoT/DoH verificando respostas distintas, valida `query.log` contendo `"view"`, `"dot"` e `"doh"`, troca o arquivo MMDB e verifica recarga ao vivo / via `SIGHUP` (inclusive troca de caminho `geoip.file` via `SIGHUP`!), e testa `geoip_unavailable` em `GET /api/v1/status` e `udns-server status --json`.
     - **DoT RFC 7858 + rotação de cert ao vivo (`specs/018:36`):** abre conexão DoT persistente (TLS 1.2+, ALPN `"dot"`), faz consulta, rotaciona `https.cert_file`/`https.key_file` via `SIGHUP`, comprova que a conexão DoT antiga CONTINUA respondendo consultas sem cair, e que uma NOVA conexão DoT recebe o novo certificado! Testar também `dot.listen` ativo com `https.listen` vazio!
     - **DoH RFC 8484:** testa `GET` e `POST` em `/dns-query` via HTTPS direto e via HTTP simulando proxy confiável (`http.trusted_proxies` + `X-Forwarded-Proto: https` + `X-Forwarded-For` selecionando a view correta!), testa recusa `403` em HTTP plano sem proxy confiável, e testa rate-limit em DoH.
     - **Métricas `/metrics`:** confirma presença de `transport="dot"` e `transport="doh"` em `udns_dns_answers_total` e `udns_dns_answer_seconds`!
   - Manter cobertura Linux `-race` de `cmd/udns-server >= 85%` (meta `>= 70%`) e `internal/metrics >= 95%`.

## Critérios de aceite

- [ ] `geoip.Watcher`, `dot.listen` (com rotação de cert ao vivo sem derrubar conexões, inclusive com `https.listen` vazio) e `doh.enabled` (com rate-limit e métricas via `MergeStats`) integrados em `cmd/udns-server/`.
- [ ] `SIGHUP` delega a `config.IsReloadable`/`config.RestartRequired` e recarrega `geoip.file` ao vivo.
- [ ] `internal/metrics/dns.go` emite histogramas/contadores para `"udp"`, `"tcp"`, `"dot"` e `"doh"`.
- [ ] `docs/cli.md` e `docs/metrics.md` atualizados em inglês.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
