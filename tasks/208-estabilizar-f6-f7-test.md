---
id: "208"
status: em-andamento
responsavel: agy/api-208
reservada-em: 2026-12-18
papel: api
fase: F7
spec: specs/018-dot-e-doh.md
depende-de: ["204"]
arquivos:
  - cmd/udns-server/f6_f7_test.go
---

# Corrigir corridas determinísticas em `cmd/udns-server/f6_f7_test.go`

## Contexto

Durante o `pre-push` da tarefa 203 v2 sob carga de CPU, duas corridas reais foram expostas em `cmd/udns-server/f6_f7_test.go` (introduzidas na tarefa 204):

1. **`TestF6F7ViewsGeoIPDoTDoHAndMetrics` (`cmd/udns-server/f6_f7_test.go:600-621`, passo 9):**
   - No passo 7, `mmdb2` mapeia `198.51.100.42` -> `"DE"` e **não** contém `203.0.113.42` (que portanto já respondia `NOERROR 192.0.2.1` antes do passo 9).
   - No passo 9, `waitUntil` consultava `203.0.113.42` esperando `NOERROR 192.0.2.1`, satisfazendo a condição imediatamente **antes** do `SIGHUP` terminar de descarregar o GeoIP! O `GET /status` seguinte lia `configured: true, loaded: true` e falhava.
   - **Correção:** consultar `198.51.100.42` (que antes do `SIGHUP` retornava `192.0.2.30` da view `"de"` e só passa a retornar `192.0.2.1` da view padrão após o unload!) E/OU aguardar em `waitUntil` até `GET /status` refletir `configured == false && loaded == false && updated_at == nil`, verificando então `198.51.100.42 -> NOERROR 192.0.2.1`, `geoip_unavailable` na API e na CLI.
2. **`TestF7DoTLiveCertRotationAndWithoutHTTPS` (`cmd/udns-server/f6_f7_test.go:770-785`):**
   - Após `askDoTOnConn` receber os bytes da 3ª resposta DoT, o servidor contabiliza a métrica no goroutine do `conn` logo após `write`, podendo correr contra um `GET /metrics` imediato sob carga de CPU.
   - **Correção:** aguardar com `waitUntil` pelo scrape de `/metrics` conter as 3 respostas DoT (`udns_dns_answers_total{transport="dot",type="A",rcode="NOERROR"} 3`, `udns_dns_answer_seconds_count{transport="dot"} 3` e as métricas do certificado TLS), falhando com o corpo real de `/metrics` se expirar.

## Critérios de aceite

- [ ] Ambas as corridas corrigidas em `cmd/udns-server/f6_f7_test.go`.
- [ ] `go test -race -count=10 -run "TestF6F7ViewsGeoIPDoTDoHAndMetrics|TestF7DoTLiveCertRotationAndWithoutHTTPS" ./cmd/udns-server` passa 10/10.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
