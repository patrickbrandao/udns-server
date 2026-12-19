# 237 — Auditoria R6 (api): limite por origem e deadline em DoH, rate-limit `httpErrorLog`, switches vencidos na partida, `Allowed` em `createZones` e docs `0.3.6`

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/api/api.go`
  - `internal/api/doh.go`
  - `internal/api/doh_test.go`
  - `internal/api/zones.go`
  - `internal/api/zones_test.go`
  - `cmd/udns-server/serve.go`
  - `cmd/udns-server/f4.go`
  - `cmd/udns-server/f4_test.go`
  - `cmd/udns-server/process_test.go` (se necessário para `httpErrorLog`)
  - `openapi.yaml`
  - `docs/logging.md`
  - `docs/dot-doh.md`
  - `docs/cli.md`
  - `docs/docker.md`
  - `README.md`
  - `deploy/systemd/README.md`
  - `deploy/examples/direct/.env.example`
  - `deploy/examples/direct/README.md`
  - `deploy/examples/direct/docker-compose.yml`
  - `deploy/examples/host-network/.env.example`
  - `deploy/examples/host-network/README.md`
  - `deploy/examples/host-network/docker-compose.yml`
  - `deploy/examples/traefik/.env.example`
  - `deploy/examples/traefik/README.md`
  - `deploy/examples/traefik/docker-compose.yml`

## Contexto

Achados da Rodada 6 de auditoria pós-F7 (`D-0052`) sobre `v0.3.5` (`1a61bff`):

1. **[MÉDIO — 6C #1] Starvation global de `dohSlots` (64/64) por um único IP não autenticado via slow-drip (`internal/api/doh.go`, `internal/api/api.go`):**
   Um único IP não autenticado (com 64 conexões HTTP/1.1 ou apenas 4 conexões HTTP/2 × 16 streams) pode ocupar todos os 64 slots globais de `dohSlots` por até 30 s (`readTime`) enviando `POST /dns-query` ou `GET /dns-query` chunked em slow-drip, causando `503` para todos os demais clientes DoH.
2. **[BAIXO — 6B B-2 / 6C Low #2] `writeDoHError` sem `Connection: close` no `400 Bad Request` quando `GET /dns-query` traz corpo inesperado (`internal/api/doh.go`).**
3. **[BAIXO — 6B B-3] `503` por timeout/cancelamento em `ServeDoH` omite `Retry-After: 1` (`internal/api/doh.go:91-94`).**
4. **[BAIXO — 6C Low #1] `httpErrorLog.Write` (`cmd/udns-server/serve.go:547-554`) sem rate-limit para erros HTTP/2 (`LevelWarn`).**
5. **[BAIXO — 6A Low #3 / 6B B-1] `initLoggingSwitches` (`cmd/udns-server/f4.go:244-265`) ativa `query_log`/`debug` por até 1 s após reinício mesmo quando `until` já expirou no banco.**
6. **[BAIXO — 6C Low #8] `createZones` (`internal/api/zones.go:210-215`) valida `auth.CreateZone` fora do callback `Allowed` sob o lock de escrita do `store.Commit`.**
7. **[BAIXO — 6D-2, 6D-3, 6D-4 + exemplos `0.3.6`]:** `docs/logging.md:132`, `docs/dot-doh.md:81-82`, `openapi.yaml:714,755,768,809` (IPv6 com aspas) e atualização de exemplos para `0.3.6`.

## O que fazer

1. **Proteção contra starvation de `dohSlots` (`internal/api/doh.go`, `internal/api/api.go`):**
   - Substituir o canal simples `dohSlots chan struct{}` por um rastreador concorrente leve (ex.: `dohGate` com `sync.Mutex`) impondo **simultaneamente**:
     - limite global `dohMaxConcurrent = 64`;
     - limite por rede cliente `dohMaxPerSource = 8`, usando a mesma chave de rede do limitador (`netip.Prefix`: `/32` IPv4 ou `/56` IPv6, a partir de `c.address`, o endereço real após proxy confiável!).
     - Quando o limite por origem OU o limite global for atingido, responder imediatamente `503 Service Unavailable` + `Retry-After: 1` + `Connection: close` + `SetReadDeadline(time.Now())` antes de ler o corpo.
     - Garantir liberação em `defer` e limpar chaves do mapa quando a contagem chegar a `0` (sem leak de memória no mapa).
   - Ao ler o corpo em `ServeDoH` (`readDoHPost` / `readDoHGet`), aplicar prazo de leitura curto (`http.NewResponseController(w).SetReadDeadline(time.Now().Add(dohRequestTime))` com `dohRequestTime = 10s`, ou menor prazo de leitura de corpo ex.: `5s` se `dohBodyReadTime = 5s`) ANTES da leitura do corpo e restaurar `SetReadDeadline(time.Time{})` após leitura bem-sucedida para manter keep-alive HTTP/1.1 funcional! (Cuidado: em HTTP/2, `SetReadDeadline` retorna `http.ErrNotSupported` ou ajusta stream — ignorar erro de `SetReadDeadline` sem falhar a requisição, e garantir que o timeout de contexto `ctx` também encerre a operação.)
   - No `400 Bad Request` de `GET /dns-query` com corpo inesperado (não lido), fechar conexão HTTP/1.1 (`Connection: close` + `SetReadDeadline(time.Now())`), preservando keep-alive em `400` quando o corpo já foi lido ou não existia (ou fechando em `unreadBody == true`).
   - Incluir `w.Header().Set("Retry-After", "1")` no `503` por `ctx.Err() != nil` em `ServeDoH`.
   - Adicionar testes em `internal/api/doh_test.go` com **literais explícitos (`8` e `64`)**:
     - Um único IP (ou dois IPs no mesmo `/56` IPv6) saturando `8` requisições DoH concorrentes recebe `503` + `Retry-After: 1` + `Connection: close` na 9ª, enquanto um segundo IP distinto continua sendo atendido com `200 OK` (sem starvation global!).
     - Múltiplos IPs distintos saturando `64` requisições concorrentes atingem o teto global (`65ª` recebe `503` + `Retry-After: 1` + `Connection: close`).
     - `GET /dns-query` com `Content-Length > 0` retorna `400` com `Connection: close`.
     - `503` por contexto cancelado inclui `Retry-After: 1`.
2. **Rate-limit em `httpErrorLog.Write` (`cmd/udns-server/serve.go`):**
   - Adicionar um token-bucket thread-safe (`burst = 64`, `rate = 16/s`) em `httpErrorLog` para limitar mensagens `LevelWarn` (preservando `TLS handshake error` em `LevelDebug`). Testar com literais (`64`, `+16` após `+1s`) que rajadas de erros HTTP/2 não inundam `service.log`.
3. **Switches `query_log`/`debug` já vencidos na partida (`cmd/udns-server/f4.go`):**
   - Em `initLoggingSwitches`, comparar `now := s.sys.now()` contra `ql.Until` e `dbg.Until`: retornar `queryLogEnabled = ql.Enabled && (ql.Until == nil || now.Before(*ql.Until))` e análogo para `debugEnabled`, mantendo `s.queryLogUntil`/`s.debugUntil` populados para que `checkSwitchExpiry` persista `enabled = false` no banco normalmente. Adicionar teste em `cmd/udns-server/f4_test.go` provando que um switch vencido antes do arranque começa imediatamente desativado (`false`).
4. **Checagem `auth.CreateZone` sob lock de escrita em `createZones` (`internal/api/zones.go`):**
   - Passar callback `Allowed` (verificando `r.caller.Check(ctx, auth.Request{Action: auth.CreateZone})`) na operação de commit de `createZones` (como já ocorre em `edit`/`deleteZone`/`restoreZone`), verificando se `a.Store.Commit` suporta `Allowed` e mantendo todos os testes de `internal/api/zones_test.go` passando + teste cobrindo revogação/negativa no callback.
5. **Documentação, OpenAPI e exemplos `0.3.6`:**
   - `docs/logging.md:132`: repetir brevemente que `log.service: []` ainda mantém eventos `security` em `stdout`.
   - `docs/dot-doh.md:81-82`: documentar o limite por rede cliente (`8` simultâneas por origem, `64` globais) e os `4` workers concorrentes / `64` na fila para `DNS UPDATE` via DoH.
   - `openapi.yaml:714,755,768,809`: colocar aspas nos exemplos IPv6 (`"2001:db8::/32"`) para compatibilidade YAML 1.1 (confirmar que `make contract` passa sem alterar `openapi.json`).
   - Atualizar exemplos de versão `0.3.5` -> `0.3.6` em `README.md`, `docs/cli.md`, `docs/docker.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/{.env.example,README.md,docker-compose.yml}`.

## Critérios de aceite

- `go test -race -count=1 ./internal/api/... ./cmd/udns-server/...` passando integralmente.
- `make contract` e `make check` completos passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
