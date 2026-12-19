# 260 — Auditoria R12 (api): segurar `dohGate` com write deadline 5s (`12C M-1`), `cert.readFile` `SameFile`, `metrics` HELP e docs (`12D M-1`, `M-2`, `0.3.11`)

- **Papel:** `api`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/api/doh.go`
  - `internal/api/doh_test.go`
  - `internal/cert/cert.go`
  - `internal/cert/cert_test.go`
  - `internal/metrics/dns.go`
  - `internal/metrics/dns_test.go`
  - `README.md`
  - `docs/dot-doh.md`
  - `docs/dns.md`
  - `docs/metrics.md`
  - `docs/cli.md`
  - `docs/docker.md`
  - `docs/logging.md`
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

Achados Médios (`12C M-1`, `12D M-1`, `12D M-2`) + Baixos (`12A A-3`, `12D B-1` + exemplos `0.3.11`) da Rodada 12 (`D-0052`) sobre `v0.3.10` (`dabe726`):

1. **[MÉDIO — 12C M-1] `ServeDoH` (`internal/api/doh.go:146-175`) liberando `dohGate` antes de `w.Write(reply)` com `writeTime = 60s`:**
   - Liberar `dohGate` antes de `w.Write(reply)` permitiu que 1–4 origens HTTP/2 com `INITIAL_WINDOW_SIZE=0` acumulassem até 1.280–5.120 streams bloqueados em `w.Write(reply)` por até `60s`, saturando `256/256` conexões HTTP globais (`c.busy > 0`) e retendo dezenas/centenas de MiB de buffers de resposta.
   - Solução definitiva (resolve simultaneamente `11C B2` e `12C M-1`):
     1. Manter o slot de `dohGate` (`8` por `/32`/`/56`, `64` global) ativo via `defer release()` **até o fim de `w.Write(reply)`** (limitando rigorosamente respostas DoH em voo a no máximo `8`/origem e `64` globais = `<= 4 MiB` de buffers e nunca saturando as `256` conexões compartilhadas).
     2. Aplicar um prazo curto específico de escrita `dohWriteTimeout = 5 * time.Second` via `rc := http.NewResponseController(w); _ = rc.SetWriteDeadline(time.Now().Add(dohWriteTimeout))` antes de `w.Write(reply)` (restaurando `_ = rc.SetWriteDeadline(time.Time{})` em `defer` após `w.Write` para não afetar requisições keep-alive subsequentes na mesma conexão!).
2. **[MÉDIO — 12D M-1] `docs/dot-doh.md:32`:**
   - Corrigir a afirmação contraditória de que DoT aplica os "mesmos rate limits que plain DNS over TCP": esclarecer que TCP puro **não** limita consultas `QUERY` (apenas `DNS UPDATE` via limitador dedicado de `UPDATE`), enquanto DoT aplica rate limit independente por rede a todas as mensagens (`QUERY` e `UPDATE`), além dos limites de conexão/buffer/idle de TCP e do `dotHandshakeGate` (`8`/origem, `64` globais).
   - Esclarecer também na seção DoH que `dohGate` (`8`/origem, `64` globais) cobre leitura, resposta e escrita HTTP com prazo curto de escrita (`5s`).
3. **[MÉDIO — 12D M-2] `docs/dns.md:120, 134, 205, 341-344`:**
   - Linha 120: esclarecer que `dns.rate_limit_exempt` aplica-se a todos os quatro limitadores DNS (UDP, TCP `UPDATE`, DoT e DoH).
   - Linhas 134 e 205: esclarecer que TCP puro não impõe limite de respostas a consultas `QUERY` (enquanto `DNS UPDATE` em TCP puro passa pelo limitador de `UPDATE` por rede e cota por origem na fila).
   - Linhas 341–344 (`DNS UPDATE`): documentar a cota por origem `8` (`/32` IPv4, `/56` IPv6) dentro da fila global de `64` (`4` workers), a pré-checagem de rate-limit antes de enfileirar, e que respostas `NOERROR` de `UPDATE`s já gravados nunca são descartadas por pós-limitação (mantendo cobrança do custo TSIG para requisições seguintes).
4. **[BAIXO — 12D B-1] `docs/metrics.md:80` e `internal/metrics/dns.go:34`:**
   - Atualizar descrição/`HELP` de `udns_dns_limited_answers_total` (`action="dropped"`) para incluir `TCP UPDATE` (`UDP, TCP UPDATE, DoT and DoH`).
5. **[BAIXO — 12A A-3 / 12C B-1] `internal/cert/cert.go:298-316`:**
   - Após `os.Open(path)`, revalidar `after, err := f.Stat()`, `after.Mode().IsRegular()` e `os.SameFile(info, after)` (preservando symlinks válidos de Let's Encrypt).
6. **Exemplos de versão `0.3.10` -> `0.3.11` (100% em inglês)** em `README.md`, `docs/{cli,docker,logging}.md`, `deploy/systemd/README.md` e `deploy/examples/{direct,host-network,traefik}/*`.

## O que fazer

1. Implementar os itens 1–6 acima com rigor.
2. Em `internal/api/doh_test.go`:
   - Substituir/atualizar `TestDoHGateReleasedBeforeResponseWrite` por teste comprovando com literais explícitos (`5 * time.Second`, `8`, `64`) que:
     1. `dohGate` permanece ocupado (`total == 1, sources == 1`) **durante** `ResponseWriter.Write`, impedindo amplificação de memória/streams lentos, e volta a `(0, 0)` logo após `ServeHTTP`;
     2. `SetWriteDeadline` é chamado com prazo `dohWriteTimeout == 5 * time.Second` antes de `Write` e limpo (`time.Time{}`) após `Write`!
3. Em `internal/cert/cert_test.go` e `internal/metrics/dns_test.go`: cobrir `SameFile` e a atualização do `HELP` (se houver teste de texto de métrica).

## Critérios de aceite

- `go test -race -count=1 ./internal/api/... ./internal/cert/... ./internal/metrics/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
