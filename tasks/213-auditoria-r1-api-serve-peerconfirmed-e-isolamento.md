---
id: "213"
status: em-andamento
responsavel: agy/api-213
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["210", "212"]
arquivos:
  - cmd/udns-server/
  - Dockerfile
  - test/containers/dockerfile_want_test.go
  - deploy/examples/direct/README.md
  - deploy/examples/traefik/README.md
  - internal/log/limits_test.go
---

# Auditoria Pós-F7 (Rodada 1 — `api`, Onda B): `PeerConfirmed`, isolamento API+Sync/DNS (`C-02`), `EXPOSE 2853/tcp` e polimentos finais

## Contexto

Onda B de correções da Rodada 1 da Auditoria Pós-F7 (`D-0052`). A tarefa 210 (`f332502`) já expôs `(*sync.Engine).PeerConfirmed()` em `internal/sync/engine.go`.

## O que fazer

1. **[Média — 1A #2b] Usar `s.sync.PeerConfirmed()` em `cmd/udns-server/f4.go:148-161` (`retentionOptions`):**
   - Substituir a síntese frágil de `confirmed[pid] = maps.Clone(localHave)` em `cmd/udns-server/f4.go:148-161` (que lia `st.Received(ctx)` e filtrava `peer.State == usync.StateSynchronized`, criando janela TOCTOU e omitindo pares conectados em `partial`/`delayed`) por chamada direta a `s.sync.PeerConfirmed()`!
   - Atualizar/adicionar teste em `cmd/udns-server/f4_test.go` comprovando que `retentionOptions` retorna os mapas reais de `PeerConfirmed()` inclusive para pares em `StatePartial` e nunca sintetiza sequências ainda não confirmadas pelo par!

2. **[Alta — 1D C-02] Provar isolamento de falhas forçadas de API e sincronização mantendo DNS (`specs/001:90`):**
   - `specs/001:90`: *"Um teste interrompe API e sincronização com erro forçado, e o DNS continua respondendo."*
   - Expandir `cmd/udns-server/api_test.go` (adicionando `TestServeAPIAndSyncFailDNSContinues` ou estendendo `TestServeServiceStops`) para:
     - Subir um servidor `serve` completo com DNS (UDP/TCP), API HTTP e motor de sincronização (`sync.listen` + `sync.peers` com segredo) ativos;
     - Forçar falha tanto no listener da API HTTP (fechando o listener para provocar erro no `http.Server`) quanto no serviço de sincronização (fechando o listener/encerrando com falha forçada ou derrubando `sync` e checando aviso/status);
     - Enviar consultas DNS reais (UDP e TCP) **após** ambas as falhas e comprovar que o servidor DNS continua respondendo `NOERROR` com os registros corretos sem cair, encerrando depois limpo com `SIGTERM`!

3. **[Baixa — 1A #6a] Declarar `2853/tcp` (DoT) em `Dockerfile:122` (`specs/003:29`):**
   - Atualizar `EXPOSE 2053/udp 2053/tcp 2080/tcp 2443/tcp 2054/tcp` em `Dockerfile` para `EXPOSE 2053/udp 2053/tcp 2853/tcp 2080/tcp 2443/tcp 2054/tcp` (`specs/003:29`).
   - Atualizar a linha correspondente de `wantDockerfile` em `test/containers/dockerfile_want_test.go` no mesmo commit (conforme regra explícita do comentário no topo de `dockerfile_want_test.go`, sem alterar números de linha!) e verificar que `go test -race ./test/containers/...` e `make image-test` passam 100%!

4. **[Baixa — notas da revisão 212] Polimentos textuais remanescentes:**
   - `deploy/examples/direct/README.md:15` e `deploy/examples/traefik/README.md:100`: remover menções desatualizadas a `phase F6` (agora views por IP/país já fazem parte do produto!).
   - `internal/log/limits_test.go:382, 1300`: traduzir os 2 comentários em português (`"Registro típico"`, `"Tetos de memória por registro típico"`) para inglês.

## Critérios de aceite

- [ ] `cmd/udns-server/f4.go` usa `s.sync.PeerConfirmed()` diretamente, coberto por teste.
- [ ] Teste em `cmd/udns-server/` prova resposta DNS contínua após erro forçado na API HTTP e na sincronização (`specs/001:90`).
- [ ] `Dockerfile` e `test/containers/dockerfile_want_test.go` expõem `2853/tcp` com `make image-test` e `go test ./test/containers/...` verdes.
- [ ] Polimentos textuais concluídos, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
