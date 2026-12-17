---
id: "163"
status: em-andamento
responsavel: agy/api-163
reservada-em: 2026-12-16
papel: api
fase: F3
spec: specs/008-sincronizacao.md
depende-de: ["159", "160", "161", "162"]
arquivos:
  - cmd/udns-server/
  - internal/metrics/
  - deploy/dev/
  - test/containers/
  - docs/sync.md
  - docs/acme.md
  - docs/docker.md
  - docs/api.md
---

# Integrar sincronização e DNS UPDATE em `udns-server serve`, grupo dev e documentação

## O que fazer

Ligar no executável `cmd/udns-server` tudo o que foi construído nas tarefas 159–162 e atualizar o grupo de desenvolvimento e a documentação:

1. **Ligação em `cmd/udns-server`:**
   - Inicializar o serviço `internal/sync` em `serve.go` / `api.go` (quando `sync.listen` ou `sync.peers` ou `sync.new_group` estiverem ativos), passando `sync.group_secret`, `sync.group_secret_previous`, `sync.listen`, `sync.advertise`/`sync.peers`, `sync.new_group`, `store`, `logger` e `version`.
   - Persistir e respeitar `store.FirstCopyDone()`: se um servidor com `sync.peers` reiniciar no meio da primeira cópia (já tem banco mas `FirstCopyDone() == false`), continua em espera (`health.SetWaiting(true)`, DNS `SERVFAIL`, `/readyz` 503, API 503 `not_ready`) até `sync` concluir a cópia e chamar `firstCopyDone()`.
   - Proteger `firstCopyDone()` (`cmd/udns-server/api.go:82-85`) com `sync.Once` (achado da revisão 139) e fechar `release` em `t.Cleanup` em `cmd/udns-server/parts_test.go:751,756`.
   - Ligar `sync` como `server.Group` no `Signer` (DNSSEC), como `SyncProvider` no `api.New`, e expor métricas de sincronização em `internal/metrics/` (`/metrics`).
   - Ligar o manipulador de `DNS UPDATE` + lookup de chave TSIG + `auth.Manager.Key` no servidor DNS de `cmd/udns-server`.
   - Suportar recarga de `sync.group_secret` / `sync.group_secret_previous` via `SIGHUP` (ou recarga segura documentada em `docs/sync.md` para troca sem parar o processo, garantindo queda < 5 s conforme `specs/008:153`).
2. **Grupo de desenvolvimento (`deploy/dev/` e `test/containers/`):**
   - Remover o `UDNS_SYNC_NEW_GROUP: "true"` temporário de `udns2` e `udns3` em `deploy/dev/docker-compose.yml` (mantendo apenas em `udns1`), de modo que `make dev-up` suba um grupo real de 3 servidores sincronizando entre si (`udns2` e `udns3` recebem a primeira cópia de `udns1` e ficam `healthy`/`synchronized`).
   - Atualizar `test/containers/` (`make containers`) para verificar os 3 servidores sincronizados de verdade (criar zona ou registro em `udns1` e confirmar resposta DNS em `udns2` e `udns3`).
3. **Documentação (`docs/`):**
   - Criar `docs/sync.md` (formação do grupo, porta 2054, TLS 1.3 + prova do segredo, troca de segredo sem parada, estados do servidor, retirada de servidor, limites e diagnóstico).
   - Criar `docs/acme.md` com exemplos completos e funcionais para clientes ACME comuns via API (token restrito ACME) e via DNS UPDATE (chave TSIG restrita), incluindo a orientação de apontar cada cliente sempre para o mesmo servidor (`specs/013:51,62`).
   - Atualizar `docs/docker.md` e `docs/api.md` removendo menções de "this version does not synchronize yet".

## Critérios de aceite

- [ ] `udns-server serve` executa sincronização real entre nós, encerra estado "em espera" após primeira cópia e serve DNS UPDATE com TSIG.
- [ ] `make dev-up` e `make containers` sobem 3 servidores (`udns1` novo grupo, `udns2`/`udns3` ingressando por primeira cópia) e propagam alterações entre si.
- [ ] Métricas de sincronização e estado aparecem em `/metrics` e `GET /status` / `GET /servers`.
- [ ] `docs/sync.md` e `docs/acme.md` publicados e consistentes com as specs.
- [ ] `make check` e `make containers` passam por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
