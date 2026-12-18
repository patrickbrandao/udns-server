---
id: "217"
status: em-andamento
responsavel: agy/api-217
reservada-em: 2026-12-18
papel: api
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["213"]
arquivos:
  - cmd/udns-server/sync_test.go
---

# Auditoria Pós-F7 (`api`): eliminar TOCTOU de `freePort` em `TestServeReloadSyncSecrets`

## Contexto

Durante o `make check-full` em máquina ociosa sobre `3f2076d`, `TestServeReloadSyncSecrets` falhou no container Linux com:

```
sync_test.go:473: serve ended with 1 before starting: udns-server serve: cannot start the sync service: sync.listen: listen tcp: bind: address already in use
```

A causa raiz é TOCTOU nas chamadas `freePort(t)` em `cmd/udns-server/sync_test.go:447-450` e `531-532`: as portas são liberadas antes de iniciar `ns1`, permitindo que conexões efêmeras (ou outros testes/sockets) ocupem `sync2`/`http2`/`sync3`/`http3` antes do `bind` de `ns2`/`ns3`.

## O que fazer

1. Em `cmd/udns-server/sync_test.go` (`TestServeReloadSyncSecrets`):
   - Substituir `freePort(t)` por `anyPort` (para `http.listen`) e `anySyncPort` (para `sync.listen`), que `helpers_test.go` intercepta para fazer bind atômico em `127.0.0.1:0` (zero TOCTOU).
   - Iniciar `ns1` primeiro, ler o endereço real de sincronização em `sync1 := fmt.Sprint(s1["sync"])`, e só então gravar `cfg2` (e depois `cfg3`) apontando `sync.peers` para `sync1`.
   - Conferir que a recarga por `SIGHUP` continua não emitindo `"configuration changes need a restart"` (pois `sync.listen` e `http.listen` permanecem idênticos no arquivo de configuração).
2. Comprovar estabilidade com `go test -race -count=20 -run '^TestServeReloadSyncSecrets$' ./cmd/udns-server/` e `make check` completo.

## Critérios de aceite

- [ ] `TestServeReloadSyncSecrets` não usa mais `freePort(t)` e passa `20/20` com `-race`.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
