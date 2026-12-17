---
id: "170"
status: em-andamento
responsavel: agy/api-170
reservada-em: 2026-12-16
papel: api
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - cmd/udns-server/sync.go
  - cmd/udns-server/sync_test.go
  - docs/cli.md
  - docs/metrics.md
  - docs/configuration.md
---

# Testes de `waiting`/`Group` em `cmd/udns-server` e limpeza de docs da F3 (achados da revisão 163)

## O que fazer

Fechar os achados da revisão independente da tarefa 163 (`437a60a`):

1. **[Médio] Cobrir guarda `waiting` em `tsigKeyLookup` com chave válida persistida no banco (`cmd/udns-server/sync_test.go`):**
   - Em `TestReloadSyncAndTSIGLookupEdgeCases` (ou teste dedicado), persistir uma chave TSIG válida no `store` e comprovar que `LookupTSIGKey` retorna `false` enquanto `h.SetWaiting(true)` e retorna `true` assim que `h.SetWaiting(false)`.
   - Confirmar que remover a guarda `l.health != nil && l.health.Waiting()` em `cmd/udns-server/sync.go:209` faz o teste falhar.
   - Cobrir também caso explícito de `PrivateMissing == true` em `tsigKeyLookup` e (se duas chaves TSIG com o mesmo `data.Name` existirem na mesma zona após partição, com uma expirada/sem segredo e outra válida) continuar o loop em vez de abortar no primeiro item inválido (`cmd/udns-server/sync.go:234-242`).
2. **[Médio] Cobrir ligação de `SignerOptions.Group` em `cmd/udns-server/` (`cmd/udns-server/sync_test.go`):**
   - Adicionar teste em `cmd/udns-server/` provando que `s.sync` é efetivamente ligado a `SignerOptions.Group` no `Signer` DNSSEC (ex.: em um servidor com peer desconectado/não resolvido, uma transição DNSSEC que depende de `Group.Received`/`Group.Served` fica bloqueada enquanto o peer não confirma e só avança quando `Group` confirma — de modo que omitir `Group: group` em `cmd/udns-server/parts.go:152-156` faça o teste falhar).
3. **[Baixo] Atualizar documentação remanescente pré-F3 (`docs/cli.md`, `docs/metrics.md`, `docs/configuration.md`):**
   - `docs/cli.md`: remover `"This version does not synchronize yet, so the wait has no end."`, incluir `"sync"` na tabela do registro `started`, incluir `sync.group_secret` e `sync.group_secret_previous` na lista do `SIGHUP`.
   - `docs/metrics.md`: atualizar a nota pré-F3 (linha ~140) e documentar todas as métricas `udns_sync_*` expostas por `internal/metrics/sync.go`.
   - `docs/configuration.md`: confirmar que a tabela/seção de recarga em `SIGHUP` reflete `sync.group_secret` e `sync.group_secret_previous`.

## Critérios de aceite

- [ ] Mutações em `l.health.Waiting()` (`sync.go:209`) e em `Group: group` (`parts.go:152-156`) são mortas pelos testes de `cmd/udns-server/`.
- [ ] `docs/cli.md`, `docs/metrics.md` e `docs/configuration.md` consistentes com a F3.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
