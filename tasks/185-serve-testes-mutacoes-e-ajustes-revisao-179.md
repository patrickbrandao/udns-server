---
id: "185"
status: em-andamento
responsavel: agy/api-185
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos:
  - cmd/udns-server/f4.go
  - cmd/udns-server/local.go
  - cmd/udns-server/f4_test.go
---

# Fechar achados de cobertura e mutações da revisão 179 em `cmd/udns-server/`

## O que fazer

Corrigir todos os achados médios e baixos registrados na revisão independente da tarefa 179 (`455dbe8`):

1. **[Médio] Matar as 3 mutações sobreviventes e fechar lacunas de cobertura em `cmd/udns-server/f4_test.go`:**
   - **Mutação `OnSwitchChange: nil` (`cmd/udns-server/api.go:198`):** testar `PUT /api/v1/query-log` e `PUT /api/v1/debug` contra `serve` comprovando que o `Responder` DNS passa a gravar em `query.log` e `debug.log` (e para ao desligar) em tempo real via API (sem passar por `udns.sock`).
   - **Mutação `OnDebug: nil` (`cmd/udns-server/parts.go:189`):** em `TestServeQueryLogAndDebug` (ou novo teste), verificar explicitamente `"protocol":"dns"` em `debug.log` tanto para `"direction":"request"` quanto `"direction":"response"`.
   - **Mutação `path.Clean` em `siteHandler` (`cmd/udns-server/api.go:175`):** em `TestServeMCP`, enviar requisições reais para `/./mcp`, `/x/../mcp` e `/mcp/` (usando request cru ou `http.Client` preservando caminho) comprovando que todas chegam ao handler MCP (e não caem na página web).
   - **Cobertura de `trackedDatabase.Restore` (`f4.go:33`), `retentionOptions` (`f4.go:126`) e `apiBackupStatus` (`f4.go:202`):**
     - Acionar `POST /api/v1/zones/{zone}/restore` (ou MCP `restore`) contra `serve` e comprovar incremento em `udns_edits_total`.
     - Testar `retentionOptions` com `s.sync != nil` (`PeerConfirmed`) e `MissingPrivate` (`ProtectedBatches`).
     - Testar `apiBackupStatus` expondo `backup_failed` em `GET /status` quando backup falha.
2. **[Baixo] Ajustes em `cmd/udns-server/local.go` e `cmd/udns-server/f4.go`:**
   - Em `buildCLIStatus` (`local.go:417-421`), só emitir `no_administrator` quando `!res.Waiting` (servidor aguardando primeira cópia ainda receberá administradores no snapshot).
   - Em `startLocal` (`local.go:82-87`), remover `udns.sock` residual de crash anterior (já com o lock do banco adquirido, `specs/004:58`) antes de `listenLocal`, e atualizar a mensagem de aviso para citar os comandos locais da CLI (não apenas `"admin reset-password"`).
   - Em `startRetention` (`f4.go:117-120`), encerrar `rs.Stop()` em goroutine respeitando `stopCtx.Done()` (igual `startBackup` em `f4.go:189-197`), evitando prender o shutdown caso E/S de disco esteja lenta.

## Critérios de aceite

- [ ] Todas as 3 mutações antes sobreviventes (`OnSwitchChange: nil`, `OnDebug: nil` e remoção de `path.Clean` em `siteHandler`) agora falham nos testes de `cmd/udns-server/`.
- [ ] `trackedDatabase.Restore`, `retentionOptions` (com `sync`/`MissingPrivate`) e `apiBackupStatus` (`backup_failed`) cobertos; ajustes em `local.go` e `f4.go` aplicados e testados.
- [ ] `make check` passa por inteiro (`cmd/udns-server >= 87%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
