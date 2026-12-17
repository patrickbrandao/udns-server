---
id: "183"
status: em-andamento
responsavel: agy/dados-183
reservada-em: 2026-12-17
papel: dados
fase: F4
spec: specs/015-backup.md
depende-de: []
arquivos:
  - internal/backup/
  - docs/backup.md
---

# Fechar achados da revisão 176 em `internal/backup/` e `docs/backup.md`

## O que fazer

Corrigir todos os achados médios e baixos da revisão independente da tarefa 176 (`2b4bf06`):

1. **[Médio] Corrigir pulo de 1 dia no agendador quando `backup.schedule` + jitter cruza `00:00 UTC` (`internal/backup/scheduler.go:514-525`):**
   - Calcular o próximo slot a partir do **slot base nominal** do dia anterior (`prevSlotBase`, pré-jitter) em vez da data UTC de `prevRun` (pós-jitter), garantindo intervalo de ~24h (e nunca 48h) quando ex. `schedule = 23:50 UTC` e jitter `+20m` cruza a meia-noite.
   - Adicionar teste `TestSchedulerMidnightRollover` provando que `23:50 UTC` + `+20m` no dia 17 agenda o próximo backup para o dia 19 `00:10 UTC` (~24h depois, e não dia 20 / 48h).
2. **[Médio] Contabilizar `cur.Value` em `estimateEditItemSize` durante `RestoreZone` (`internal/backup/restore.go:377-389, 498-545`):**
   - Incluir o tamanho do valor anterior (`cur.Value`, além da chave e `it.Value`) no cálculo de tamanho de lote em `RestoreZone` para que deleções/atualizações de RRsets grandes respeitem `store.MaxBatchSize` (`1 MiB`) sem falhar com `the batch is larger than 1 MB`.
   - Adicionar teste `TestRestoreZoneLargePreviousDeletion` (ex.: 45 RRsets TXT de ~28 KiB deletados em zona existente, > 1 MiB de `previous`) provando sucesso em múltiplos lotes.
3. **[Médio] Alinhar códigos de aviso em `Scheduler.Status()` e `docs/backup.md` com `openapi.yaml` (`internal/backup/scheduler.go:586-604`, `docs/backup.md:49,80`):**
   - Usar exclusivamente os códigos do contrato OpenAPI (`backup_disabled` e `backup_failed`, detalhando se local ou S3 na mensagem de erro/detalhe), atualizando `docs/backup.md` e os testes de `scheduler_test.go`.
4. **[Baixo] Endurecimentos em `format.go` e `s3.go`:**
   - Truncamento UTF-8 seguro em `serverName` (`internal/backup/format.go:322-324`) sem gerar sequência UTF-8 inválida em strings multibyte > 255 bytes; limpar `gzBuf.Bytes()` com `clear(...)` em `sealBackup` (`format.go:332-341`).
   - Rejeitar explicitamente `u.User != nil`, `u.RawQuery != ""` e `u.Fragment != ""` / `strings.Contains(endpoint, "#")` em `NewS3Client` (`internal/backup/s3.go:71-74`), com teste unitário.

## Critérios de aceite

- [ ] Todos os 3 achados médios e endurecimentos baixos corrigidos e cobertos por testes dedicados.
- [ ] `make check` passa por inteiro (`internal/backup >= 85%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
