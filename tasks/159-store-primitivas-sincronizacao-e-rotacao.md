---
id: "159"
status: em-andamento
responsavel: agy/dados-159
reservada-em: 2026-12-16
papel: dados
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/store/migrations/0005_sync_state.sql
  - internal/store/migrate.go
  - internal/store/migrate_test.go
  - internal/store/store.go
  - internal/store/apply.go
  - internal/store/batch.go
  - internal/store/read.go
  - internal/store/snapshot.go
  - internal/store/snapshot_test.go
  - internal/store/sync_state_test.go
---

# Primitivas de sincronização no banco e endurecimento da rotação de cópias

## O que fazer

Preparar o `internal/store` para o motor de sincronização da F3 (`specs/008-sincronizacao.md`, `specs/007-armazenamento.md` e `specs/004-dados-e-retencao.md`):

1. **Migração `0005_sync_state.sql` e metadados locais (`specs/004` linha 25):**
   - Adicionar colunas locais na tabela `server` (nunca sincronizadas):
     - `group_id BLOB` (NULL até o grupo ser iniciado ou ingressado; 16 bytes quando definido);
     - `first_copy_done INTEGER NOT NULL DEFAULT 0 CHECK (first_copy_done IN (0, 1))` (persiste se a primeira cópia já foi concluída, de modo que um reinício no meio da primeira cópia mantém o servidor em estado "em espera" respondendo `SERVFAIL`).
   - Migração de bancos existentes que já têm dados locais (lotes ou itens) deve marcar `first_copy_done = 1` ou permitir compatibilidade coerente sem perder estado; bancos recém-criados começam com `group_id = NULL` e `first_copy_done = 0`.
   - Métodos em `Store`: `GroupID() ([]byte, bool)`, `InitGroup(ctx, groupID []byte)` (sorteia 16 bytes se vazio, idempotente se igual, erro explícito `ErrWrongGroup` se já pertence a outro grupo), `FirstCopyDone() bool`, `MarkFirstCopyDone(ctx) error`.
2. **Achado médio da revisão 158 em `internal/store/migrate.go:107-135`:**
   - Rotacionar cópias excedentes `udns.db.schema-<n>` (`< current`, mantendo `keptCopies = 2`) também na abertura quando `from == len(migrations)`, eliminando a janela rara de `SIGKILL` entre o commit da última migração e `rotateCopies`. Cobrir em `internal/store/migrate_test.go`.
3. **Aplicação de vários lotes por transação (`Store.ApplyBatches`):**
   - Implementar `ApplyBatches(ctx context.Context, batches []Batch) ([]Result, error)` que aplica uma sequência de lotes em uma única transação SQLite e remonta/publica as zonas afetadas uma única vez ao fim (conforme `tasks/ESTADO.md`: "Para recuperar milhares de lotes, aplicar vários por transação"), preservando exatamente a semântica de `Apply` (versões, conflitos, CNAME, `Ahead`/`ErrTooFarAhead`, `PrivateOmitted`, lotes repetidos ignorados, detecção de lote com a identidade do próprio servidor e sequência não criada por ele via erro próprio `ErrDuplicateServerID` / `specs/008:77-79`).
4. **Cópia completa (`snapshot`) exportação e importação (`specs/008:60-61,87-89`):**
   - `Store.ExportSnapshot(ctx context.Context, emit func(SnapshotChunk) error) error`: exporta de forma consistente (numa única visão de leitura) o resumo `Received`, itens vigentes (incluindo `Created`, marca de segredo ausente e parte sigilosa decifrada para o canal TLS), marcas de exclusão, reserva (`reserved`), conjuntos descartados (`dropped_rrset`) e histórico disponível, em pedaços limitados abaixo de 4 MB.
   - `Store.ImportSnapshot(ctx context.Context, chunks []SnapshotChunk) error` (ou interface streaming com aplicação atômica em transação): importa a cópia completa aplicando regras de convergência (sem regredir o que já for mais novo), preservando `Created`, marca de segredo ausente e reserva, marcando alterações de itens com reserva cheia (`specs/008:88-89`), reconstruindo e publicando as zonas em memória e marcando `first_copy_done = 1` ao finalizar.
5. **Serialização explícita de fio (wire) para lotes e snapshots (`tasks/ESTADO.md`):**
   - Fornecer helpers explícitos (ex.: `MarshalWireBatch` / `UnmarshalWireBatch` e `MarshalWireSnapshot` / `UnmarshalWireSnapshot`) que transmitem intencionalmente `Created`, `PrivateOmitted` e a parte sigilosa `Private` para o canal TLS (mantendo o JSON padrão de `Private` protegido contra vazamento acidental).
6. **Cobertura e testes:**
   - Manter `internal/store` >= 90% de cobertura em Linux, testar com `-race`, incluir testes de convergência (snapshot vs replay de lotes em ordens variadas), identidade duplicada, grupo errado, interrupção antes de `MarkFirstCopyDone`, rotação em `from == len(migrations)` e mutações.

## Critérios de aceite

- [ ] `GroupID`, `InitGroup` (com recusa de grupo diferente), `FirstCopyDone` e `MarkFirstCopyDone` persistidos em `0005_sync_state.sql`.
- [ ] `migrate.go` rotaciona cópias excedentes mesmo quando `from == len(migrations)`, com teste unitário.
- [ ] `ApplyBatches` aplica múltiplos lotes numa transação e detecta identidade duplicada / cópia antiga restaurada.
- [ ] `ExportSnapshot` e `ImportSnapshot` preservam itens, `Created`, marcas de exclusão, segredos ausentes, reserva, histórico disponível e resumo, chegando ao mesmo estado da aplicação dos lotes.
- [ ] Serialização explícita de fio transmite `Created`, `PrivateOmitted` e `Private` sem enfraquecer a proteção do JSON comum de `Private`.
- [ ] `make check` passa por inteiro (cobertura `internal/store >= 90%`) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
