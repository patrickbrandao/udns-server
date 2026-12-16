---
id: "158"
status: em-andamento
responsavel: agy/revisor-158
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/007-armazenamento.md
depende-de: []
arquivos:
  - test/crash/check.go
  - test/crash/files.go
  - test/crash/run.go
  - test/crash/crash_test.go
---

# Atualizar `checkSchemaCopy` em `test/crash` para rotação de cópias com mais de 2 migrações

## O que fazer

Na verificação de fechamento da F2 (`make check-full` em `0076ab5`), todas as etapas até `validate` passaram (`make check` 22/22, `vuln-full`, `store-norace`, `web-browser`, `containers`, `compare`, `validate`), e a etapa `crash` falhou em:

```
crash: seed 12246278761990875283 (-seed 12246278761990875283 repeats the same steps)
crash: FAIL interruption 319, life 22 after 0 steps, seed 12246278761990875283: the schema was migrated without a copy of the database
```

Causa raiz confirmada na pasta da falha:
- O banco agora possui 4 migrações (`0001` a `0004`), e `specs/004-dados-e-retencao.md` / `internal/store/migrate.go` mantêm no máximo `keptCopies = 2` cópias `udns.db.schema-<n>` (rotacionando as mais antigas ao concluir uma migração).
- Quando `life` (com `old = true`, iniciando em `user_version = 1`) é interrompida por `SIGKILL` após `1 -> 2` (deixando `.schema-1`) e depois após `2 -> 3` (deixando `.schema-2` e `user_version = 3` no WAL), ao abrir a cópia em `r.verify` o banco migra `3 -> 4`, cria `udns.db.schema-3` e `rotateCopies(3)` remove legitimamente `udns.db.schema-1` (mantendo `.schema-2` e `.schema-3`).
- `checkSchemaCopy` (`test/crash/check.go:390-411`, `test/crash/files.go:21`) ainda exige fixamente `udns.db.schema-1` (escrito na F1, quando só havia 2 migrações).

1. Atualizar `checkSchemaCopy` (e `files.go` / `run.go` se necessário) para validar corretamente as cópias de migração `udns.db.schema-<n>` conforme `specs/004` e `specs/007`:
   - Deve existir ao menos uma cópia `udns.db.schema-<n>` com `1 <= n < versão atual` (e especificamente a cópia correspondente à versão de partida da última migração concluída, quando aplicável);
   - Quando a migração termina, o número de cópias mantidas não deve violar a rotação (`<= 2` cópias);
   - Toda cópia `udns.db.schema-<n>` presente na pasta deve passar em `checkIntegrity`, ter `PRAGMA user_version == n` e `count(*) FROM server == 1`.
2. Adicionar cobertura unitária em `test/crash/crash_test.go` (inclusive o cenário com `.schema-2` + `.schema-3` após rotação de `.schema-1`, ausência de cópia, cópia corrompida, versão incorreta e excesso de cópias).
3. Provar o cenário real:
   - Reproduzir `test/crash` com `-seed 12246278761990875283` e confirmar que agora passa integralmente.
   - Rodar `make crash` completo e confirmar sucesso.
   - Plantar mutação temporária em `internal/store/migrate.go` (pular `copyDatabase`) e confirmar que `test/crash` / `checkSchemaCopy` continua reprovando, revertendo a mutação em seguida.

## Critérios de aceite

- [ ] `test/crash` passa com `-seed 12246278761990875283` e `make crash` passa por inteiro.
- [ ] Testes unitários cobrem rotação de cópias (`schema-2`/`schema-3` sem `schema-1`), falta de cópia, integridade e versão errada.
- [ ] Mutação que desativa `copyDatabase` em `internal/store/migrate.go` é detectada e revertida.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
