---
id: "216"
status: em-andamento
responsavel: agy/revisor-216
reservada-em: 2026-12-18
papel: revisor
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["214"]
arquivos:
  - test/compare/
  - test/check/ownership_test.go
  - test/mvp/backup_secrets.go
  - test/dotdoh/scenarios.go
---

# Auditoria Pós-F7 (Rodada 1 — `revisor`, Onda B): aceitar `log.TypeSecurity` em `test/compare` e polimentos das revisões 205/214

## Contexto

Desbloqueio da tarefa **211 (`dns`)** (que passou a emitir eventos de segurança TSIG e DNS UPDATE em `log.TypeSecurity` conforme `specs/014:26`) e fechamento dos polimentos baixos das revisões 205 e 214.

## O que fazer

1. **[Desbloqueio da tarefa 211] `test/compare/servers.go:320` (`problems.Log`):**
   - `test/compare` envia intencionalmente 2 consultas `DNS UPDATE` sem TSIG (`test/compare/accepted.go:549, 564`), que agora emitem aviso legítimo na fila de segurança (`log.TypeSecurity`).
   - Em `test/compare/servers.go:320` (`func (p *problems) Log(t log.Type, level log.Level, msg string, fields ...log.Field)`): ignorar `t == log.TypeSecurity` (`if t == log.TypeSecurity { return }`), mantendo a falha estrita para `log.TypeService` e todos os demais tipos de log!
   - Adicionar teste unitário em `test/compare/` validando que `problems.Log` ignora `log.TypeSecurity` e continua registrando `log.TypeService`.

2. **[Polimentos baixos das revisões 205 e 214]:**
   - `test/dotdoh/scenarios.go:515, 555` (`waitNewCertSerialDoT` / `waitNewCertSerialDoH`) e `test/mvp/backup_secrets.go:207, 224` (`checkBackupCLIJSON`): evitar formatar `err=%!w(<nil>)` quando `err == nil` (formatar erro só quando `err != nil`).
   - `test/check/ownership_test.go`: detectar também sobreposição de prefixos aninhados entre papéis (ex.: `a/` vs `a/b/`) em `TestFileOwnership` / `TestOwnershipMatcherRejectsOrphans` e usar `git ls-files -z --cached --others --exclude-standard` em `listRepoFiles` para detectar também arquivos untracked não ignorados.

## Critérios de aceite

- [ ] `test/compare/servers.go` ignora `log.TypeSecurity` e mantém falha para `log.TypeService`, com teste unitário.
- [ ] Formatação sem `%!w(<nil>)` em `test/dotdoh/scenarios.go` e `test/mvp/backup_secrets.go`.
- [ ] `test/check/ownership_test.go` detecta sobreposição aninhada e arquivos untracked não ignorados.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
