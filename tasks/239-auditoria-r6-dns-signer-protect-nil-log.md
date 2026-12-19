# 239 — Auditoria R6 (dns): guarda `nil` para `s.log` em `Signer.protect`

- **Papel:** `dns`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/server/signer.go`
  - `internal/server/signer_test.go`

## Contexto

Achado baixo `6A Low #4` da Rodada 6 de auditoria pós-F7 (`D-0052`) sobre `v0.3.5` (`1a61bff`):

- Em `internal/server/signer.go:582`, `Signer.protect` chama `s.log.Log(...)` dentro de `recover()` sem checar `if s.log != nil`. Caso um `Signer` seja instanciado sem logger (`s.log == nil`) e ocorra panic em `f()`, o próprio `recover()` dispara um panic secundário por nil pointer dereference.

## O que fazer

1. Em `internal/server/signer.go` (`Signer.protect`), proteger a chamada de log com `if s.log != nil { ... }` (igual ao padrão de `respond.go:1105`), mantendo o comportamento intacto quando `s.log != nil` (e não deixando o panic escapar quando `s.log == nil`).
2. Adicionar teste unitário em `internal/server/signer_test.go` cobrindo `Signer.protect` com panic tanto com `s.log == nil` (sem panic secundário) quanto com `s.log != nil` (registrando o evento de erro).

## Critérios de aceite

- `go test -race -count=1 ./internal/server/...` passando integralmente.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
