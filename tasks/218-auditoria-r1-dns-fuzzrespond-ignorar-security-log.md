---
id: "218"
status: em-andamento
responsavel: agy/dns-218
reservada-em: 2026-12-18
papel: dns
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: ["211"]
arquivos:
  - internal/server/respond_test.go
  - internal/server/testdata/fuzz/FuzzRespond/
---

# Auditoria Pós-F7 (`dns`): aceitar `log.TypeSecurity` em `FuzzRespond` e versionar semente de regressão

## Contexto

Durante o `make check-full` em máquina ociosa sobre `61c434f`, todos os 38 passos anteriores (incluindo `compare`, `validate`, `crash`, `roles`, `load`, `sync`, `acme`, `backup`, `mcp`, `retention`, `mvp`, `views`, `dot-doh` e 20/21 alvos de fuzz) passaram, e apenas `FuzzRespond` falhou em `internal/server/respond_test.go:886`:

```
respond_test.go:886: [warn DNS UPDATE refused source={source 0  0 0} transport={transport 1 tcp 0 0} rcode={rcode 1 REFUSED 0 0} zone={zone 1 . 0 0} reason={reason 1 missing TSIG 0 0}]
```

A causa é idêntica à corrigida em `test/compare` pela tarefa 216: desde a tarefa 211 (`29ff45f`), mensagens `DNS UPDATE` sem TSIG ou com TSIG inválido emitem eventos legítimos em `log.TypeSecurity` (`specs/014:26`), enquanto `FuzzRespond` usa `&logs{}` para detectar apenas panics/erros internos (`log.TypeService`).

## O que fazer

1. Em `internal/server/respond_test.go`:
   - Fazer `FuzzRespond` ignorar registros de `log.TypeSecurity` ao verificar ausência de erros/panics no logger (ex.: usando um logger dedicado no fuzzer ou separando `serviceLines` em `logs`), mantendo a falha estrita em `log.TypeService` e qualquer outro tipo de log (ex.: panics recuperados).
   - Adicionar um teste unitário curto (ou caso no próprio arquivo) comprovando que `log.TypeService` ainda faz falhar a verificação usada por `FuzzRespond`, enquanto `log.TypeSecurity` é ignorado.
2. Versionar a semente de regressão gerada pelo fuzzer em `internal/server/testdata/fuzz/FuzzRespond/478380a5e6baf603`:
   ```
   go test fuzz v1
   []byte("00(0\x00\x01\x00\x00\x00\x00\x00\x00\x000000")
   bool(true)
   ```
   (e conferir que `test/check/ownership_test.go` e `scripts/check-ignored.sh` aprovam `internal/server/testdata/fuzz/FuzzRespond/...`).
3. Comprovar com:
   - `go test -race -run '^FuzzRespond$' ./internal/server/` (passando na semente de regressão)
   - `go test -fuzz='^FuzzRespond$' -fuzztime=90s ./internal/server/` (90s sem falhas!)
   - `make check` completo aprovado.

## Critérios de aceite

- [ ] `FuzzRespond` ignora `log.TypeSecurity` e mantém falha estrita para `log.TypeService`/panics.
- [ ] Semente de regressão em `internal/server/testdata/fuzz/FuzzRespond/` versionada e executada em `go test`.
- [ ] `go test -fuzz='^FuzzRespond$' -fuzztime=90s ./internal/server/` passa sem falhas.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
