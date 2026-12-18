---
id: "209"
status: em-andamento
responsavel: agy/dados-209
reservada-em: 2026-12-18
papel: dados
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["198"]
arquivos:
  - internal/store/
---

# Corrigir `c.Previous` em `internal/store/edit.go` para `OpPut` fora de ordem (regressão pega por `make crash`)

## Contexto

Durante o `make check-full` de fechamento das fases F6/F7 sobre `020e4a5`, a etapa `make crash` detectou uma regressão determinística introduzida em `internal/store/edit.go:365-369` na tarefa 198 v2/v3:

```
crash: seed 11293769648108855966 (-seed 11293769648108855966 repeats the same steps)
crash: FAIL interruption 73, life 5 after 52 steps, seed 11293769648108855966: the confirmed batch 15 of server aea4d881c0c64057 (life 5 step 38): change 1, of zone z1.test., has the previous value nothing, not {"note":"899b833695ecb003"}
```

### Causa raiz
Antes da tarefa 198, `internal/store/edit.go` sempre decodificava `c.Previous` a partir de `r.value`:
```go
if c.Previous, err = e.store.decode(key, r.value); err != nil {
    return nil, err
}
```
Na tarefa 198 v2/v3, foi adicionado `if exists { ... }` ao redor dessa decodificação para evitar `Previous` fantasma em uma view órfã cujo `r.value` ainda não havia sido limpo.
Entretanto, quando um dono (`KindZone` com `View == ""`, ou `KindAccount`) recebe um `OpPut` fora de ordem antes do `OpCreate` chegar (logo `r.created.IsZero()` e `exists == false`, mas `r.value` já contém o valor do `OpPut`, ex. `{"note":"899b833695ecb003"}`), uma criação local subsequente (`OpCreate`) DEVE gravar `c.Previous = {"note":"899b833695ecb003"}` conforme `specs/007` e `test/crash/model.go:172-184` (`m.knew`). Com `if exists`, `c.Previous` ficou vazio (`nothing`)!

## O que fazer

1. **Corrigir `internal/store/edit.go:365-369`:**
   - Para itens sem view (`key.View == ""`): sempre decodificar `c.Previous` a partir de `r.value` (restaurando 100% do comportamento pré-198!).
   - Para itens de view nomeada (`key.View != ""`): decodificar `r.value` sempre que o estado em `r` NÃO for de uma view órfã (isto é, somente pular `r.value` quando `r.value` pertence a uma view tornada órfã pela exclusão/recriação da zona padrão — ex.: `def` não existe ou `r.version.Less(def.floor)`). Verificar também se `r.known(knownFloor)` / `r.value` de views órfãs após `voidNamedViews` já estão limpos e consistentes.
2. **Adicionar teste unitário determinístico em `internal/store/`:**
   - Testar explicitamente `OpPut` fora de ordem para `KindZone` (`View == ""`) seguido de `Commit` criando a zona -> confirmar que `batch.Changes[0].Previous` contém o valor do `OpPut` (e não vazio!).
   - Confirmar que todos os testes de views órfãs em `internal/store/views_test.go` continuam passando sem `Previous` fantasma!
3. **Reproduzir e aprovar a seed exata do `make crash`:**
   - Executar `go run ./test/crash -seed 11293769648108855966` (ou via `scripts/check-crash.sh` / binário `test/crash`) comprovando que a falha desaparece 100%, e rodar `make crash` completo!

## Critérios de aceite

- [ ] `internal/store/edit.go` preserva `c.Previous` em `OpPut` fora de ordem para `View == ""` e mantém proteção contra `Previous` fantasma de views órfãs.
- [ ] Novo teste unitário determinístico em `internal/store/` cobre o cenário de `OpPut` fora de ordem + `OpCreate`.
- [ ] Seed `11293769648108855966` e `make crash` completo passam 100%.
- [ ] `internal/store` cobertura `>= 90%` em Linux `-race`, `make check` aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
