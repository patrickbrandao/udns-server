---
id: "230"
status: em-andamento
responsavel: agy/revisor-230
reservada-em: 2026-12-18
papel: revisor
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - docs/performance.md
  - docs/development.md
---

# Auditoria Pós-F7 (Rodada 4 — `revisor`): registrar `v0.3.3` em `docs/performance.md` e atualizar exemplos `0.3.4` em `docs/development.md`

## Contexto

Fechamento dos polimentos documentais baixos (`4D B1` e `4D B2`) da Rodada 4 da Auditoria Pós-F7 (`D-0052`) em arquivos do papel `revisor`.

## O que fazer

1. `docs/performance.md`: adicionar entrada objetiva da validação de `v0.3.3` (`6faf709` / `89fa33f`: `make check-full` completo em máquina ociosa em `42m59s`, `39/39` etapas aprovadas, `21/21` alvos de fuzz com `0` falhas e `7,110` entradas no corpus, `make views` `11,185 qps` / `99.94% <= 5 ms` / `43.4 MiB` RAM / `28` segredos com `0` vazamentos).
2. `docs/development.md:861,863,869,973-974,984-985`: atualizar exemplos ilustrativos `0.3.0` de `make dist` / `make image` para `0.3.4`.

## Critérios de aceite

- [ ] `docs/performance.md` e `docs/development.md` atualizados, 100% em inglês e sem links quebrados.
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
