---
id: "226"
status: em-andamento
responsavel: agy/revisor-226
reservada-em: 2026-12-18
papel: revisor
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - docs/performance.md
  - scripts/check-views.sh
  - test/views/main.go
  - test/views/views_test.go
---

# Auditoria Pós-F7 (Rodada 3 — `revisor`): registrar `v0.3.2` em `docs/performance.md` e cobrir `master.key`/`main_boot` no scan `C-05` de `make views`

## Contexto

Fechamento dos 2 achados Baixos (`3D B-01` e `3D B-02`) da Rodada 3 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `revisor`.

## O que fazer

1. **[Baixo — 3D B-01] `docs/performance.md`:**
   - Adicionar registro objetivo da validação de `v0.3.2` (`3af9b74` `make check-full` completo em máquina ociosa: `39/39` etapas aprovadas em `42m24s`, `21/21` alvos de fuzz com `0` falhas e `7,044` entradas no corpus, seguido de `make check` completo em `49a337c`/`7c97c26`).
   - Manter 100% em inglês e sem links quebrados.

2. **[Baixo — 3D B-02] Ampliar `master.key` e `main_boot` no scan `C-05` de `make views` (`scripts/check-views.sh`, `test/views/main.go`, `test/views/views_test.go`):**
   - Passar também `VIEWS_SECRET_MAIN_BOOT` na chamada in-container (`scripts/check-views.sh:312`).
   - Suportar flag repetível `-secret-file label=/path/to/file` em `test/views/main.go` (`scan-secrets`), copiando o `master.key` de cada servidor da suíte (`upgrade`, `main`, `nogeo`, `sync1..3`, `bench`) em `scripts/check-views.sh` para um arquivo temporário (modo `0600`, limpo no `clean()`) e varrendo `/data/logs` + `docker logs` contra todos os `master.key` literais (sem jamais ecoar o conteúdo em caso de erro!).
   - Adicionar teste unitário em `test/views/views_test.go` provando que `-secret-file` detecta vazamento de `master.key` em `docker-logs` sem ecoar o segredo.
   - Comprovar rodando `go test -race ./test/views/...`, `make views` (0 sobras Docker) e `make check` completo.

## Critérios de aceite

- [ ] `docs/performance.md` registra `v0.3.2` (`3af9b74`), 100% em inglês.
- [ ] `make views` varre `/data/logs` e `docker logs` contra todos os segredos nomeados (incluindo `main_boot`) e todos os `master.key` dos contêineres da suíte, com teste unitário.
- [ ] `make views` e `make check` completos aprovados; tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
