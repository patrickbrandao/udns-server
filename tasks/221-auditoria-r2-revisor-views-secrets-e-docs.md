---
id: "221"
status: em-andamento
responsavel: agy/revisor-221
reservada-em: 2026-12-18
papel: revisor
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - docs/development.md
  - docs/performance.md
  - test/views/main.go
  - test/views/views_test.go
  - scripts/check-views.sh
---

# Auditoria Pós-F7 (Rodada 2 — `revisor`): ampliar scan de segredos em `make views` e atualizar `docs/development.md` e `docs/performance.md`

## Contexto

Fechamento dos achados Baixos `2D #4`, `2D #6b` e `2D #8` da Rodada 2 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `revisor`.

## O que fazer

1. **[Baixo — 2D #8] Expandir scan de segredos `C-05` em `test/views/main.go` e `scripts/check-views.sh`:**
   - Atualmente `make views` varre apenas `/data/logs` do contêiner `main` sem inspecionar `docker logs` (`stdout` padrão de `log.service`) nem as senhas/segredos rotacionados (`main_perm`, `sync_secret`, `sync_perm`, `nogeo_perm`).
   - Em `scripts/check-views.sh`, exportar os logs (`docker logs`) de todos os contêineres da suíte `views` para um diretório temporário (ou passar via subcomando `scan-secrets`) e varrer TANTO `/data/logs` quanto `docker logs` contra todas as senhas e segredos usados na suíte (`UDNS_ADMIN_PASSWORD`, `main_perm`, `sync_secret`, `sync_perm`, `nogeo_perm` e `UDNS_SYNC_GROUP_SECRET` quando não vazios).
   - Atualizar/adicionar teste unitário em `test/views/views_test.go` cobrindo o scan de múltiplos segredos e falhando se qualquer um vazar.
   - Comprovar rodando `make views` (em contêineres reais) e `go test -race ./test/views/...`.

2. **[Baixo — 2D #4] `docs/development.md:1218`:**
   - Remover a referência obsoleta a *"when a pending future-phase route starts answering something other than `404 route_not_found`"* (todas as 48 rotas de F1–F7 estão ativas e `pendingOperations` está vazio).

3. **[Baixo — 2D #6b] `docs/performance.md`:**
   - Acrescentar registro objetivo da verificação de pós-F7 (`v0.3.1`, commit `b3dd8f8`): `make check-full` completo (`39/39` etapas aprovadas em 42m39s, incluindo `views` RNF-01 `11.185 QPS`, `99.95% <= 5 ms`, `45.1 MiB` RAM) e fuzzing contínuo de 1 hora (`21/21` alvos × `342 s`, `169.088.035` execuções, incluindo `FuzzParseMMDB` `9.50M` e `FuzzRespond` `3.51M`, `0` falhas).

## Critérios de aceite

- [ ] `make views` varre `/data/logs` e `docker logs` de todos os contêineres da suíte contra todos os segredos/senhas usadas, com teste unitário.
- [ ] `docs/development.md:1218` e `docs/performance.md` atualizados, 100% em inglês e sem links quebrados.
- [ ] `make views` e `make check` completos aprovados; tarefa removida no commit da entrega.
- [ ] Definition of Done (`specs/002`) atendida.
