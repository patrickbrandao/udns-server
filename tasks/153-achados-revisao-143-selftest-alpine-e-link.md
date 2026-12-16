---
id: "153"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["142"]
arquivos: [test/check/selftest.sh]
---

# Achados da revisão da 143 — selftest sob BusyBox ls e interface.at link simbólico

Achados da revisão independente da tarefa 143 (`94f7b5e`). Nenhum defeito no produto nem nos scripts de segurança (`check-folder.sh`, `release.sh`).

## O que fazer

1. **Média (`test/check/selftest.sh:2715-2721` e `:2837-2848`):** em `folders_that_others_write`, quando o sistema Linux usa BusyBox `ls` (ex.: Alpine Linux) e grupo privado, `scripts/check-folder.sh` recusa corretamente modo `770` (porque `ls` não informa ACLs), mas `selftest.sh` esperava `private` olhando apenas `command -v getent` e `[ "$(id -gn)" = "$(id -un)" ]`. Alinhar a expectativa de `selftest.sh` com `ls_shows_acl` (GNU coreutils `ls`) tanto no caso `770` quanto no bloco POSIX ACL.
2. **Baixa (`test/check/selftest.sh:3190-3221`):** em `case_release_leftovers`, adicionar caso onde o próprio arquivo `interface.at` é um link simbólico (garantindo que remover `&& [ ! -L "$1/interface.at" ]` em `scripts/release.sh:166` reprove no autoteste).

## Critérios de aceite

- [ ] `folders_that_others_write` passa em Alpine Linux (BusyBox `ls`, usuário não-root com grupo privado), em Debian Linux e em macOS.
- [ ] Remover `&& [ ! -L "$1/interface.at" ]` em `scripts/release.sh:166` reprova em `release-leftovers`.
- [ ] Definition of Done (specs/002) atendida
