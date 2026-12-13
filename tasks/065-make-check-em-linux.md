---
id: "065"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [test/containers/, scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# make check em uma máquina Linux

## O que fazer

Relatado pelo implementador da 060 (commit `19c6daf`). Critério de aceite da specs/002: "`make check` roda do início ao
fim em uma máquina com Go, Node.js e Docker".

1. **Média.** Em Linux, a etapa `orphans` (`scripts/check-go-files.sh`) reprova `test/containers/probe/ipc_other.go`, que
   tem `//go:build !linux`: nenhum alvo verificado ali o compila. Faça a etapa passar em Linux sem deixar de acusar, nas
   duas máquinas, um arquivo que nenhum alvo compila.
2. Rode as demais etapas em Linux e corrija o que mais impedir. A revisão da 060 pode trazer outros casos.

## Critérios de aceite

- [ ] `make check` passa do início ao fim em Linux, com o Docker acessível, e em macOS. Se alguma etapa não puder ser
      executada em Linux neste ambiente, o relatório diz qual e por quê.
- [ ] Um arquivo Go que nenhum alvo compila reprova em macOS e em Linux, com caso no autoteste.
- [ ] Nenhuma verificação é afrouxada nem ganha exceção permanente por nome de arquivo.
- [ ] Definition of Done (specs/002) atendida
