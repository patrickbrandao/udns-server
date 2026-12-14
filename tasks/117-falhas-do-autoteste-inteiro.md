---
id: "117"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-14
papel: revisor
fase: F1
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [test/, scripts/, cmd/udns-server/deps_test.go, docs/development.md, CHANGELOG.md]
---

# Falhas do autoteste inteiro

O autoteste inteiro em `8620adc` (2026-12-14, primeira execução completa desde a 069) reprovou dois pontos. Segura a 0.0.2.

## O que fazer

1. **`TMPDIR` com barra dupla reprova `make check`** (caso `cache-growth`): o macOS entrega `TMPDIR` terminado em `/`, e o autoteste monta
   `.../T//udns-selftest...`. `walkWrites` e `execRecords` (`test/containers/probe/main.go`) e `loadImports` (`cmd/udns-server/deps_test.go`) cortam o prefixo
   da raiz sem normalizá-la, e o prefixo não bate com os caminhos de `filepath.WalkDir`. Reprovam `TestLoadImports`, `TestWalkWrites`,
   `TestWalkUnreadableFolder`, `TestRunScan`, `TestExecRecords` e `TestScanEnv`. Reproduzido com `TMPDIR="$dir//tt"`; com uma barra só, passam.
   Corrigir nas funções, não só no autoteste, com teste de raiz não normalizada. Procurar o mesmo corte em outros lugares.
2. **`release-git-programs`**: `"post-checkout " does not run with Git, so it proves nothing`, só com a configuração em `HOME`; com a do repositório,
   roda. Na entrega da 115 o caso passou sozinho. Achar a causa (estado deixado por um caso anterior, ordem ou acaso) e corrigir sem tirar
   a conferência: sem ela, o caso não prova que `make dist` deixa de executar esse gancho.

## Critérios de aceite

- [ ] Os seis testes passam com `TMPDIR` normal, terminado em barra, com barra dupla e por link simbólico.
- [ ] `release-git-programs` e `cache-growth` passam, e o primeiro também depois dos casos que vêm antes dele na ordem de `--list`.
- [ ] Qualquer outra falha da mesma execução do autoteste, informada pela sessão principal, está corrigida.
- [ ] Definition of Done (specs/002) atendida
