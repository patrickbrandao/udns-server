---
id: "080"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/007-armazenamento.md
depende-de: ["085"]
arquivos: [test/, scripts/, Makefile, docs/development.md, CHANGELOG.md]
---

# Interrupção do processo durante a gravação

## O que fazer

Processo de verdade gravando lotes, morto com SIGKILL em pontos aleatórios e reaberto, muitas vezes, com semente
registrada. Depois de cada reinício: todo lote confirmado está inteiro, nenhum está pela metade, a última versão vista não
regrediu e a zona em memória bate com o banco. Entra no `make check-full`.

## Critérios de aceite

- [ ] Pelo menos 500 interrupções, com a distribuição dos pontos atingidos no relatório.
- [ ] Uma gravação propositalmente dividida em duas transações é acusada.
- [ ] Definition of Done (specs/002) atendida
