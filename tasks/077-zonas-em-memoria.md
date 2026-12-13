---
id: "077"
status: aberta
responsavel:
reservada-em:
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: ["073", "076"]
arquivos: [internal/store/, CHANGELOG.md]
---

# Zonas em memória

## O que fazer

Montar as zonas a partir do banco no início e trocar a cópia de uma vez, só depois de o banco confirmar a gravação.
Leitura sem trava para as consultas, pela interface que `internal/server` define. Assinar mudanças (aviso aos demais pacotes).

## Critérios de aceite

- [ ] Leitores concorrentes nunca veem um lote pela metade (`-race`).
- [ ] 50 mil registros: tempo de início e memória medidos contra RNF-01, no relatório.
- [ ] Definition of Done (specs/002) atendida
