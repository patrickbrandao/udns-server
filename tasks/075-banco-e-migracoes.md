---
id: "075"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [internal/store/, go.mod, go.sum, docs/, CHANGELOG.md]
---

# Banco SQLite, migrações e chave mestra

## O que fazer

Abrir e manter `udns.db` com `modernc.org/sqlite` (D-0025), com gravação durável a cada transação confirmada.

- Migrações numeradas, uma transação cada; cópia do banco antes de migrar; banco mais novo que o programa impede o início.
- Identidade do servidor sorteada no primeiro início. Permissões dos arquivos conforme specs/003.
- Cifra de segredos (AES-256-GCM, chave mestra, dado associado que prende o segredo ao item) e recusa de iniciar com a
  chave errada, com mensagem clara (D-0035).
- Um segundo processo na mesma pasta de dados é recusado. Disco cheio e erro de escrita viram erro, nunca pânico.

## Critérios de aceite

- [ ] Migração interrompida em qualquer ponto deixa o banco anterior utilizável.
- [ ] Uma cópia do banco, sem a chave mestra, não revela nenhum segredo (busca pelos bytes do segredo).
- [ ] Binários amd64 e arm64 seguem estáticos; tamanho e memória antes e depois no relatório.
- [ ] Definition of Done (specs/002) atendida
