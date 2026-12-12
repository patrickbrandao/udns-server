# D-0025 — SQLite embutido, sem CGO

Status: aceita
Data: 2026-12-11

## Contexto

Cada servidor guarda zonas, contas, histórico e chaves sem serviço extra.

## Decisão

SQLite com o driver `modernc.org/sqlite`. As respostas DNS saem da memória, não do banco.

## Motivo

Transações e consultas SQL em um arquivo local, mantendo o binário único.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Banco chave-valor embutido: índices para filtros e histórico escritos à mão.
- Arquivos em disco: difícil garantir um lote gravado por inteiro.
- PostgreSQL: contraria a instalação com um único daemon.

## Consequências

- Toda a zona precisa caber na memória do servidor.
