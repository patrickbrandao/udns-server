---
id: "187"
status: em-andamento
responsavel: agy/dados-187
reservada-em: 2026-12-17
papel: dados
fase: F4
spec: specs/014-logs-e-metricas.md
depende-de: ["173"]
arquivos:
  - internal/store/ops.go
  - internal/store/ops_test.go
---

# Adicionar `RecordAccessBatch` em `internal/store` para gravação em lote de `access_log`

## Contexto

No `make check-full` de fechamento da F4 em `9b2784e`, `make load` (`zones500-1g-mixed`) acusou regressão real nas leituras da API (`api_read_ratio=93.08 > max 65.00`, `p50=4.37ms`). A causa raiz é que `internal/api` chama `Store.RecordAccess` sincronamente em cada requisição HTTP (`GET`), gerando uma transação SQLite `synchronous=FULL` (`fsync`) por leitura e serializando leituras atrás do write-lock do banco.

Para permitir que `internal/api` grave `access_log` em lotes assíncronos (tarefa 188) sem perder atomicidade nem semântica de `specs/014:32`, `internal/store` precisa expor `RecordAccessBatch`.

## O que fazer

1. Em `internal/store/ops.go`, adicionar `func (s *Store) RecordAccessBatch(ctx context.Context, entries []AccessEntry) error`:
   - Validar todas as entradas **antes** de gravar (mesmas regras de `RecordAccess`: `Method != ""`, `Route != ""`, `Status` em `100..599`; caso contrário retornar `ErrInvalidInput` sem gravar nenhuma linha).
   - Se `len(entries) == 0`, retornar `ErrClosed` se o store estiver fechado (ou checar `s.update`/estado fechado de forma consistente com `ApplyBatches` / `RecordAccess`) ou `nil` quando aberto sem abrir transação desnecessária.
   - Preencher `Time` com `s.now().UTC()` quando zero (ou `e.Time.UTC()` quando preenchido).
   - Inserir todas as entradas na tabela `access_log` em **uma única transação `s.update(ctx, ...)`**, preservando a ordem do slice (IDs crescentes na ordem recebida).
   - Garantir atomicidade (em caso de erro no meio da transação, nada é gravado) e retorno de `ErrClosed` quando fechado.
2. Em `internal/store/ops_test.go`, cobrir `RecordAccessBatch` com testes `-race`:
   - Lote de várias entradas gravado em ordem e listado via `ListAccess` (mais recente primeiro);
   - Lote vazio (`nil` e `[]AccessEntry{}`);
   - Entrada inválida no meio do lote retorna `ErrInvalidInput` e não grava nenhuma das entradas anteriores (atomicidade);
   - Store fechado retorna `ErrClosed`;
   - Verificar que `access_log` gravado via `RecordAccessBatch` continua local (não sincroniza nem entra em backup).

## Critérios de aceite

- [ ] `RecordAccessBatch` grava N entradas em 1 única transação SQLite em ordem preservada.
- [ ] Cobertura de `internal/store` mantida acima do mínimo (`>= 90%`) e testes `-race` passando.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
