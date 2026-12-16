---
id: "154"
status: em-andamento
responsavel: api
reservada-em: 2026-12-16
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [internal/api/history.go, internal/api/history_test.go, internal/api/bench_test.go, docs/api.md, CHANGELOG.md]
---

# Latência de GET /zones/{zone}/history com lotes grandes em zona de 49 mil conjuntos

Defeito real de desempenho descoberto pela tarefa 131 (`revisor`) no cenário `zone49k` (1 zona com 49.000 conjuntos, DNSSEC NSEC3, contêiner com `--cpus 1`, tanto em `256 MB` quanto em `1 GB`, e mesmo a apenas `1.000 QPS`).

## Causa raiz

Em `internal/api/history.go:121,161`, `listHistory` passa `Size: pageSize / 2` (`512 KiB` de dados brutos do banco) para `a.Store.History` e acumula até `size >= pageSize` (`1 MiB` de JSON) na página.

Quando o topo do histórico tem lotes de 1.000 conjuntos (o máximo do contrato, como na carga inicial de uma zona grande), uma única chamada a `GET /api/v1/zones/{zone}/history?limit=20` sem filtro lê ~8–12 lotes (~8.000–12.000 linhas) em uma única transação de leitura (`store.view` / `store.turns`, de capacidade 1 em `--cpus 1`), consumindo **73–79 ms** de CPU sozinha em Apple M2 (`BenchmarkLargeZone/history_of_batches`) e **120–307 ms** em contêiner `--cpus 1`, enfileirando todas as demais leituras e gravações da API:
- Leituras API p99: **224–254 ms** (meta `specs/009` RNF-01: **≤ 100 ms**).
- Gravações API p99: **291–330 ms** (meta `specs/009` RNF-01: **≤ 300 ms**).

O contrato `openapi.yaml` já permite encerrar a página antes de `limit` devolvendo `next_cursor` quando os itens são grandes.

## O que fazer

1. Em `internal/api/history.go` (`listHistory`), reduzir o orçamento de tamanho da página (tanto `q.Size` enviado a `a.Store.History` quanto o teto de saída/mudanças por página em `listHistory`) para que uma página com lotes de 1.000 conjuntos entregue sempre pelo menos 1 lote completo e devolva `next_cursor` para o restante, sem segurar `store.turns` por dezenas/centenas de milissegundos — mantendo o comportamento normal (vários lotes por página) para lotes pequenos.
2. Verificar também se `listHistory` faz uma segunda leitura desnecessária ao banco quando a primeira página já atingiu o teto (para descobrir se há `next_cursor`, basta ler 1 lote a mais ou checar se sobrou lote no slice retornado!).
3. Medir `go test ./internal/api -run '^$' -bench 'LargeZone/history_of_batches' -cpu 1` antes e depois, comprovando redução drástica de `cpu-ms/op` (bem abaixo de 20–25 ms/op), e validar em teste unitário (`internal/api/history_test.go`) que:
   - a paginação sobre lotes de 1.000 conjuntos continua percorrendo **todo** o histórico via `next_cursor` sem pular nem duplicar lotes;
   - um único lote máximo de 1.000 conjuntos continua sendo devolvido inteiro (sem loop infinito nem página vazia com `next_cursor`);
   - lotes pequenos continuam preenchendo a página até `limit`.
4. Atualizar `docs/api.md` (se citar o limite de tamanho da página do histórico) e `CHANGELOG.md`.

## Critérios de aceite

- [ ] `BenchmarkLargeZone/history_of_batches` (`-cpu 1`) cai drasticamente (de ~73–79 ms/op para bem abaixo de 25 ms/op) e o cenário de lotes de 1.000 conjuntos em 1 CPU não viola mais `<= 100 ms` (leituras) e `<= 300 ms` (gravações).
- [ ] Paginação completa via `next_cursor` sobre lotes grandes (1.000 conjuntos) e lotes pequenos (com e sem filtro `name`/`type`, e com lotes invisíveis de zona antiga) passa 100%.
- [ ] `make check` passa inteiro.
- [ ] Definition of Done (specs/002) atendida
