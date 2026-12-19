# 248 — Auditoria R9 (revisor): registrar `v0.3.7` em `docs/performance.md` e atualizar exemplos em `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `9D Low #1` da Rodada 9 (`v0.3.7` / `23a35e3`):

- Adicionar a seção `## Version 0.3.7 post-F7 verification (48d22d1 / 23a35e3)` em `docs/performance.md` seguindo exatamente o formato de `v0.3.6` / `v0.3.5`, com os números verificados do `make check-full` da `v0.3.7` (`43m17s`, `39/39` etapas, `21/21` alvos de fuzz / `7,375` entradas no corpus, `make views` `11,184 qps`, `99.96% ≤ 5 ms`, `cgroup memory.peak=43.3 MiB`, `28` secrets / `0` leaks, e release `make check` em `23a35e3`).
- Atualizar exemplos de comando em `docs/development.md` de `0.3.7` para `0.3.8`.

## Critérios de aceite

- 100% em inglês, sem alterar nenhum outro arquivo.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
