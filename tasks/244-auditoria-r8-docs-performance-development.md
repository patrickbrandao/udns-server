# 244 — Auditoria R8 (revisor): registrar `v0.3.6` em `docs/performance.md` e atualizar exemplos em `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `8D Low #2` da Rodada 8 (`v0.3.6` / `026c17d`):

- Adicionar a seção `## Version 0.3.6 post-F7 verification (e03e4c9 / 026c17d)` em `docs/performance.md` seguindo exatamente o formato de `v0.3.5` / `v0.3.4`, com os números reais do `make check-full` de `v0.3.6` (`43m04s`, `39/39` etapas, `21/21` alvos de fuzz / `7,314` entradas no corpus, `make views` `11,186 qps`, `99.94% ≤ 5 ms`, `cgroup memory.peak=41.4 MiB`, `28` secrets / `0` leaks, e release `make check` em `026c17d`).
- Atualizar exemplos de comando em `docs/development.md` de `0.3.6` para `0.3.7`.

## Critérios de aceite

- 100% em inglês, sem alterar nenhum outro arquivo.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
