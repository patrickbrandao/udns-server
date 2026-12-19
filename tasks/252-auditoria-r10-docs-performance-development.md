# 252 — Auditoria R10 (revisor): registrar `v0.3.8` em `docs/performance.md` e atualizar exemplos em `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `10D B-02` da Rodada 10 (`v0.3.8` / `71d0912`):

- Adicionar a seção `## Version 0.3.8 post-F7 verification (789ab01 / 71d0912)` em `docs/performance.md` seguindo exatamente o formato de `v0.3.7` / `v0.3.6`, com os números verificados do `make check-full` da `v0.3.8` (`44m09s`, `39/39` etapas, `21/21` alvos de fuzz / `7,425` corpus entries, `make mvp` backup cifrado sob `10,845 QPS` com `cgroup memory.peak=235.7 MiB`, `make views` `11,181 qps`, `99.96% ≤ 5 ms`, `cgroup memory.peak=43.4 MiB`, `28` secrets / `0` leaks, e release `make check` em `71d0912`).
- Atualizar exemplos de comando em `docs/development.md` de `0.3.8` para `0.3.9`.

## Critérios de aceite

- 100% em inglês, sem alterar nenhum outro arquivo.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
