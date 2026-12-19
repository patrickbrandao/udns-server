# 240 — Auditoria R6 (revisor): registrar `v0.3.5` em `docs/performance.md` e atualizar exemplos em `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `6D-1` da Rodada 6 de auditoria pós-F7 (`D-0052`) sobre `v0.3.5` (`1a61bff`):

- `docs/performance.md` ainda tem como última entrada `v0.3.4`; registrar a linha/seção da `v0.3.5` (`c5633f8` / `1a61bff`) com os números reais do `make check-full` de `v0.3.5` (`43m07s`, `39/39` etapas + `21/21` alvos de fuzz / `7,247` entradas, `make views` `11,185 qps`, `99.95% <= 5 ms`, `cgroup memory.peak=43.8 MiB`, `28` secrets / `0` leaks).
- Atualizar exemplos de comando em `docs/development.md` de `0.3.5` para `0.3.6`.

## Critérios de aceite

- 100% em inglês, seguindo exatamente o formato de `docs/performance.md`.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
