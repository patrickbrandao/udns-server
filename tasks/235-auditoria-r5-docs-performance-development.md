# 235 — Auditoria R5 (revisor): registrar `v0.3.4` em `docs/performance.md` e atualizar exemplos em `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `5D #1` da Rodada 5 de auditoria pós-F7 (`D-0052`) sobre `v0.3.4` (`9198946`):

- `docs/performance.md` ainda registra como última entrada `v0.3.3` (`6faf709`), sem o registro da `v0.3.4` (`dbe32be` / `9198946`).
- `docs/development.md` tem exemplos de comando `make dist VERSION=0.3.4` / `make image VERSION=0.3.4` que devem apontar para `0.3.5` para a próxima release.

## O que fazer

1. Adicionar a linha/registro de `v0.3.4` (`dbe32be` / `9198946`) em `docs/performance.md` com os números medidos no `make check-full` real da `v0.3.4` (conferir a formatação exata das entradas anteriores de `v0.3.1`–`v0.3.3` em `docs/performance.md` e os dados em `CHANGELOG.md` / `tasks/ESTADO.md`: `make check-full` em `43m06s`, 39/39 etapas + 21/21 alvos de fuzz / `7,176` entradas, `make views` `11,186 qps`, `99.94% <= 5 ms`, `41.4 MiB`, `28` segredos / `0` vazamentos).
2. Atualizar os exemplos de versão em `docs/development.md` de `0.3.4` para `0.3.5`.
3. Tudo em inglês, sem alterar nenhum outro arquivo.

## Critérios de aceite

- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
