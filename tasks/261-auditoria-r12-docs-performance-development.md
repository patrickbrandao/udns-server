# 261 — Auditoria R12 (revisor): registrar `v0.3.10` em `docs/performance.md` e atualizar `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `12D B-3` + baseline verificada da `v0.3.10` (`1a7d458` / `dabe726`):

1. Em `docs/performance.md`: adicionar a seção `## Version \`0.3.10\` post-F7 verification (\`1a7d458\` / \`dabe726\`)` seguindo exatamente o formato de `v0.3.9` / `v0.3.8`, com os números verificados do `make check-full` em máquina ociosa (`43m17s`, `39/39` etapas, `21/21` alvos de fuzz / `7,579` entradas de corpus, `first access: 180,680 B`, `web coverage: 97.1%`, `make mvp` backup cifrado sob `10,855 QPS` com `cgroup memory.peak=236.9 MiB`, `make views` `11,186 qps` / `99.93% ≤ 5 ms` / `cgroup memory.peak=39.3 MiB` / `28` segredos `0` vazamentos, e release `make check` em `dabe726` com artefatos `linux/amd64` e `linux/arm64` bit-a-bit reprodutíveis publicados).
2. Em `docs/development.md`:
   - Adicionar `make licenses-write` à tabela `Commands` (`lines 25-39`, ao lado de `make contract-write`).
   - Atualizar exemplos de comando de `0.3.10` para `0.3.11`.

## Critérios de aceite

- 100% em inglês, sem alterar nenhum outro arquivo.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
