# 256 — Auditoria R11 (revisor): registrar `v0.3.9` em `docs/performance.md` e atualizar `docs/development.md`

- **Papel:** `revisor`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `docs/performance.md`
  - `docs/development.md`

## Contexto

Achado baixo `11D #1` + baseline verificada da `v0.3.9` (`b103534` / `e57d687`):

1. Em `docs/performance.md`: adicionar a seção `## Version \`0.3.9\` post-F7 verification (\`b103534\` / \`e57d687\`)` seguindo exatamente o formato de `v0.3.8` / `v0.3.7`, com os números verificados do `make check-full` em máquina ociosa (`43m16s`, `39/39` etapas, `21/21` alvos de fuzz / `7,478` entradas de corpus, `make mvp` backup cifrado sob `10,867 QPS` com `cgroup memory.peak=221.7 MiB`, `make views` `11,186 qps` / `99.93% ≤ 5 ms` / `cgroup memory.peak=43.1 MiB` / `28` segredos `0` vazamentos, `first access: 180,680 B`, `web coverage: 97.1%`, e release `make check` em `e57d687` com artefatos `linux/amd64` e `linux/arm64` bit-a-bit reprodutíveis publicados).
2. Em `docs/development.md`:
   - Adicionar o passo `licenses` (entre `web-budget` e `compile`) à tabela de `make check` (`lines 69-89`), alinhando os 21 passos documentados com `CHECK_STEPS` no `Makefile:288-290`.
   - Atualizar exemplos de comando de `0.3.9` para `0.3.10`.

## Critérios de aceite

- 100% em inglês, sem alterar nenhum outro arquivo.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
