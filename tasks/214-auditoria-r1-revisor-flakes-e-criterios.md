---
id: "214"
status: em-andamento
responsavel: agy/revisor-214
reservada-em: 2026-12-18
papel: revisor
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - test/views/
  - test/roles/roles_test.go
  - test/mvp/
  - scripts/check-mvp.sh
  - test/check/
  - docs/performance.md
  - docs/development.md
---

# Auditoria Pós-F7 (Rodada 1 — `revisor`): eliminar flakes, backup sob carga (`C-01`), dono de arquivos (`C-03`), `RNF` `v0.3.0` (`C-04`), varredura de segredos (`C-05`) e docs (`C-06`/`D-09`/`D-11`)

## Contexto

Correção de todos os achados da Rodada 1 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `revisor`.

## O que fazer

1. **[Flake 1 — 1C] Eliminar colisões de porta efêmera em `test/views/` (`views_test.go:150-166`, `scenarios.go:549-599`):**
   - Em `test/views/views_test.go` (`startFakeDNS`): alocar par UDP+TCP na mesma porta em laço com até 64 tentativas (se TCP falhar após abrir UDP, fechar UDP e tentar outra porta — como `test/compare/servers.go:250-272`!), eliminando definitivamente `bind: address already in use`.
   - Em `test/views/scenarios.go` (`pickFreePort` e `startLocalUnbound`): testar abertura simultânea de UDP + TCP em `pickFreePort` (com retentativas) e retentar `startLocalUnbound` caso ocorra erro de bind na porta.
   - Comprovar rodando `go test -race -count=20 ./test/views/...` (20/20 PASS!).

2. **[Flake 3 — 1C] Eliminar `time.Sleep(150ms)` em `TestRunProxyLifecycle` (`test/roles/roles_test.go:188-200`):**
   - Usar buffer protegido por mutex (ou canal/polling até `strings.Contains(out, "proxy: listening")` com timeout generoso, ex. 5 s) antes de chamar `cancel()`, em vez de `time.Sleep(150 * time.Millisecond)`. Comprovar `20/20` `-race`.

3. **[Alta — 1D C-01] Provar geração de backup na escala de referência sem violar metas (`specs/015:61`):**
   - Em `test/mvp/` + `scripts/check-mvp.sh` (que já sobe 5 servidores reais de 1 CPU / 256 MB RAM com 500 zonas DNSSEC / 50.000 registros recebendo `>= 10.000 QPS/servidor`!), acrescentar a configuração de `backup.key` e `backup.local` em `ns1` e disparar a geração de um backup criptografado completo (`udns-server backup create --json` via `docker exec` sobre `ns1`) **DURANTE a janela de carga DNS de `>= 10.000 QPS` (`DO=1`)**, validando:
     - o comando `backup create` conclui com sucesso e `backup verify` valida o arquivo criptografado gerado;
     - durante a janela com backup concorrente, `ns1` mantém `>= 10.000 QPS`, `>= 99% <= 5 ms` (`p99 <= 5 ms`), `0` erros/SERVFAIL e `cgroup memory.peak <= 256 MiB` (sem OOM)!
   - Testar rodando **`make mvp`** ponta a ponta verificando 0 sobras Docker!

4. **[Média — 1D C-03] Teste automatizado de propriedade de arquivos (`specs/002:156`):**
   - Adicionar `test/check/ownership_test.go` (executado automaticamente em `make test` / `make check`!) que lê `git ls-files` (ou caminha pela raiz do repositório quando fora de `.git`) e verifica que **TODO** arquivo versionado do repositório pertence a um papel dono (`dns`, `dados`, `api`, `web`, `revisor`), à pasta `specs/`, `tasks/`, `docs/`, ou à lista explícita de arquivos comuns de `specs/002-organizacao-do-trabalho.md` (falhando claramente se surgir qualquer arquivo/pasta órfã sem dono!).
   - Garantir que roda limpo tanto em host macOS quanto dentro do contêiner Linux de `make test` (sem depender de `.git` se `test` no Dockerfile copiar só diretórios parciais — verificar `Dockerfile` linhas 36-42 para pular limpo se `specs/002-organizacao-do-trabalho.md` não existir no root da cópia `test` do Dockerfile, ou testar contra a raiz real quando presente!).

5. **[Média — 1D C-05] Varredura de segredos em logs de suítes E2E (`specs/004:96`):**
   - Adicionar verificação explícita de ausência de segredos conhecidos (senhas admin/viewer, tokens Bearer, `group_secret`, `master.key`, `backup.key`, chaves privadas PEM/DNSSEC, segredos TSIG) nos logs de contêineres/arquivos produzidos por `make mvp` (`test/mvp/` — incluindo durante a geração de backup sob carga!) e `make views` (`test/views/`) / `make dot-doh` (se tocado — manter escopo em `test/views/` e `test/mvp/` onde já estamos atuando!).

6. **[Média — 1D C-04, C-06 e Baixa — D-09a, D-11b] `docs/performance.md` e `docs/development.md`:**
   - Atualizar `docs/performance.md` registrando os resultados medidos reais da versão `0.3.0` (`RNF-01` a `RNF-05` do `make check-full` em `925be2f`: `make load`, `make mvp` incluindo backup sob carga, `make sync`, `make views` `11.185 QPS` / `45,6 MiB`, `make dot-doh`, `make fuzz` 21/21 alvos).
   - Em `docs/development.md`:
     - Traduzir os 4 trechos em português (`"Limite da verificação local"` e `"Limite da verificação do Dockerfile"` nas linhas `271-272` e `419-420`) para inglês (`D-09a`);
     - Atualizar exemplos ilustrativos `0.0.1` -> `0.3.0` (`l. 857-865, 969-981`, `D-11b`);
     - Documentar claramente o comando `FUZZ_SECONDS=3600 make fuzz` para o fuzzing de 1 hora de `specs/005:128` (`C-06`) e a cobertura de backup sob carga em `make mvp`.

## Critérios de aceite

- [ ] `go test -race -count=20 ./test/views/...` e `go test -race -count=20 -run TestRunProxyLifecycle ./test/roles` passam 20/20.
- [ ] `make mvp` passa ponta a ponta com backup criptografado gerado e verificado durante carga de 10k QPS/nó dentro de 256 MB RAM e 0 sobras Docker (`specs/015:61`).
- [ ] `test/check/ownership_test.go` passa em macOS e Linux Docker verificando 100% dos arquivos versionados contra `specs/002`.
- [ ] `docs/performance.md` e `docs/development.md` atualizados em inglês (0 trechos em português).
- [ ] `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
