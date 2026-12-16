---
id: "149"
status: em-andamento
responsavel: api
reservada-em: 2026-12-16
papel: api
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["132", "139"]
arquivos: [Dockerfile, deploy/dev/docker-compose.yml, deploy/dev/README.md, test/containers/dockerfile_want_test.go, docs/docker.md, CHANGELOG.md]
---

# Checkout em Linux sob umask 077 na imagem e no grupo de desenvolvimento

Achado médio da revisão independente da tarefa 146 (`046acb0`). Em uma conta Linux cuja `umask` já seja `077` no momento do `git clone` / `git checkout` / `git worktree`, arquivos do working tree nascem `0600` (e diretórios `0700`) do UID do host (`!= 10001`):

1. No `Dockerfile` (estágio `source`), `COPY` preserva `0600` com dono `root:root`, quebrando o estágio `test` (`USER 10001:10001`).
2. Em `deploy/dev/docker-compose.yml`, `- ./config.yaml:/data/config.yaml:ro` deixa `/data/config.yaml` ilegível para `user: "10001:10001"`.

## O que fazer

1. Garantir que o build do `Dockerfile` (estágio `source`/`test`) funcione mesmo quando o contexto vem de um checkout com arquivos `0600` e pastas `0700` (atualizando `wantDockerfile` em `test/containers/dockerfile_want_test.go` no mesmo commit, sem enfraquecer as garantias de `specs/003`).
2. Garantir ou documentar/ajustar o grupo de desenvolvimento (`deploy/dev/docker-compose.yml` e `deploy/dev/README.md`) para funcionar com checkout sob `umask 077` em Linux sem exigir mudança de permissões globais da máquina.
3. **Baixa (da revisão da 145):** em `docs/docker.md:105-106`, trocar *"a shell variable"* por *"an exported environment variable"* na menção a `-e UDNS_ADMIN_PASSWORD`.

## Critérios de aceite

- [ ] Em Linux, um checkout feito sob `umask 077` (com dono UID diferente de `10001`) constrói a imagem e passa o estágio `test` sem `Permission denied`.
- [ ] `make containers` e `make check` passam (incluindo `wantDockerfile` e `selftest-containers.sh`).
- [ ] Definition of Done (specs/002) atendida
