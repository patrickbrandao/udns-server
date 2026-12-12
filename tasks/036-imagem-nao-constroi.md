---
id: "036"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [Dockerfile, .dockerignore, docs/docker.md, CHANGELOG.md]
---

# A imagem não constrói (prioridade máxima)

Achado de severidade alta da revisão do commit `9ec150b` (tarefa 032); a origem é o commit `2bc626b` (tarefa 030).
Sem a imagem, o critério de saída da F0 no Docker não se reproduz a partir de um build limpo.

## Fato

Em worktree limpa do `main`, `docker build --target test .` sai com código 1:
`multiline_test.go:394: ../../deploy/dev/config.yaml: ... cannot read the configuration file: no such file or
directory` / `--- FAIL: TestDeployConfigsValid`. O teste novo de `internal/config` lê `deploy/dev/config.yaml`, mas
o contexto do build só admite `deploy/examples/config.yaml` (`.dockerignore:10`) e o `Dockerfile:55` só copia esse.
O `make check` passa porque roda os testes com o repositório montado, sem construir a imagem.

## O que fazer

1. A imagem volta a construir a partir de uma cópia limpa do `main`, com todos os testes do estágio `test` passando:
   `deploy/dev/config.yaml` (versionado, sem segredo) entra no contexto do build e no estágio `source`, do mesmo
   modo que `deploy/examples/config.yaml`. Nenhum outro arquivo de `deploy/` entra (`.env`, `.env.local`, Compose).
   Não altere o teste nem `internal/config/` (tarefa 034 em curso).
2. Conferir que nenhum outro teste do repositório lê arquivo de fora do contexto do build (procure por `../../` e
   caminhos de `deploy/`, `docs/`, `specs/`, `web/` nos `_test.go`), e que a imagem final (`scratch`) continua sem
   nada além do que specs/003 prevê.
3. `docs/docker.md` (seção Building) diz o que entra no contexto.

## Critérios de aceite

- [ ] `docker build --target test .` e `docker compose up --build --wait` do grupo de três servidores passam numa
      worktree limpa do commit entregue; os três ficam `healthy` e param em até 10 s com código 0.
- [ ] Iscas de segredo em `deploy/dev/` (`.env.local`, `x.key`) continuam fora do contexto.
- [ ] Definition of Done (specs/002) atendida.
