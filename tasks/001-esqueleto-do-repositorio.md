---
id: "001"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/001-arquitetura.md
depende-de: []
arquivos: [go.mod, cmd/, internal/, .gitignore, .editorconfig, CHANGELOG.md]
---

# Esqueleto do repositório

## O que fazer

1. O repositório Git, o primeiro commit com a documentação e o remoto privado no GitHub (D-0049) já foram criados
   pela sessão principal. Confirmar que nenhum arquivo de `tmp/` nem segredo está versionado.
2. Criar o módulo `github.com/patrickbrandao/udns-server`, com a versão estável mais recente de Go fixada.
3. Criar `cmd/udns-server` com o comando `version`. Criar cada pacote de `internal/` só quando a tarefa dele chegar.
4. Criar um teste que confere as dependências permitidas entre pacotes (specs/001).

## Critérios de aceite

- [ ] `CGO_ENABLED=0 go build ./...` funciona para Linux amd64 e arm64.
- [ ] `udns-server version` mostra versão, commit e plataforma, em texto e com `--json`.
- [ ] `git status` limpo e `tmp/` fora do controle de versão.
- [ ] Definition of Done (specs/002) atendida; `make check` ainda não existe e é dispensado aqui.
