---
id: "002"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-11
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["001"]
arquivos: [Makefile, .golangci.yml, .githooks/, scripts/, test/]
---

# Verificação local

## O que fazer

1. Criar `make check` com as etapas da tabela "Verificação" de specs/002. As etapas da interface só rodam se `web/`
   existir.
2. Conferir a cobertura mínima por pacote e falhar abaixo dela.
3. Fixar as versões das ferramentas e instalá-las por `make tools`, sem alterar a máquina fora do repositório.
4. Criar o gancho `pre-push` e o comando `make hooks`, que o ativa.
5. Criar `make check-full`, por enquanto igual a `make check`.

## Critérios de aceite

- [ ] `make check` falha, com mensagem clara, para cada caso: formatação, lint, teste, cobertura, vulnerabilidade
      conhecida e segredo de exemplo.
- [ ] O gancho impede o envio quando a verificação falha.
- [ ] Definition of Done (specs/002) atendida.
