---
id: "007"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["002", "005", "006"]
arquivos: [Dockerfile, .dockerignore, docker-compose.yml, deploy/dev/, .env]
---

# Grupo de desenvolvimento em Docker

## O que fazer

1. Criar o `Dockerfile` em estágios e o `.dockerignore`, conforme "Em contêiner" de specs/003.
2. Criar `deploy/dev/docker-compose.yml` com três servidores, o primeiro como início do grupo, e o
   `docker-compose.yml` da raiz que só o inclui.
3. Usar as variáveis do `.env` da raiz. Segredos com `${VAR:?mensagem}`, vindos de `.env.local`.
4. Abrir uma tarefa para o papel `revisor`: verificação automática dos limites dos contêineres em `make check-full`.

## Critérios de aceite

- [ ] Os três servidores sobem saudáveis com raiz somente leitura e sem root.
- [ ] `docker compose config` mostra limites de CPU, memória, processos e arquivos abertos em todos.
- [ ] As portas publicadas ficam só em 127.0.0.1 e acima de 1024.
- [ ] Subir sem os segredos definidos falha com mensagem clara.
- [ ] Definition of Done (specs/002) atendida.
