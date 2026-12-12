---
id: "040"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [.dockerignore, Dockerfile, docs/docker.md, test/containers/, CHANGELOG.md]
---

# A imagem não constrói desde a tarefa 033

Prioridade máxima. Achado da revisão da tarefa 037 (severidade alta).

## Fato

Desde o commit `5b31f25` (tarefa 033), `docker build --target test .` sai com código 1: os testes
`TestRedactionListsInDocs` (`internal/log/encode_test.go`) e `TestTypicalRecordFitsEveryQueue`
(`internal/log/memory_test.go`) leem `../../docs/logging.md`, e o `.dockerignore` não deixa `docs/` entrar no
contexto do build (`open ../../docs/logging.md: no such file or directory`). No commit pai (`c35f2c7`) a imagem
constrói. Consequência: `make containers` falha em `TestContainers/image`, e com ele `make check-full`,
`make dev-up` e `docker compose up --build`. O `make check` não acusa, porque ainda não constrói a imagem (isso
entra pela tarefa 031). É a mesma classe da tarefa 036 (`deploy/dev/config.yaml`).

## O que fazer

1. A imagem volta a construir, com TODOS os testes executados no estágio `test` (nenhum teste é pulado nem
   afrouxado, dentro ou fora do contêiner). O caminho preferido é o da 036: o arquivo que os testes leem entra no
   contexto (`.dockerignore`) e no estágio `source` (`Dockerfile`), e só ele; nada mais de `docs/` entra.
2. A imagem final continua com apenas `/data`, o certificado de CA e o binário.
3. `docs/docker.md` (seção Building) diz qual arquivo de `docs/` entra no contexto e por quê, e o que fazer quando
   um teste novo ler um arquivo de fora de `cmd/`, `internal/` e `web/`.
4. `make containers` passa inteiro. Se alguma conferência de `test/containers/` listar os arquivos admitidos no
   estágio `source`, ela passa a admitir o arquivo novo, e só ele (mudança mínima, justificada no commit; a pasta
   é do papel `revisor` e entra aqui só por isso).

## Critérios de aceite

- [ ] `docker build --no-cache --target test .` passa no commit entregue, depois do rebase final.
- [ ] `make containers` passa no commit entregue, depois do rebase final.
- [ ] `make check` passa.
- [ ] As iscas de segredo de `make containers` continuam fora do contexto e do estágio `source`.
