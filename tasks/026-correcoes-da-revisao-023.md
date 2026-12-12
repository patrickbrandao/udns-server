---
id: "026"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [.dockerignore, .gitignore, deploy/dev/, docs/docker.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 023

Achados da revisão do commit `f476d5c`, de severidade baixa. Os quatro itens da tarefa 023 estão corrigidos e o
critério de Docker da fase F0 continua provado.

## O que fazer

1. O padrão `.grill/` do `.gitignore`, não ancorado na raiz, não foi reexcluído no `.dockerignore`: iscas em
   `cmd/.grill/x`, `internal/.grill/x` e `web/src/.grill/x` chegam ao estágio `source`. Acrescentar `**/.grill`.
2. Com `ipc: none`, `/dev/shm` deixa de existir, mas `/dev/mqueue` continua montado gravável (`mqueue rw,nosuid,
   nodev,noexec`, modo 1777): como 10001, um programa cria uma entrada ali. specs/003 diz "Escrita: só em `/data/`",
   com tmpfs em `/run` e `/tmp`. Tirar a escrita em `/dev/mqueue` no Compose e no exemplo de `docker run` de
   `docs/docker.md`, e provar por execução, como 10001 e com as opções do serviço, que criar uma entrada é negado e
   que o servidor continua `healthy`. Se o Docker não oferecer como, não altere a spec: relate o que foi tentado e o
   resultado de cada tentativa.
3. Arquivos de segredo que o Git também não ignora chegam ao build quando estão em `cmd/` ou `internal/`: `.netrc`,
   `id_rsa`, `id_ed25519`, `*.crt`, `credentials.json`, `htpasswd`, `*.kdbx`, `*.token`, `.npmrc`. specs/003 lista
   "chaves e certificados" entre os arquivos fora do Git. Acrescentar esses padrões ao `.gitignore` e ao
   `.dockerignore`. `web/.npmrc` é versionado e o `Dockerfile` precisa dele: continua versionado e continua chegando
   ao build. Conferir com `git ls-files` que nenhum arquivo versionado passa a ser ignorado.
4. `deploy/dev/README.md` (linha 86) e `docs/docker.md` (linha 12) têm linhas de 145 e 205 colunas; o resto do texto
   quebra em 120.

## Critérios de aceite

- [ ] Com as iscas dos itens 1 e 3 presentes, nenhuma chega ao estágio `source`; o build completo, com o estágio de
      testes, passa.
- [ ] O grupo sobe com os três servidores `healthy`.
- [ ] Definition of Done (specs/002) atendida.
