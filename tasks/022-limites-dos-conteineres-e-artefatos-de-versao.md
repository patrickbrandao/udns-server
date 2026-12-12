---
id: "022"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["010", "023"]
arquivos: [Makefile, scripts/, test/, docs/development.md, AGENTS.md, CHANGELOG.md]
---

# Limites dos contêineres no `make check-full` e artefatos de versão

A tarefa 007 (commit `6992670`) entregou o `Dockerfile` e o grupo de três servidores. Falta a verificação automática
que specs/003 pede para os contêineres, e o comando que gera os artefatos de cada versão (D-0050).

## O que fazer

1. `make dev-up` e `make dev-down`: sobem e derrubam o grupo com `COMPOSE_ENV_FILES=.env,.env.local`. Sem
   `.env.local`, a mensagem diz como criá-lo (`deploy/dev/README.md`). Atualizar a linha do grupo em `AGENTS.md`
   (seção Comandos), porque `docker compose up --build` puro não lê o `.env.local`.
2. Etapa nova em `make check-full` (script em `scripts/` ou `test/`), com segredos de teste gerados na hora em pasta
   temporária, fora do repositório, e projeto Compose próprio, que não derruba um grupo que o desenvolvedor tenha no
   ar. A etapa falha se faltar qualquer item em qualquer serviço:
   - `docker compose config --format json`: `cpus` 1, `mem_limit` = `memswap_limit` = 268435456, `pids_limit` 256,
     `ulimits.nofile` 4096/8192, `read_only`, `user` "10001:10001", `cap_drop` ["ALL"], `security_opt` com
     `no-new-privileges:true`, tmpfs `/run` e `/tmp` com `noexec`, `nosuid` e `nodev`, `logging.driver` `local` com
     `max-size` 10m e `max-file` 3; os valores esperados vêm do `.env` (variáveis `DEV_*`, D-0053), não ficam repetidos no script;
   - portas publicadas só em 127.0.0.1 e acima de 1024;
   - `docker inspect` em cada contêiner em execução: os mesmos valores em `HostConfig`, e `State.Health.Status`
     `healthy` em até 30 s;
   - dentro do processo (contêiner auxiliar com `--pid=container:...`): `/proc/1/status` com Uid 10001, `CapEff`
     zerado e `NoNewPrivs` 1; raiz montada `ro`;
   - imagem: `Config.User` 10001:10001, sem shell, binário não gravável, bases fixadas por digest no `Dockerfile`;
   - como usuário 10001, com as opções do Compose e na rede do grupo: o arquivo de CA é lido, `/etc/resolv.conf` é
     lido, o nome de outro servidor do grupo resolve, e a escrita fora de `/data`, `/run` e `/tmp` é negada,
     inclusive em `/dev/shm`;
   - nenhum segredo com valor no `.env` nem nos arquivos Compose: variáveis `*SECRET*`, `*PASSWORD*` e `*KEY*` usam
     `${VAR:?...}`; sem `.env.local`, `docker compose config` sai com código diferente de 0 e cita as três;
   - critério de saída da F0: cada servidor escreve a linha `started` na saída padrão e em `/data/logs/service.log`,
     e `docker compose stop` encerra cada um em menos de 10 s, com código 0;
   - `ipc: none` em todo serviço (`HostConfig.IpcMode` `none`); um arquivo ignorado pelo Git posto em `cmd/`,
     `internal/` ou `web/` (`*.key`, `.env.local`, `*.pem`, `*.db`, pasta `logs`) não aparece no estágio `source`
     (`docker build --target source`); `docker run --rm --env-file .env <imagem> config check` não acusa variável
     desconhecida;
   - a imagem e a tag usadas pela etapa são próprias (`DEV_IMAGE`, `DEV_IMAGE_TAG`), para não sobrescrever a imagem
     de um grupo que o desenvolvedor tenha no ar;
   - ao final, derruba o grupo e remove volumes, rede e imagens que a própria etapa criou, também em caso de falha.
3. `make dist VERSION=x.y.z`: gera em `dist/` (ignorada pelo Git) os binários `udns-server_x.y.z_linux_amd64` e
   `udns-server_x.y.z_linux_arm64`, estáticos (`CGO_ENABLED=0`, `-trimpath`), com `-X main.version`, `-X main.commit`
   e `-X main.date` (data do commit em UTC, receita em `docs/cli.md`), mais `SHA256SUMS`. Recusa árvore com
   alterações não versionadas e `VERSION` fora do formato `0.x.y`. Duas execuções no mesmo commit geram arquivos
   idênticos. `make image VERSION=x.y.z` constrói a imagem das duas arquiteturas com os mesmos metadados, sem publicar.
4. `docs/development.md` descreve os alvos novos.

A prova dentro do contêiner usa um programa Go estático de teste, mantido em `test/` (não entra no binário do
produto), que imprime os modos de `/etc`, quantos certificados o `SystemCertPool` tem, a leitura de
`/etc/resolv.conf` e `/etc/hosts`, a resolução dos nomes passados, e as tentativas de escrita e de execução em cada
pasta. Ele roda com as opções reais do serviço: `docker compose run --rm --no-deps -T -v <programa>:/probe:ro
--entrypoint /probe udns2 udns1 udns3`.

## Acréscimo (2026-12-12): lint em paralelo

Com vários agentes na mesma máquina, a etapa `lint` reprova com `Error: parallel golangci-lint is running` quando
outra worktree está rodando o lint ao mesmo tempo. A etapa passa a tolerar execuções em paralelo (por exemplo com
`--allow-parallel-runners`), sem mudar o que é verificado. Provar com dois `make lint` simultâneos em worktrees
diferentes.

## Critérios de aceite

- [ ] `make check-full` passa no `main` e falha quando um limite é retirado do Compose (caso no autoteste).
- [ ] `sha256sum -c SHA256SUMS` passa em `dist/`; `udns-server version` de cada binário mostra a versão pedida.
- [ ] Definition of Done (specs/002) atendida.
