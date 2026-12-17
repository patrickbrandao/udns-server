---
id: "192"
status: em-andamento
responsavel: agy/revisor-192
reservada-em: 2026-12-17
papel: revisor
fase: F5
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["190"]
arquivos:
  - test/containers/
  - scripts/check-containers.sh
---

# Validar `deploy/examples/` e `deploy/systemd/` em `make containers` (`specs/003:161-162`)

## O que fazer

Depois que a tarefa `190` adicionar `deploy/systemd/udns-server.service` e os três exemplos de produção (`deploy/examples/{direct,traefik,host-network}/docker-compose.yml`), estender `test/containers/` para provar automaticamente os critérios de aceite de `specs/003:52-73,161-162`:

1. Executar `docker compose -f <exemplo> config` para cada um dos três arquivos em `deploy/examples/{direct,traefik,host-network}/docker-compose.yml` (com variáveis fictícias temporárias de teste apenas para renderizar `config`):
   - Garantir que **nenhum serviço** de nenhum exemplo omite limites de CPU (`cpus`), memória (`mem_limit`), swap (`memswap_limit == mem_limit`), processos (`pids_limit`) e arquivos abertos (`ulimits.nofile`);
   - Garantir que o serviço `udns-server` em todos os exemplos usa `read_only: true`, usuário não-root (`10001:10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, driver de log `local` (`10m` × `3`), e escrita restrita a `/data`;
   - Garantir que **nenhuma variável secreta** tem valor padrão ou literal nos `docker-compose.yml` nem nos `.env.example` (todos os segredos obrigam `${VAR:?...}`).
2. Validar estaticamente `deploy/systemd/udns-server.service`:
   - Presença de `User=udns`, `Group=udns`, `CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/udns/server`, `MemoryMax=256M`, `MemorySwapMax=0`, `TasksMax=256`, `LimitNOFILE=4096:8192`, `Restart=on-failure` e caminhos `/usr/local/bin/udns-server` e `/etc/udns/server/config.yaml`.
3. Provar com mutações temporárias (remover `mem_limit` de um exemplo ou pôr segredo literal) que `make containers` falha, e reverter antes do commit.

## Critérios de aceite

- [ ] `make containers` passa por inteiro cobrindo `deploy/dev/`, `deploy/examples/*` e `deploy/systemd/`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
