---
id: "190"
status: em-andamento
responsavel: agy/api-190-v2
reservada-em: 2026-12-17
papel: api
fase: F5
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos:
  - deploy/systemd/udns-server.service
  - deploy/systemd/README.md
  - deploy/examples/direct/docker-compose.yml
  - deploy/examples/direct/.env.example
  - deploy/examples/direct/README.md
  - deploy/examples/traefik/docker-compose.yml
  - deploy/examples/traefik/.env.example
  - deploy/examples/traefik/README.md
  - deploy/examples/host-network/docker-compose.yml
  - deploy/examples/host-network/.env.example
  - deploy/examples/host-network/README.md
  - docs/installation.md
  - docs/docker.md
  - docs/README.md
  - README.md
  - CHANGELOG.md
---

# Unidade systemd, exemplos de produção (`deploy/examples/`) e guia de instalação do MVP (`0.1.0`)

## O que fazer

Entregar toda a infraestrutura de instalação em produção prevista em `specs/003-infraestrutura-e-operacao.md` e `specs/PLAN.md` (F5):

1. **Unidade systemd (`deploy/systemd/udns-server.service` e `deploy/systemd/README.md`):**
   - Seguir exatamente `specs/003:52-58`:
     - Binário em `/usr/local/bin/udns-server`; configuração em `/etc/udns/server/config.yaml`; dados em `/var/lib/udns/server/`.
     - Usuário próprio `udns` (`User=udns`, `Group=udns`), sem root, apenas `AmbientCapabilities=CAP_NET_BIND_SERVICE` e `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`.
     - Endurecimento: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `ReadWritePaths=/var/lib/udns/server`, `ReadOnlyPaths=/etc/udns/server`.
     - Limites coerentes com `specs/003`: `MemoryMax=256M`, `MemorySwapMax=0`, `TasksMax=256`, `LimitNOFILE=4096:8192`.
     - `ExecStart=/usr/local/bin/udns-server serve --config /etc/udns/server/config.yaml`, `ExecReload=/bin/kill -HUP $MAINPID`, `Restart=on-failure`, `RestartSec=5s`, `TimeoutStopSec=15s`.
   - `deploy/systemd/README.md` em inglês com passo a passo completo: criação do usuário `udns`, permissões `0600` nos segredos/config e `0700` em `/var/lib/udns/server`, `config check`, ativação do serviço e atualização sem parada no grupo.

2. **Exemplos de produção em contêiner (`deploy/examples/`):**
   - Criar os três modos exigidos por `specs/003:87` (`direct/`, `traefik/`, `host-network/`), cada um com `docker-compose.yml`, `.env.example` (apenas variáveis não-secretas ou placeholders vazios/comentados — **NUNCA** um valor secreto real ou padrão para segredos! Todo segredo no `docker-compose.yml` deve usar `${VAR:?mensagem}`, conforme `specs/003:88,162`) e `README.md`:
     - **`deploy/examples/direct/`:** `udns-server` terminando HTTPS diretamente com portas redirecionadas (`53->2053` UDP/TCP, `80->2080`, `443->2443`, `2054->2054`, `127.0.0.1:2055->2055`).
     - **`deploy/examples/traefik/`:** `udns-server` atrás de Traefik (imagem oficial pinada por tag/digest ou versão fixa documentada, com **todos os limites de CPU, memória, `memswap_limit`, `pids_limit` e `ulimits.nofile`** definidos em **TODOS** os serviços do Compose — critério `specs/003:161`!). Traefik termina TLS (`80`/`443`) e encaminha para `udns-server:2080` em rede interna com `UDNS_HTTP_TRUSTED_PROXIES` configurado; DNS (`53->2053`) e sync (`2054->2054`) permanecem diretos no `udns-server`.
     - **`deploy/examples/host-network/`:** `udns-server` com `network_mode: host` (preservando o IP de origem real das consultas DNS, essencial para rate-limit por origem e futuras views na F6; `specs/003:77-78`). Respeitar `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]` e documentar no `README.md` como expor 53/80/443 com `net.ipv4.ip_unprivileged_port_start=53` no host ou usar portas altas/nftables sem conceder root ao contêiner.
   - **Limites obrigatórios em TODOS os serviços de TODOS os `docker-compose.yml` (`specs/003:61-73,161-162`):**
     - `image: ghcr.io/patrickbrandao/udns-server:${UDNS_VERSION:-0.1.0}`
     - `cpus`, `mem_limit`, `memswap_limit` (igual a `mem_limit`, sem swap), `pids_limit: 256`, `ulimits.nofile` (`soft: 4096`, `hard: 8192`).
     - No serviço `udns-server`: `read_only: true`, `user: "10001:10001"`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `ipc: none`, `sysctls` IPC zerados (exceto em `host-network` onde `sysctls` de namespace IPC/net dependem do modo — verifique com `docker compose config` real!), `tmpfs` `/run`, `/tmp` (`rw,noexec,nosuid,nodev`) e `/dev/mqueue` (`ro`), driver de log `local` (`max-size: 10m`, `max-file: "3"`), escrita apenas em `/data`.
   - Validar todos os 3 arquivos Compose executando `docker compose -f ... config` com variáveis de teste preenchidas e confirmar que cada arquivo valida com zero erros e zero avisos!

3. **Documentação de instalação e atualização do `README.md` (em inglês):**
   - Criar `docs/installation.md` reunindo: escolha entre binário + systemd e Docker, os 3 modos HTTP (direto, portas redirecionadas, Traefik), firewall da porta 2054 (`specs/003:34`), criação do primeiro administrador e entrada de novos nós no grupo, atualização contínua um servidor por vez (`specs/003:129`), `GOMEMLIMIT` automático em contêiner/systemd, backup e checklist de produção.
   - Atualizar `docs/docker.md` (referenciar `deploy/examples/{direct,traefik,host-network}` e `docs/installation.md`), `docs/README.md` (adicionar link para `docs/installation.md`) e `README.md` na raiz (atualizar de "early development (phase F2)" para o estado real do MVP `0.1.0`, mantendo a nota sobre views F6 e DoT/DoH F7 como próximas entregas).
   - Registrar a entrega em `CHANGELOG.md`.

4. **Atenção a `make containers` / `TestRepositoryFiles`:**
   - Rodar `make check` e `make containers` para confirmar que nenhum arquivo novo em `deploy/` ou `docs/` quebra `TestRepositoryFiles`, `.dockerignore` ou a verificação de contexto do Docker.

## Achados obrigatórios da revisão independente (1ª tentativa `1d56db8`, revertida)

A 1ª tentativa (`1d56db8`) foi revertida conforme `specs/002` após reprovação na revisão independente (`Gemini 4 Carbon`). Reaproveite a base de `1d56db8` (`git cherry-pick -n 1d56db8`, garantindo que `tasks/190-...md` seja removido no commit final!) e corrija **todos** os 6 achados abaixo:

1. **[Médio — violação de `D-0053`] Prefixo `UDNS_` usado em variáveis exclusivas do Docker Compose:**
   - Em `deploy/examples/{direct,traefik,host-network}/.env.example`, `deploy/examples/{direct,traefik,host-network}/docker-compose.yml` e `docs/installation.md`: renomear `UDNS_VERSION`, `UDNS_CPUS`, `UDNS_MEM_LIMIT` e `UDNS_PIDS_LIMIT` para um prefixo fora de `UDNS_` (ex.: `CONTAINER_VERSION`, `CONTAINER_CPUS`, `CONTAINER_MEM_LIMIT`, `CONTAINER_PIDS_LIMIT`, ou `IMAGE_VERSION`/`COMPOSE_*`).
   - Comprovar que exportar `.env.example` (`set -a; . ./.../.env.example; set +a` + segredos de teste) e rodar `udns-server config check` **NÃO** gera nenhum erro `unknown variable`!
2. **[Baixo] `deploy/systemd/README.md:85`:** corrigir a menção incorreta de que ausência de S3 opcional gera warning (`backup.key` ausente gera warning `backup.key is not set: there are no automatic backups`; S3 opcional omitido não gera warning).
3. **[Baixo] `README.md:19`:** corrigir `zone-scoped roles (admin, editor, viewer)` para refletir os nomes exatos do contrato (`administrator` global, e `editor`/`viewer` por zona).
4. **[Baixo] `deploy/examples/host-network/README.md:32`:** usar singular (`public IP address`) para `UDNS_DNS_LISTEN` (que aceita um único `host:port`, não uma lista).
5. **[Baixo] `deploy/systemd/README.md:15`:** chamar o artefato de `release binary` (não `release archive`, pois a release entrega binários diretos sem tar/zip).
6. **[Baixo] `deploy/examples/traefik/README.md:90-93`:** adicionar nota explicativa sobre o warning esperado de `UDNS_METRICS_LISTEN=":2055"` dentro do contêiner (alinhado com `direct/README.md:108-111`).

## Critérios de aceite

- [ ] `deploy/systemd/udns-server.service` atende integralmente `specs/003:52-58`.
- [ ] `docker compose config` valida `deploy/examples/{direct,traefik,host-network}/docker-compose.yml` com limites completos em todos os serviços e zero segredos com valor.
- [ ] `docs/installation.md`, `docs/docker.md`, `docs/README.md` e `README.md` atualizados e consistentes em inglês.
- [ ] `make check` e `make containers` passam por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
