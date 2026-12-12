---
id: "023"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [Dockerfile, .dockerignore, .env, deploy/dev/, docker-compose.yml, docs/docker.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 007

Achados da revisão do commit `6992670`. O critério de Docker da fase F0 está provado; o primeiro achado é de
severidade alta e aparece assim que o servidor resolver nomes ou abrir TLS de saída.

## O que fazer

1. **Alta.** `COPY --chown=0:0 --chmod=0444` do arquivo de CA (`Dockerfile`, linha 88) aplica 0444 também às pastas
   criadas: `/etc`, `/etc/ssl` e `/etc/ssl/certs` ficam sem bit de execução. Como usuário 10001, um binário Go dá
   `open /etc/ssl/certs/ca-certificates.crt: permission denied`, `SystemCertPool` vazio, `open /etc/resolv.conf:
   permission denied` e não resolve `udns1`. Pastas em 0555 ou 0755, arquivo em 0444, tudo de root. Provar por
   execução, como 10001, com as opções do Compose e na rede do grupo: leitura do arquivo de CA, `SystemCertPool` com
   certificados, leitura de `/etc/resolv.conf` e `/etc/hosts` e resolução do nome de outro servidor do grupo.
2. **Baixa.** O `.dockerignore` libera `cmd/`, `internal/` e `web/` inteiras: um arquivo ignorado pelo Git dentro
   delas (`internal/canary.key`, `cmd/.env.local`) entra no estágio `source` e fica no cache de build. Reexcluir,
   depois das liberações, os padrões de segredo do `.gitignore` (`.env.local`, `*.key`, `*.pem`, bancos e afins).
3. **Baixa.** `/dev/shm` (tmpfs padrão do Docker, 64 MB) é gravável; specs/003 diz "Escrita: só em `/data/`", com
   tmpfs em `/run` e `/tmp`. Tirar a escrita em `/dev/shm` no Compose e no exemplo de `docker run` de
   `docs/docker.md`, e provar por execução que a escrita é negada e que o servidor continua `healthy`.
4. **Baixa.** As variáveis do `.env` usadas só pelo Compose (`UDNS_IMAGE`, `UDNS_IMAGE_TAG`, `UDNS_CPUS`,
   `UDNS_MEM_LIMIT`, `UDNS_PIDS_LIMIT`, `UDNS_NOFILE_SOFT`, `UDNS_NOFILE_HARD`) têm o prefixo que o binário reserva e
   são recusadas por ele como variável desconhecida (`docker run --env-file .env ... config check` sai com 1).
   Regra (D-0053): variável que só o Compose lê usa o prefixo `DEV_`, como as portas `DEV1..3_*`; o prefixo `UDNS_`
   fica só para o que o binário lê.

## Critérios de aceite

- [ ] As provas dos itens 1 e 3 foram executadas e estão descritas no relatório.
- [ ] `docker run --rm --env-file .env <imagem> config check` não acusa variável desconhecida.
- [ ] O grupo sobe com os três servidores `healthy`, e a imagem compila para amd64 e arm64.
- [ ] Definition of Done (specs/002) atendida.
