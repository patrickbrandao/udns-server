# 016 — Configuração e CLI

Status: aprovada
Depende de: 001

## Contexto

Só o que é próprio de cada servidor fica na configuração. Zonas, contas e permissões ficam no banco.

## Requisitos

- RF-01: ler um arquivo YAML e variáveis `UDNS_*`, que prevalecem.
- RF-02: recusar chave desconhecida, valor inválido e combinação sem sentido, com mensagem que diga onde e por quê.
- RF-03: aceitar segredo por arquivo separado.
- RF-04: oferecer os comandos abaixo no mesmo binário.

## Comportamento

### Leitura

- Arquivo: opção `--config`, depois `UDNS_CONFIG`, depois `/etc/udns/server/config.yaml`. Na imagem Docker, o padrão
  é `/data/config.yaml`.
- Os padrões da imagem valem quando existe o arquivo `/.udns-server-image`, que só a imagem traz. Com outro conteúdo, todo
  comando falha e cita o arquivo.
- O arquivo é opcional se as variáveis bastarem.
- Todo segredo aceita a forma com `_file` (ou `_FILE`), que aponta um arquivo. Definir as duas formas é erro.
- Arquivo com segredo e permissão aberta a outros usuários gera aviso.
- Durações: `30m`, `24h`, `90d`. Tamanhos: `100MB`, `1GB`. Listas em variáveis são separadas por vírgula.
- Mudanças exigem reinício, exceto as 11 chaves recarregáveis com `SIGHUP`: `dns.proxy_protocol`, `dns.firewall`,
  `dns.confine_to_zone`, `dns.report_channel`, `geoip.file`, `http.trusted_proxies`, `https.cert_file`,
  `https.key_file`, `sync.group_secret`, `sync.group_secret_previous` e `log.level`.

### Chaves

| Chave | Variável | Padrão |
|---|---|---|
| `server.name` | `UDNS_SERVER_NAME` | nome da máquina |
| `data_dir` | `UDNS_DATA_DIR` | `/var/lib/udns/server`; `/data` na imagem |
| `dns.listen` | `UDNS_DNS_LISTEN` | `:53`; `:2053` na imagem |
| `dns.rate_limit` | `UDNS_DNS_RATE_LIMIT` | `20` |
| `dns.rate_limit_network` | `UDNS_DNS_RATE_LIMIT_NETWORK` | `200` |
| `dns.rate_limit_exempt` | `UDNS_DNS_RATE_LIMIT_EXEMPT` | vazio |
| `http.listen` | `UDNS_HTTP_LISTEN` | `:80`; `:2080` na imagem |
| `http.trusted_proxies` | `UDNS_TRUSTED_PROXIES` | vazio |
| `https.listen` | `UDNS_HTTPS_LISTEN` | `:443`; `:2443` na imagem |
| `https.cert_file`, `https.key_file` | `UDNS_HTTPS_CERT_FILE`, `UDNS_HTTPS_KEY_FILE` | vazio |
| `https.acme.enabled` | `UDNS_HTTPS_ACME_ENABLED` | `false` |
| `https.acme.email` | `UDNS_HTTPS_ACME_EMAIL` | vazio |
| `https.acme.directory` | `UDNS_HTTPS_ACME_DIRECTORY` | emissor público definido na F4 |
| `https.acme.accept_terms` | `UDNS_HTTPS_ACME_ACCEPT_TERMS` | `false` |
| `sync.listen` | `UDNS_SYNC_LISTEN` | `:2054` |
| `sync.advertise` | `UDNS_SYNC_ADVERTISE` | endereço detectado |
| `sync.peers` | `UDNS_SYNC_PEERS` | vazio |
| `sync.new_group` | `UDNS_SYNC_NEW_GROUP` | `false` |
| `sync.group_secret` | `UDNS_SYNC_GROUP_SECRET` | segredo, obrigatório se houver outros servidores |
| `sync.group_secret_previous` | `UDNS_SYNC_GROUP_SECRET_PREVIOUS` | vazio |
| `admin.username` | `UDNS_ADMIN_USERNAME` | vazio |
| `admin.password` | `UDNS_ADMIN_PASSWORD` | segredo |
| `auth.session_idle`, `auth.session_max` | `UDNS_AUTH_SESSION_IDLE`, `UDNS_AUTH_SESSION_MAX` | `30m`, `24h` |
| `log.level` | `UDNS_LOG_LEVEL` | `info` |
| `log.service`, `log.query`, `log.debug` | `UDNS_LOG_SERVICE`, `UDNS_LOG_QUERY`, `UDNS_LOG_DEBUG` | `stdout`; `file`; `file` |
| `log.file.dir` | `UDNS_LOG_FILE_DIR` | `logs/` na pasta de dados |
| `log.file.max_size`, `log.file.max_age` | `UDNS_LOG_FILE_MAX_SIZE`, `UDNS_LOG_FILE_MAX_AGE` | `1GB`, `7d` |
| `log.syslog.address` | `UDNS_LOG_SYSLOG_ADDRESS` | vazio; ex.: `tls://logs.example.net:6514` |
| `metrics.listen` | `UDNS_METRICS_LISTEN` | `127.0.0.1:2055` |
| `retention.history` | `UDNS_RETENTION_HISTORY` | `90d` |
| `retention.acme_history` | `UDNS_RETENTION_ACME_HISTORY` | `7d` |
| `retention.access`, `retention.audit` | `UDNS_RETENTION_ACCESS`, `UDNS_RETENTION_AUDIT` | `365d` |
| `retention.sync_min` | `UDNS_RETENTION_SYNC_MIN` | `7d` |
| `retention.profiles` | `UDNS_RETENTION_PROFILES` | `7d` |
| `retention.certificates` | `UDNS_RETENTION_CERTIFICATES` | `5y` (`1825d`, faixa `90d`–`30y`, F23, [025](025-certificados-automaticos-e-chaves-pqc.md)) |
| `backup.key` | `UDNS_BACKUP_KEY` | segredo; sem ele, não há backup automático |
| `backup.schedule` | `UDNS_BACKUP_SCHEDULE` | `03:00` |
| `backup.local.keep` | `UDNS_BACKUP_LOCAL_KEEP` | `7` |
| `backup.s3.endpoint`, `.bucket`, `.prefix`, `.region` | `UDNS_BACKUP_S3_ENDPOINT`, `_BUCKET`, `_PREFIX`, `_REGION` | vazio |
| `backup.s3.access_key`, `.secret_key` | `UDNS_BACKUP_S3_ACCESS_KEY`, `_SECRET_KEY` | segredos |
| `backup.s3.max_age` | `UDNS_BACKUP_S3_MAX_AGE` | `30d` |

`log.service` e `log.debug` aceitam uma lista com `file`, `syslog`, `syslog-remote` e `stdout`; `log.query` aceita adicionalmente `dnstap` na F17 (`D-0064`).
Uma escuta com valor vazio desliga aquele serviço. HTTPS só inicia se houver certificado ou ACME.

Sem `sync.new_group` e sem `sync.peers`, um servidor sem dados não inicia e explica as duas opções.

### CLI

| Comando | Função |
|---|---|
| `serve` | inicia o servidor |
| `version` | versão, commit, data do commit, versão do Go e plataforma; com `--json`, os campos `version`, `commit`, `date`, `go` e `platform` (D-0053) |
| `licenses` | avisos de licença de terceiros embutidos no binário (D-0053) |
| `config check` | valida a configuração e mostra o resultado, sem segredos |
| `group secret` | gera um segredo de grupo |
| `status` | estado local e da sincronização |
| `admin reset-password <conta>` | define senha temporária |
| `server remove <nome>` | retira um servidor do grupo |
| `query-log on\|off`, `debug on\|off` | registro de consultas e modo debug |
| `backup create\|list\|verify\|restore` | ver [015](015-backup.md) |
| `healthcheck` | sai com 0 se o servidor estiver pronto |

- Comandos que falam com o processo em execução usam um soquete local na pasta de dados, acessível só ao usuário do
  serviço.
- Saída em texto, ou em JSON com `--json`. Código de saída 0 para sucesso, 1 para falha e 2 para uso incorreto.

### Início e encerramento

- O processo fica em primeiro plano e encerra com `SIGTERM` ou `SIGINT`, em até 10 segundos: para de aceitar conexões,
  termina as respostas, grava o banco e descarrega os logs.

## Interfaces e contratos

Esta tabela é o contrato da configuração. Mudar nome ou sentido de uma chave é mudança de contrato público. As chaves adicionais da F6 (`geoip.file` / `UDNS_GEOIP_FILE`) e da F7 (`dot.listen` / `UDNS_DOT_LISTEN` e `doh.enabled` / `UDNS_DOH_ENABLED`) estão definidas em [017](017-views-e-geoip.md), [018](018-dot-e-doh.md) e `D-0053`. Na F9 (D-0056), acrescentam-se `dns.proxy_protocol` (lista de proxies confiáveis para PROXY Protocol v1/v2 em UDP/TCP), `http.unix_socket` (soquete Unix opcional para HTTP/API/DoH) e `dns.firewall` (regras locais de descarte silencioso por CIDR, QTYPE e QNAME, recarregáveis via `SIGHUP`). Na F10 (D-0055), a CLI ganha `zone import` e `zone export`. Na F14 (`D-0061`, [018](018-dot-e-doh.md)), acrescentam-se `doq.listen` / `UDNS_DOQ_LISTEN` (padrão `:853`; `:2853` na imagem, UDP) e `doh.http3` / `UDNS_DOH_HTTP3` (booleano, padrão `true` quando HTTPS e DoH estiverem ativos). Na F15 (`D-0062`, [019](019-transferencias-secundarias-e-catalogo.md)), acrescentam-se `transfer.max_concurrent` (padrão `16`), `transfer.timeout` (padrão `30s`), `transfer.max_zone_size` (padrão `64MB`), `retention.ixfr_min` / `UDNS_RETENTION_IXFR_MIN` (padrão `24h`) e os comandos CLI `zone resync` e `zone notify`. Na F16 (`D-0063`, [005](005-protocolo-dns.md), [019](019-transferencias-secundarias-e-catalogo.md)), acrescentam-se `transfer.ixfr_fallback_ttl` (padrão `24h`), limites padrão `[min, max]` de timers SOA (`transfer.min_refresh`, `transfer.max_refresh`, `transfer.min_retry`, `transfer.max_retry`, `transfer.min_expire`, `transfer.max_expire`), `dns.confine_to_zone` (`false`), `dns.report_channel` (vazio), `dns.reuseport` (`true` em Linux), `dns.udp_batch_size` (padrão `64`), `dns.ip_freebind` (`false`), `dns.udp_rcvbuf` / `dns.udp_sndbuf` (0 = padrão otimizado 1–4 MiB), `dns.tcp_fastopen` (`false`) e `dns.tcp_overload_timeout` (padrão `500ms`). Na F17 (`D-0064`, [003](003-infraestrutura-e-operacao.md), [014](014-logs-e-metricas.md)), acrescentam-se `log.dnstap.address` (Unix socket `unix://...`, `tcp://...` ou `tls://...`), `log.dnstap.tls_ca_file` / `tls_cert_file` / `tls_key_file`, `log.dnstap.identity`, `metrics.inhibit_zero` (`false`), notificação `sd_notify` (`READY=1` via `NOTIFY_SOCKET`) e os comandos CLI `zone check <arquivo>`, `zone mem <zona|arquivo>` e `completion bash|zsh`. Nas fases F18–F22 (`D-0069`–`D-0073`), acrescentam-se: comando CLI `group list|show|create|delete|attach|detach` (F18, [021](021-grupos-de-registros.md)); chave `mcp.key_management` / `UDNS_MCP_KEY_MANAGEMENT` (`disabled` | `lifecycle` *(padrão)* | `full`, F20, [020](020-gestao-de-chaves-privadas.md)); chaves `dnssec.dynamic_cache_size` (padrão `16384`), `dnssec.dynamic_sig_ttl` (padrão `6h`), `dnssec.dynamic_sign_rate` (padrão `2000`), `dnssec.dynamic_sign_rate_per_net` (padrão `50`), `transfer.max_xfr_expand` (padrão `4096`) e comando CLI `zone generate list|add|delete|preview` (F21, [023](023-generate-dinamico-direto-e-reverso.md)); e chave `api.max_all_items` / `UDNS_API_MAX_ALL_ITEMS` (padrão `10000`, F22, [024](024-navegacao-arvore-paginacao-e-busca-global.md)). Na F23 (`D-0074`, [025](025-certificados-automaticos-e-chaves-pqc.md)), acrescentam-se: `retention.certificates` / `UDNS_RETENTION_CERTIFICATES` (padrão `5y`, faixa `90d`–`30y`, aceitando sufixo `y` em durações); controles configuráveis de chaves `keys.require_reauth_for_download` (`false`), `keys.require_encrypted_export` (`false`), `keys.zone_cert_require_special_capability` (`false`), `keys.require_special_token_capability` (`true`), `keys.allow_rsa_16384_generate` (`false`) e `mcp.zone_certificates_private_key` (`true`); bloco `zone_certificates.*` (`enabled` `false`, `default_enabled` `false`, `default_profile` `letsencrypt`, `default_include_apex` `true`, `default_include_wildcard` `true`, `default_key_algorithm` `auto`, `default_rotate_on_renew` `false`, `renew_before_fraction` `0.333`, `max_sans_per_cert` `25`, `max_certs_per_zone` `50`, `require_quorum` `true`, `delegation_check.mode` `iterative` | `resolvers` | `disabled`, `delegation_check.resolvers`, `delegation_check.root_hints_file`, `delegation_check.timeout` `10s`, e mapa `profiles.<nome>` com `directory`, `email`, `accept_terms`, `eab_kid`, `eab_hmac_key` / `_file`, `ca_bundle_file`, `acme_profile`, `preferred_chain`, `challenge_type`, `caa_identities`, `account_key_algorithm`, `default_key_algorithm`, `auto_rotate_on_ca_reject`, `ari_enabled` e `delegation_check`); e o grupo de comandos CLI `udns-server cert pull|status|renew`.

## Dados

A configuração é local e não é sincronizada.

## Critérios de aceite

- [ ] Cada chave tem teste de padrão, arquivo, variável e valor inválido.
- [ ] `config check` nunca mostra o valor de um segredo.
- [ ] O exemplo comentado em `deploy/examples/config.yaml` é aceito por `config check`.
- [ ] O encerramento cumpre os 10 segundos com carga.

## Fora de escopo

- Configuração pela interface web.

## Decisões relacionadas

D-0011, D-0018, D-0022, D-0028, D-0030, D-0061, D-0062, D-0063, D-0064, D-0069, D-0071, D-0072, D-0073, D-0074
