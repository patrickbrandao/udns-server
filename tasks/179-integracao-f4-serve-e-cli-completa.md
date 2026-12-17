---
id: "179"
status: em-andamento
responsavel: agy/api-179
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/016-configuracao-e-cli.md
depende-de: ["173", "174", "175", "176", "177", "178", "184"]
arquivos:
  - cmd/udns-server/
  - deploy/examples/config.yaml
  - docs/cli.md
  - docs/logs.md
  - docs/configuration.md
  - docs/README.md
  - CHANGELOG.md
---

# Integração F4 em `cmd/udns-server` e CLI completa (`udns.sock`, MCP, ACME HTTPS, backup, retenção, query-log/debug)

## O que fazer

Ligar todos os subsistemas da F4 no binário `cmd/udns-server` e implementar a CLI completa de `specs/016-configuracao-e-cli.md`, `specs/015-backup.md`, `specs/014-logs-e-metricas.md`, `specs/012-mcp.md` e `specs/003-infraestrutura-e-operacao.md`:

1. **Integração em `udns-server serve` (`cmd/udns-server/`):**
   - **MCP:** montar `internal/mcp` em `/mcp` no servidor HTTP/HTTPS (com a mesma política de transporte seguro, limites e métricas).
   - **Certificado HTTPS por ACME e auto-reload:** ligar `internal/cert` com ACME (HTTP-01 no servidor HTTP + TLS-ALPN-01 no `tls.Config.GetCertificate` do servidor HTTPS) quando `https.acme.enabled == true` e `accept_terms == true`, e auto-reload de certificado em arquivo; atualizar avisos de `/status` e métricas `udns_tls_cert_*`.
   - **Registro de consultas DNS e modo debug:** ligar hook leve no servidor DNS (`internal/server/` se precisar apenas de um callback de observação `OnQuery` / `OnDebug` — ou usar observador já existente; cuidado com zero impacto em consultas quando desligado!) para gravar na fila de log de consultas (`query.log`) quando query-log global ou da zona estiver ativo (respeitando expiração `until`, inclusive após reinício!), e gravar eventos DNS/API decodificados no log `debug` (sem segredos!) quando o modo debug estiver ativo.
   - **Limpeza diária de retenção:** iniciar agendador diário em horário sorteado na partida (`store.Purge` cobrindo todos os prazos de `specs/004`, recebendo confirmações dos peers de `internal/sync`), registrando no log quanto foi apagado.
   - **Backup automático:** iniciar agendador diário de `internal/backup` (`backup.schedule` + jitter <= 30m) quando `backup.key` estiver definido (com envio opcional a S3 e rotação); sem `backup.key`, registrar aviso em log e `/status`; ligar métricas `udns_backup_*`.
   - **Métricas F4:** ligar coletores de edições por origem, conflitos, registros inativos, certificado e backup em `/metrics`.
2. **Soquete de administração local `udns.sock` e CLI completa (`specs/016:81-99`):**
   - Expandir o soquete Unix `<data_dir>/udns.sock` (permissão `0600`, só do usuário do servidor, removido na parada e na partida seguinte) para atender os comandos da CLI enquanto o servidor roda:
     - `udns-server status [--json]`: estado local, versão, prontidão, sincronização, peers, avisos, backup, certificado, query-log e debug.
     - `udns-server server remove <nome|id> [--json]`: retira um servidor do grupo (registra auditoria com origem `cli`).
     - `udns-server query-log on [--zone <zona>] [--hours <1..72>] [--json]` e `udns-server query-log off [--zone <zona>] [--json]`.
     - `udns-server debug on [--hours <1..72>] [--json]` e `udns-server debug off [--json]`.
     - `udns-server backup create [--json]`, `udns-server backup list [--json]`, `udns-server backup verify <arquivo> [--json]`, `udns-server backup restore <arquivo> (--new-group | --zone <zona>) [--force] [--json]` (funciona tanto falando com o processo em execução para `create`/`--zone` quanto offline para `verify`/`--new-group`).
     - `udns-server healthcheck [--timeout <dur>] [--json]`: consulta preferencialmente o soquete local `udns.sock` quando disponível, com fallback para `/readyz` em `metrics.listen` (para manter compatibilidade com `specs/016` e contêineres).
   - Todos os comandos seguem códigos de saída `0` sucesso, `1` falha, `2` uso incorreto, e saída texto + `--json`.
3. **Exemplo comentado e documentação:**
   - Garantir que `deploy/examples/config.yaml` existe (ou atualizar o existente), contém todas as chaves comentadas da `specs/016` e é aceito por `udns-server config check` (`specs/016:118`).
   - Atualizar `docs/cli.md`, `docs/configuration.md`, `docs/README.md`, `CHANGELOG.md` e criar `docs/logs.md` (cobrindo filas, destinos, query-log global e por zona, modo debug, auditoria, acessos e retenção).

## Critérios de aceite

- [ ] Todos os comandos de `specs/016:83-95` implementados, testados com texto e `--json` e códigos de saída 0/1/2.
- [ ] `serve` integra `/mcp`, ACME HTTPS (HTTP-01 + TLS-ALPN-01), query-log global/por zona, modo debug, retenção diária, backup local/S3 e métricas F4.
- [ ] `deploy/examples/config.yaml` validado por `config check` em teste automatizado.
- [ ] Cobertura Linux `cmd/udns-server >= 80%`; `make check` e `make containers` passam por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
