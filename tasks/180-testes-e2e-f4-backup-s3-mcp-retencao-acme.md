---
id: "180"
status: em-andamento
responsavel: agy/revisor-180-v2
reservada-em: 2026-12-17
papel: revisor
fase: F4
spec: specs/015-backup.md
depende-de: ["179"]
arquivos:
  - test/backup/
  - test/mcp/
  - test/retention/
  - test/crash/
  - scripts/check-backup.sh
  - scripts/check-mcp.sh
  - scripts/check-retention.sh
  - Makefile
  - docs/development.md
  - CHANGELOG.md
---

# Testes E2E da F4: backup/S3/restauração, MCP independente, retenção, logs travados e ACME HTTPS próprio

## O que fazer

Provar todos os critérios de saída da F4 (`specs/PLAN.md`, `specs/003`, `specs/004`, `specs/012`, `specs/014`, `specs/015`, `specs/016`) em etapas reproduzíveis integradas ao `make check-full`:

1. **Etapa `backup` (`test/backup/`, `scripts/check-backup.sh`, `make backup`):**
   - Subir servidor compatível com S3 em contêiner Docker (imagem fixada por digest, ex.: MinIO ou RustFS/Garage leve compatível com arm64/amd64) + `udns-server` real com zonas assinadas (DNSSEC NSEC3/NSEC), contas, tokens e chaves TSIG.
   - Gerar backup via `udns-server backup create`, confirmar arquivo local cifrado + upload no S3 + `backup list` + `backup verify`.
   - Provar que arquivo adulterado (1 bit) ou chave errada é recusado antes de gravar (`specs/015:60`).
   - **Restauração completa `--new-group` (`specs/015:59`):** subir um servidor completamente novo usando **apenas** o arquivo de backup (baixado do S3!) e `backup.key` (sem a `master.key` antiga!), provar que responde exatamente igual ao original com **os mesmos registros DS** em cada zona assinada e novo `ServerID`, e que um 2º nó vazio entra nesse novo grupo e sincroniza!
   - **Restauração de zona `--zone`:** excluir uma zona, restaurar a partir do backup via `backup restore --zone`, confirmar propagação no grupo.
   - **ACME HTTPS do próprio servidor (`specs/003:93-95`):** provar contra Pebble em Docker que `udns-server serve` com `https.acme.enabled=true` e `accept_terms=true` obtém certificado HTTPS válido via HTTP-01 e via TLS-ALPN-01 (validado contra a CA raiz do Pebble!) e responde HTTPS com ele.
2. **Etapa `mcp` (`test/mcp/`, `scripts/check-mcp.sh`, `make mcp`):**
   - Provar com um cliente MCP independente (HTTP Streamable JSON-RPC 2.0 real contra `udns-server` em contêiner) a listagem e execução de todas as 10 ferramentas de `specs/012`, confirmando `origin: "mcp"` no histórico.
   - Provar a **matriz completa de papéis** de `specs/010` em todas as 10 ferramentas (incluindo recusa de cookie de sessão web, recusa de HTTP inseguro, escopo `acme_only`, confirmação `confirm_zone` em `delete_zone`, e TXT com texto de prompt injection sem alterar descrições de `tools/list`).
3. **Etapa `retention` (`test/retention/`, `scripts/check-retention.sh`, `make retention`):**
   - Verificar de ponta a ponta os critérios de `specs/004` e `specs/014`:
     - Cada prazo de retenção (histórico 90d, `_acme-challenge` 7d, auditoria 1a, acessos 1a, sync_min/tombstones/reservas 7d, backups locais e S3, perfis 7d, temporários 24h, query-log/debug <= 72h desligando sozinho inclusive após reinício);
     - Logs com destino travado (arquivo/syslog/stdout) mantendo desempenho e contando descartes sem perder registros de segurança durante enxurrada de consultas (`specs/014:94-95`);
     - Varredura de todos os logs gerados (inclusive modo debug ligado durante logins, criação de tokens, chaves TSIG, DNSSEC e backups) confirmando **zero vazamento** de senhas, tokens ou chaves (`specs/004:94`, `specs/014:96`).
4. **Atualizar `test/crash/` para a migração `0006`:**
   - Garantir que `test/crash/check.go` (drop das tabelas da migração 2..6 para `user_version = 1` no teste de migração) continua passando 100% em `make crash`.
5. **Integração no `make check-full`:**
   - Adicionar `backup`, `mcp` e `retention` em `CHECK_FULL_STEPS` no `Makefile` e atualizar `docs/development.md` e `CHANGELOG.md`.
   - Provar eficácia com mutações temporárias (ex.: corromper verificação do backup, abrir ferramenta admin a viewer no MCP, vazar token no debug log) e reverter antes do commit.

## Achados obrigatórios da revisão independente (1ª tentativa `68fbaf1`, revertida)

A 1ª tentativa (`68fbaf1`) foi revertida conforme `specs/002` após reprovação na revisão independente (`Gemini 4 Carbon`). Você pode reaproveitar a base de `68fbaf1` (`git cherry-pick -n 68fbaf1`) e **corrigir integralmente todos os 4 achados abaixo**:

1. **[Médio] Adulteração de cabeçalho AAD no E2E (`test/backup/main.go:372`) não exercita autenticação AES-GCM do header:**
   - Em `cmdTamper`, o flip `hdrCopy[10] ^= 0x01` alterava `SchemaVersion`, fazendo `parseHeader` rejeitar por `ErrNewerSchema` antes de `gcm.Open`.
   - Adulterar também (ou no lugar) um campo não rejeitado por `parseHeader`, como `CreatedAt` (bytes `14..21`) e/ou `ServerName` (bytes `36+`), mantendo o teste de `schemaVer` futuro se desejado, e comprovar que remover AAD em `internal/backup/format.go:386,430` faz `make backup` falhar!
2. **[Médio] Verificação de rotação de logs por tamanho e idade (`test/retention/periods.go:444-460`) aceitava falha total de `fileSink.prepare()`:**
   - Exigir explicitamente `totalBytes <= 2048`, ausência de `"old-log-entry"` em **todos** os arquivos do diretório (incluindo `service.log`) e presença de `"new-log-entry"`.
   - Comprovar que tornar `fileSink.prepare()` (`internal/log/file.go:327`) no-op faz `TestRetentionPeriodsAndCLI` / `make retention` falhar!
3. **[Baixo] Uso efetivo da chave TSIG restaurada após `--new-group` sem `master.key` antiga (`test/backup/main.go:470-475`):**
   - Além de listar a chave TSIG na API, assinar e enviar um DNS UPDATE real com a chave TSIG restaurada contra o nó `--new-group`, comprovando que o segredo TSIG re-cifrado com a nova `master.key` autentica e aplica alteração DNS!
4. **[Baixo] Cobertura E2E de `debug.log` pós-expiração e de `syslog-remote` sob saturação (`scripts/check-retention.sh:243-252,285-290`):**
   - Em `retention [2/4]`, verificar também em `debug.log` que `right-after-restart` está presente e `after-expiry` está ausente após expiração do switch `debug`.
   - Em `retention [3/4]`, incluir `syslog-remote` em `UDNS_LOG_QUERY` (ou cenário dedicado) para saturar também o destino `syslog-remote` travado e confirmar descarte contabilizado sem perda de logs de segurança em `stdout`.

## Critérios de aceite

- [ ] `make backup`, `make mcp`, `make retention` e `make crash` passam por inteiro com 0 sobras Docker.
- [ ] Todos os critérios de saída da F4 (`specs/PLAN.md`) provados ponta a ponta.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
