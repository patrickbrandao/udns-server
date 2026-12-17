---
id: "174"
status: em-andamento
responsavel: agy/api-174
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos:
  - internal/cert/
  - internal/metrics/
  - docs/metrics.md
  - CHANGELOG.md
---

# Certificado HTTPS por ACME (HTTP-01 e TLS-ALPN-01), auto-reload e métricas F4

## O que fazer

Implementar o gerenciamento completo de certificados HTTPS do servidor em `internal/cert/` (`specs/003:90-95`, `specs/016:44-48`, `D-0029`, `D-0053`) e completar as métricas da F4 em `internal/metrics/` (`specs/014:67-79`):

1. **Certificado por arquivo com recarga automática (`internal/cert/`):**
   - Além do `Reload()` manual (via `SIGHUP`), oferecer vigilância periódica leve (por mtime/conteúdo) que recarrega automaticamente `cert_file` e `key_file` quando mudam sem reiniciar o processo (`specs/003:92`). Se o novo arquivo for inválido ou incompleto, mantém o certificado atual em uso e registra aviso/erro.
   - Expor estado do certificado (`NotAfter`, `NotBefore`, `Issuer`, `Source` `"file"`/`"acme"`, `RenewalFailing`, `LastError`, `LastAttempt`) para métricas, `/status` e logs.
2. **Cliente ACME RFC 8555 próprio (`internal/cert/acme.go`):**
   - Implementar sem biblioteca externa (apenas biblioteca padrão Go + `crypto/*`, preservando `D-0024`):
     - Padrão de diretório quando vazio: `https://acme-v02.api.letsencrypt.org/directory` (`D-0053`, `specs/016:47`).
     - Recusar iniciar se `accept_terms == false` ou `domain` (`server.name`) vazio/inválido (`specs/003:94`).
     - Persistir chave da conta ACME (`ECDSA P-256`), URL da conta, chave privada do certificado e cadeia PEM em `<data_dir>/acme/` com pasta `0700` e arquivos `0600` (escrita atômica temp+fsync+rename, sem seguir symlinks).
     - Suportar **HTTP-01** (`HTTPHandler() http.Handler` para `/.well-known/acme-challenge/<token>` retornando key authorization com `Content-Type: text/plain`) e **TLS-ALPN-01** (RFC 8737: `GetCertificate(*tls.ClientHelloInfo)` detectando ALPN `"acme-tls/1"` e respondendo com certificado efêmero contendo extensão crítica `id-pe-acmeIdentifier` `1.3.6.1.5.5.7.1.31` com o SHA-256 do key authorization!). Escolher desafio conforme portas disponíveis (ex.: HTTP-01 se porta HTTP ativa, TLS-ALPN-01 se HTTPS ativo sem HTTP ou fallback entre ambos!).
     - Fluxo completo RFC 8555: `GET directory`, `HEAD newNonce` (com retry em `badNonce`), `POST newAccount` (JWS ES256, `termsOfServiceAgreed: true`), `POST newOrder`, `POST-as-GET` autorizações, ativação do desafio, resposta ao desafio, polling até `valid`/`invalid`, CSR + `finalize`, download da cadeia PEM, validação da cadeia/chave recebida e ativação atômica em memória.
     - Renovação automática em loop de fundo quando faltar **um terço da validade** (`remaining <= lifetime/3`, `specs/003:93`).
     - Em falha na renovação: mantém o certificado atual em uso sem derrubar HTTPS, marca `RenewalFailing = true` e `LastError`, registra log estruturado e aplica backoff com limite (`specs/003:95`).
     - Testes unitários e de integração completos contra um servidor ACME RFC 8555 in-process em Go (cobrindo HTTP-01, TLS-ALPN-01 com validação da extensão ASN.1 `id-pe-acmeIdentifier`, `badNonce` retry, persistência e recarga após reinício, renovação em 1/3 da validade com relógio controlado, falha de renovação preservando certificado atual, recusa sem `accept_terms`, rejeição de symlink).
3. **Métricas F4 em `internal/metrics/` e `docs/metrics.md`:**
   - Adicionar coletores para os itens restantes de `specs/014:71-76`:
     - Edições por origem (`udns_edits_total{source}`: `web`, `api`, `mcp`, `dns-update`, `cli`, `server`), conflitos (`udns_conflicts_total`) e conjuntos inativos (`udns_inactive_rrsets`);
     - Certificado TLS (`udns_tls_cert_not_after_timestamp_seconds`, `udns_tls_cert_renewal_failing`);
     - Backup (`udns_backup_last_success_timestamp_seconds{destination}`, `udns_backup_last_size_bytes{destination}`, `udns_backup_failures_total{destination}`, com `destination` em `"local"`, `"s3"`).
   - Documentar as novas métricas em `docs/metrics.md` (removendo a nota de versões futuras!).

## Critérios de aceite

- [ ] `internal/cert` emite e renova certificados via HTTP-01 e TLS-ALPN-01 contra servidor ACME RFC 8555 in-process, persiste com `0600` e preserva o cert atual em falhas de renovação.
- [ ] Auto-reload de certificado em arquivo funciona sem reiniciar e sem derrubar o cert atual em arquivo corrompido.
- [ ] Métricas de edições/conflitos/inativos, certificado e backup implementadas e documentadas em `docs/metrics.md`.
- [ ] Cobertura Linux `internal/cert >= 85%`, `internal/metrics >= 90%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
