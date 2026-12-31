# Provedor ACME: Smallstep (`step-ca`) — CA Privada / Self-Hosted

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação: **2026-12-31** (`step-ca v0.31.0`, lançada em 16/12/2026)

## 1. Status atual e visão geral

- Principal CA privada open-source em Go (`smallstep/certificates`), com servidor ACME v2 nativo por provisioners. Ideal para redes corporativas, domínios internos (`.internal`, `.lan`), testes locais e **adoção imediata de PQC (`ML-DSA`) via ACME**.
- **`v0.31.0` (16/12/2026):** consolidou endurecimento de validação de propriedade de autorizações ACME e integrou **suporte nativo a `ML-DSA` em certificados X.509 (PR `#2785`) e chaves de conta ACME JWS (PR `#2882`)** sobre Go 1.27+.

## 2. Endpoint ACME Directory e `ca_bundle_file`

- **Padrão de URL:** `https://<host>:<port>/acme/<provisioner-name>/directory` (porta comum `:9000` ou `:8443`).
- **`ca_bundle_file` obrigatório:** por ser CA privada, o cliente ACME do `udns-server` deve carregar `root_ca.crt` no `x509.CertPool` do perfil (`ca_bundle_file`).

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB opcional:** ativável via `"requireEAB": true` no provisioner (`HS256`/`HS384`/`HS512`; notar que a gestão completa de chaves EAB via Admin API pertence sobretudo à versão comercial Smallstep Certificate Manager).
- **`keyChange` (PEGADINHA CRÍTICA!):** anunciado no directory, mas **não implementado** — devolve **`HTTP 501 Not Implemented`** (Issue `#2900`), e `acme/errors.go` mapeia erroneamente o `type` para `rejectedIdentifier` (Issue `#2906`). O cliente Go **nunca** deve entrar em retry em `HTTP 501` no `keyChange`.
- **`revokeCert`:** funcional (assinado pela conta `kid` ou pela chave do certificado `jwk`). Suporta revogação passiva por padrão ou CRL ativa (`/1.0/crl`) com `generateOnRevoke: true`.

## 4. DNS-01, wildcards, SANs, resolvedor interno e CAA

- **DNS-01 e wildcards:** plenamente suportados (inclusive domínios privados/internos e delegação CNAME).
- **Resolvedor DNS do `step-ca`:** usa o resolver do SO por padrão ou flag global `step-ca config.json --resolver <ip>:<port>` (essencial em split-horizon/testes; PR `#2485` para resolver por provisioner ainda aberta).
- **Limite de SANs:** sem teto fixo baixo (regido por `policy` e limites HTTP); CN vazio por padrão salvo `"forceCN": true`.
- **CAA:** não impõe validação/bloqueio CAA por padrão (Issue `#887`); apenas anuncia `meta.caaIdentities` se configurado.

## 5. Algoritmos de chave e PQC (v0.31.0+)

- **RSA:** mínimo **2048 bits** (`2048`, `3072`, `4096`, `8192` aceitos pelo Go crypto); `< 2048` rejeitado (`malformed`).
- **ECDSA:** `P-256`, **`P-384`** e `P-521` (contas e folha).
- **EdDSA:** **`Ed25519`** suportado em contas (`EdDSA`) e certificados folha; **Ed448 não suportado**.
- **PQC — ML-DSA (FIPS 204 — JÁ INTEGRADO EM `v0.31.x`!):**
  - Certificados folha X.509: **`ML-DSA-44`**, **`ML-DSA-65`** e **`ML-DSA-87`** (PR `#2785`);
  - Chaves de conta ACME JWS: **`ML-DSA-44/65/87`** (PR `#2882`, ambiente público de teste `pqc.step.toys`);
  - **SLH-DSA:** apenas parsing/inspeção em `certinfo` (sem emissão ACME nativa até dez/2026).

## 6. Validade, ACME Profiles, ARI e Reutilização de Chave

- **Validade padrão:** **`24h`** (`minTLSCertDuration: 5m`, `maxTLSCertDuration: 24h`, ambos totalmente configuráveis em `claims`, inclusive 90d+). Aceita `notBefore`/`notAfter` em `newOrder` dentro dos limites de `claims`.
- **ACME Profiles:** não suportado (Issue `#2460`; usar múltiplos provisioners ACME).
- **ACME ARI (RFC 9773):** não suportado (Issue `#2162` — fora de prioridade).
- **Reutilização de chave folha:** plenamente permitida.

## 7. Rate limits

- O `step-ca` open-source **não possui rate limiting embutido** (usar proxy reverso externo se necessário). Exige banco de dados (`db` no `ca.json`) para estado ACME (`v0.30.0+` alerta se ausente).

## 8. Pegadinhas no cliente ACME em Go

1. **Renovação proporcional obrigatória (`1/3` restante = 8h em certs de 24h):** nunca usar janela fixa em dias!
2. **Tratar `HTTP 501` no `keyChange` como `not_supported` sem retry** (evita loop infinito das Issues `#2900`/`#2906`).
3. **Timeout máximo de polling DNS-01:** erros de lookup TXT podem manter o desafio em `pending` (Issue `#1365`).
4. **Usar `delegation_check.mode: disabled`** (ou resolver interno) no perfil do `udns-server` quando emitir domínios internos privados.
5. **Enviar `termsOfServiceAgreed: true`** sempre que `meta.termsOfService` existir (`v0.28.4+`).

## 9. Links oficiais para auditoria semanal

- Releases `smallstep/certificates` (prioritário): `https://github.com/smallstep/certificates/releases`
- Docs ACME / Provisioners / Configuração: `https://smallstep.com/docs/step-ca/acme-basics/`, `https://smallstep.com/docs/step-ca/provisioners`, `https://smallstep.com/docs/step-ca/configuration`
- Estratégia PQC Smallstep: `https://smallstep.com/blog/preparing-for-q-day-where-smallstep-stands-on-post-quantum-cryptography`
- Código-fonte ACME (`acme.go` e `middleware.go`): `https://github.com/smallstep/certificates/blob/master/authority/provisioner/acme.go`, `https://github.com/smallstep/certificates/blob/master/acme/api/middleware.go`
- Issues/PRs monitoradas: PQC `#2867` (`https://github.com/smallstep/certificates/discussions/2867`), ML-DSA PRs `#2785` e `#2882`, `keyChange` `#2900` / `#2906`, ARI `#2162`, Profiles `#2460`, DNS resolver por provisioner `#2485`, CAA `#887`.
