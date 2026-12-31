# Provedores ACME DNS-01 e Padrões PQC — Catálogo de Referência e Auditoria Semanal

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md), `D-0074`)
Última verificação ao vivo: **2026-12-31**

## Objetivo

Este diretório reúne uma especificação dedicada para cada provedor ACME relevante (público e privado/self-hosted) com foco em validação **DNS-01** (e extensões `dns-account-01` / `dns-persist-01`), além de um guia de referência das RFCs de **Criptografia Pós-Quântica (PQC)**, OpenSSL e CA/Browser Forum.

Cada documento registra:
1. **Endpoints Directory ACME** (produção e staging/sandbox) verificados ao vivo;
2. **Requisitos de conta e EAB** (`HS256`, uso único vs reutilizável, `keyChange`, `revokeCert`);
3. **DNS-01, wildcards, limites de SAN, CAA, DNSSEC e MPIC**;
4. **Algoritmos de chave aceitos e roadmap PQC (2026–2027)**;
5. **Validade, ACME Profiles, ACME ARI (RFC 9773) e política de reuso de chave**;
6. **Rate limits e pegadinhas específicas para implementação do cliente ACME em Go**;
7. **Links oficiais exatos (incluindo feeds RSS/XML e release notes)** para checagem semanal automatizada ou manual.

## Matriz comparativa de provedores (verificada em 2026-12-31)

| Provedor | Arquivo | Escopo | Status | EAB | Desafios DNS | Wildcard | RSA máx. folha | ECDSA folha | Ed25519/Ed448 | PQC via ACME (dez/2026) | ARI (RFC 9773) | ACME Profiles |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Let's Encrypt** | [letsencrypt.md](letsencrypt.md) | Público (gratuito) | Ativo | Não | `dns-01` | Sim | 4096 | P-256, P-384 | Não | Conta `ML-DSA-44` + MTC staging (GA fev/2027) | Sim | Sim (`classic`, `tlsserver`, `shortlived`) |
| **Google Trust Services** | [google-trust-services.md](google-trust-services.md) | Público (gratuito/GCP) | Ativo | Sim (`HS256`, 7d single-use) | `dns-01`, `dns-account-01`, `dns-persist-01` | Sim | 4096 | P-256, P-384 | Não | **Conta `ML-DSA-44/65/87` em produção**; MTC teste jan/2027 | Sim | Sim (`standard`, `minimal`) |
| **ZeroSSL** | [zerossl.md](zerossl.md) | Público (comercial; Free 3 certs sem wildcard em Q1 2027) | Ativo | Sim (`HS256`, reutilizável) | `dns-01` | Pago (Q1 2027) | 4096 | P-256, P-384 | Não | Não em público (Private PQC via Sectigo) | Sim (`ari.trust-provider.com`) | Não |
| **SSL.com** | [sslcom.md](sslcom.md) | Público (comercial; dirs RSA/ECC separados) | Ativo (DV) | Sim (`HS256` — apesar de `meta: false`) | `dns-01` | Sim (pago) | 4096 (CPS até 8192) | P-256, P-384, P-521 | Não | Não em público (Private PKI ML-DSA/SLH-DSA; MTC roadmap) | Anunciado, mas `403` no gateway | Não |
| **DigiCert** | [digicert.md](digicert.md) | Público (CertCentral) e Privado (TLM) | Ativo | Sim (`HS256`) | `dns-01` (+ pré-validação OV/EV) | Sim (inclui apex) | 4096 | P-256, P-384, P-521 | Só Private CA | **TLM Private CA: ML-DSA via ACME**; MTC Early Access público | Sim | Não (definido por EAB/perfil) |
| **Sectigo** | [sectigo.md](sectigo.md) | Público e Privado (SCM) | Ativo | Sim (`HS256`) | `dns-01` (+ pré-validação OV/EV) | Sim (exceto EV) | 4096 | P-256, P-384 | Não em público | **Private PQC ML-DSA no SCM** (abr/2026); público 2027+ | Progressivo | Não (definido no SCM) |
| **Smallstep `step-ca`** | [smallstep-step-ca.md](smallstep-step-ca.md) | Privado / Self-hosted | Ativo (`v0.31.0`) | Opcional | `dns-01` | Sim | 8192+ (Go) | P-256, P-384, P-521 | Ed25519 (não Ed448) | **Sim (`v0.31.0`):** `ML-DSA-44/65/87` em X.509 e JWS conta! | Não | Não (múltiplos provisioners) |
| **HashiCorp Vault PKI** | [hashicorp-vault-pki.md](hashicorp-vault-pki.md) | Privado / Self-hosted | Ativo (Vault 2.x) | Opcional (`eab_policy`) | `dns-01` | Sim | 8192 | P-224, P-256, P-384, P-521 | Ed25519 | **Bloqueado no ACME** (ML-DSA só fora do ACME no Enterprise 2.2+) | Não | Não (roles/issuers) |
| **Keyfactor EJBCA** | [ejbca.md](ejbca.md) | Privado / Enterprise | Ativo (`9.9`) | Opcional (sim./assim.) | `dns-01`, `dns-account-01` | Sim | 8192 | P-256, P-384, P-521 | Ed25519, Ed448 | **Sim:** `ML-DSA`, `SLH-DSA` e `Composite ML-DSA` via ACME! | Sim (desde 9.4) | Não (aliases) |
| **GlobalSign Atlas** | [outros-provedores.md](outros-provedores.md#1-globalsign-atlas-acme) | Público / Privado | Ativo | Sim | `dns-01` | Sim | 4096 | P-256, P-384 | Não | Testes privados ML-DSA/SLH-DSA | Sim (janela 7d–5d) | Não |
| **HARICA** | [outros-provedores.md](outros-provedores.md#2-harica) | Público / Acadêmico | Ativo | Sim | `dns-01` (+ pré-validação) | Sim | 4096 | P-256, P-384 (padrão dez/26) | Não | Piloto ML-DSA Edge (nov/2026) | Sim | Não |
| **Actalis** | [outros-provedores.md](outros-provedores.md#3-actalis) | Público | Ativo | Sim | `dns-01`, `dns-persist-01` | **Não** | 4096 | P-256, P-384 | Não | White paper / lab | Sim | Não |
| **Buypass Go SSL** | [outros-provedores.md](outros-provedores.md#4-buypass-go-ssl--encerrado) | Público | **Encerrado** (HTTP 404) | — | — | — | — | — | — | — | — | — |
| **Entrust** | [outros-provedores.md](outros-provedores.md#5-entrust--público-vendido-à-sectigo-pkiaas-privado-ativo) | Público → **Sectigo**; Privado PKIaaS ativo | Público encerrado; PKIaaS ativo | Sim | Público via Sectigo | Público via Sectigo | — | — | — | PKIaaS privado suporta ML-DSA | Via Sectigo | — |

Documento transversal de normas PQC e criptografia assimétrica: **[pqc-x509-openssl.md](pqc-x509-openssl.md)**.

## Marcos normativos globais (2026–2029)

1. **15/03/2026 (em vigor):** Ballot SC-081v3 Fase 1 (validade TLS máxima **200 dias** / reuso DCV **200 dias**) + validação DNSSEC obrigatória na perspectiva primária.
2. **10/02/2027:** Let's Encrypt reduz perfil `classic` de 90d para **64 dias** (reuso de autorização cai para 10d); meta de GA para **Merkle Tree Certificates (MTCs)** com ML-DSA no início de **fevereiro de 2027**.
3. **01/03/2027:** DigiCert reduz validade para **99 dias**, remove `clientAuth` EKU e ativa enforcement de `CAA accounturi` e `validationmethods`.
4. **15/03/2027:** Ballot SC-081v3 Fase 2 (validade TLS máxima **100 dias** / reuso DCV **100 dias**) + **Google Chrome v164+** deixa de confiar em CAs intermediárias/raízes ECDSA **P-256** (obrigando migração para cadeias **P-384** ou RSA).
5. **16/02/2028:** Let's Encrypt reduz `classic` para **45 dias** (reuso de autorização de 7h).
6. **15/03/2029:** Ballot SC-081v3 Fase 3 (validade TLS máxima **47 dias** / reuso DCV **10 dias**).

## Roteiro de auditoria semanal

Execute semanalmente (manualmente ou por automação de leitura):
1. **Sondar os endpoints `/directory` ao vivo** de cada provedor ativo e comparar `meta.profiles`, `meta.caaIdentities`, `meta.externalAccountRequired`, `renewalInfo` e `keyChange` contra os arquivos desta pasta.
2. **Conferir feeds RSS/XML prioritários:**
   - Let's Encrypt API Announcements: `https://community.letsencrypt.org/c/api-announcements/18.rss` e `https://letsencrypt.org/feed.xml`
   - Google Trust Services Updates: `https://pki.goog/updates/updates.rss` e `https://docs.cloud.google.com/feeds/certificate-manager-release-notes.xml`
   - Smallstep `step-ca` Releases: `https://github.com/smallstep/certificates/releases`
   - EJBCA Changelog / Community Releases: `https://docs.keyfactor.com/ejbca/latest/ejbca-change-log-summary` e `https://github.com/Keyfactor/ejbca-ce/releases`
   - DigiCert Change Logs: `https://docs.digicert.com/en/whats-new/change-log/certcentral-change-log.html` e `https://docs.digicert.com/en/whats-new/release-notes/trust-lifecycle-manager-release-notes.html`
   - Sectigo SCM Release Notes: `https://docs.sectigo.com/scm/scm-enterprise-release-notes/whats-new`
   - ZeroSSL Blog & Pricing: `https://zerossl.com/blog/` e `https://zerossl.com/pricing/`
   - SSL.com PQC & ACME: `https://www.ssl.com/faqs/post-quantum-cryptography/` e `https://www.ssl.com/tag/acme/`
   - Vault Release Notes: `https://developer.hashicorp.com/vault/docs/updates/release-notes`
   - Padrões PQC / ACME / MTC: IETF LAMPS (`https://datatracker.ietf.org/wg/lamps/documents/`), IETF ACME (`https://datatracker.ietf.org/wg/acme/documents/`), IETF PLANTS (`https://datatracker.ietf.org/wg/plants/documents/`) e CA/B Forum (`https://cabforum.org/working-groups/server/ballots/`).
3. **Registrar atualizações** diretamente no arquivo do provedor afetado e abrir tarefa em `tasks/open/` quando houver mudança de protocolo, novo algoritmo PQC ou alteração de perfil ACME suportado.
