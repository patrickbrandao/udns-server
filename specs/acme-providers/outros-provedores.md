# Outros Provedores ACME (Ativos e Descontinuados)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

Este documento consolida provedores ACME adicionais relevantes — incluindo o registro formal de descontinuação de serviços que ainda aparecem em guias antigos na internet.

---

## 1. GlobalSign (Atlas ACME) — **ATIVO**

- **Directory URL (verificada ao vivo):** `https://emea.acme.atlas.globalsign.com/directory` *(nota: `na.acme.atlas.globalsign.com` não resolve em DNS)*.
- **EAB:** obrigatório (`"externalAccountRequired": true`; `Atlas API Key` + `Atlas MAC Key` exibida uma única vez).
- **DNS-01 e wildcards:** suporta `http-01`, **`dns-01`** (inclusive CNAME delegation) e **wildcards** (via `dns-01`), além de pré-validação de domínios no portal Atlas.
- **ARI (RFC 9773):** ativo ao vivo (`https://emea.acme.atlas.globalsign.com/renewal-info`), com janela sugerida padrão de **7 dias a 5 dias** antes da expiração/revogação.
- **PQC:** certificados privados de teste com ML-DSA e SLH-DSA desde mai/2025; sem emissão WebPKI pública PQC via ACME em dez/2026.
- **Links oficiais:**
  - Portal ACME Atlas & Getting Started: `https://docs.globalsign.com/solutions/services/clm/acme`, `https://docs.globalsign.com/solutions/services/clm/acme/getting-started`
  - Gestão de Certificados & ARI: `https://docs.globalsign.com/solutions/services/acme/certificate-management`, `https://docs.globalsign.com/solutions/services/clm/acme/acme-ari`
  - Blog PQC: `https://college.globalsign.com/blog/NSAPQC_20261204/`

---

## 2. HARICA — **ATIVO**

- **Directory URLs (verificadas ao vivo):**
  - Produção: `https://acme-v02.harica.gr/acme/directory` *(ou Flexible ACME por alias `https://acme.harica.gr/<alias>/directory`)*
  - Staging: `https://acme-stg-v02.harica.gr/acme/directory`
- **EAB:** obrigatório (`"externalAccountRequired": true`), gerado no HARICA CertManager (`cm.harica.gr`).
- **DNS-01 e wildcards:** suporta `dns-01`, wildcards, pré-validação DCV no CertManager e MPIC. **CAA:** `harica.gr`.
- **`keyChange`:** **não anunciado** no directory ao vivo (`acme-v02.harica.gr` expõe `newNonce`, `newAccount`, `newOrder`, `revokeCert` e `renewalInfo`).
- **ARI (RFC 9773):** ativo ao vivo em produção (`https://acme-v02.harica.gr/acme/renewal-info`) e staging.
- **PQC (nov–dez/2026):** alterou o tamanho ECDSA padrão para **P-384** em 03/12/2026 e ingressou no piloto PQC ML-DSA da Microsoft Edge em nov/2026 (`ml-dsa-pilot-valid.harica.gr`).
- **Links oficiais:**
  - Flexible ACME & Instruções: `https://www.harica.gr/en/guides/harica-flexible-acme/`, `https://www.harica.gr/en/guides/acme-instructions/`
  - Status & CPS: `https://status.harica.gr/en`, `https://repo.harica.gr/documents/CPS-EL.pdf`
  - PQC & ECDSA P-384: `https://www.harica.gr/en/posts/post-6751/harica-joins-microsofts-post-quantum-pilot-test-ml-dsa-certificates-in-microsoft-edge/`, `https://www.harica.gr/en/posts/post-6928/harica-changes-default-ecdsa-key-size-to-p-384-as-a-precaution`

---

## 3. Actalis — **ATIVO (sem Wildcard via ACME)**

- **Directory URL (verificada ao vivo):** `https://acme-api.actalis.com/acme/directory`
- **EAB:** obrigatório (`"externalAccountRequired": true`, gerado na Área de Cliente; oferece DV gratuito de 90d e planos pagos).
- **Desafios DNS:** suporta `http-01`, **`dns-01`** e **`dns-persist-01`** (`_validation-persist`), além de CAA RFC 8657.
- **Restrição crítica:** **NÃO suporta certificados DV Wildcard via ACME** (útil apenas para certificados por registro / FQDNs explícitos).
- **ARI (RFC 9773):** ativo ao vivo (`https://acme-api.actalis.com/acme/renewal-info`).
- **Links oficiais:**
  - Guia ACME & FAQ: `https://guide.actalis.com/ssl/activation/acme`, `https://guide.actalis.com/faq/SSL/ACME`
  - CPS & PQC White Paper: `https://www.actalis.com/cps-for-tsl-server-certificates`, `https://www.actalis.com/post-quantum-cryptography/white-paper`

---

## 4. Buypass Go SSL — **ENCERRADO**

- **Status verificado ao vivo (2026-12-31):** **Descontinuado definitivamente** (`https://api.buypass.com/acme/directory` retorna `HTTP 404 Not Found`).
- **Cronograma oficial:** anúncio em 18/08/2025; último pedido em 15/10/2025; última emissão em 31/10/2025; encerramento final de CRL/OCSP TLS em 31/10/2026.
- **Recomendação:** não criar perfil predefinido para Buypass Go SSL; alertar na validação caso um operador tente configurar a URL antiga.
- **Links oficiais:** `https://www.buypass.com/products/tls-ssl-certificates/discontinues-issuance-of-tls-ssl-certificates` e `https://www.buypass.com/resources/announcements`

---

## 5. Entrust — **Público vendido à Sectigo; PKIaaS privado ativo**

- **TLS Público (WebPKI):** após desconfiança pelos navegadores em nov/2024, a Entrust vendeu seu negócio público à **Sectigo** em 29/01/2025, com migração integral para o **Sectigo Certificate Manager (SCM)** concluída em **18/09/2025**. Operadores de TLS público devem usar [sectigo.md](sectigo.md).
- **Entrust PKIaaS (PKI Privada) — ATIVO:** mantém ACME privado com EAB obrigatório (fluxo pré-autenticado sem desafio público de domínio), `ca_bundle_file` obrigatório e suporte a **ML-DSA-44/65/87** e hierarquias híbridas.
- **Links oficiais:**
  - Venda e migração para Sectigo: `https://www.entrust.com/company/newsroom/entrust-sells-public-certificate-business-to-sectigo`, `https://www.sectigo.com/resource-library/sectigo-completes-entrust-migration`
  - Docs Entrust PKIaaS ACME: `https://docs.pkiaas.entrust.com/acme/pkiaas/`, `https://docs.pkiaas.entrust.com/acme/pkiaas/eab/`
