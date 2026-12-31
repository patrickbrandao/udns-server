# Provedor ACME: DigiCert (CertCentral e DigiCert ONE TLM)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- Serviço ACME unificado sobre **DigiCert ONE**, suportado tanto no **CertCentral** (DV/OV/EV/Wildcard/Multi-Domain públicos) quanto no **DigiCert Trust Lifecycle Manager (TLM)** (multi-CA e **DigiCert Private CA** incluindo PQC).
- *Nota sobre EOL de out/2026 (`ALERT85`):* o CertCentral encerrou sensores de Discovery/Managed Automation em 01/10/2026, mas **ACME e APIs seguem 100% suportados**.
- Credenciais ACME legadas (pré-30/01/2024 em `acme.digicert.com`) foram descontinuadas e o hostname legado não resolve mais em DNS.

## 2. Endpoints ACME Directory (verificados ao vivo)

- **Produção Global / EUA:** `https://one.digicert.com/mpki/api/v1/acme/v2/directory` *(não usar `one.us.digicert.com` — retorna NXDOMAIN — nem o legado `acme.digicert.com`)*
- **Produção UE:** `https://one.nl.digicert.com/mpki/api/v1/acme/v2/directory`
- **Produção Japão:** `https://one.digicert.co.jp/mpki/api/v1/acme/v2/directory`
- **Demo / Homologação:** `https://demo.one.digicert.com/mpki/api/v1/acme/v2/directory`
- **DigiCert Private CA on-premises:** `https://<ca-server>/certificate-authority/api/v1/acme/directory`
- **Query params opcionais (CertCentral):** preservar `?action=enroll`, `?action=renew&orderId=<ID>`, `?action=reissue&orderId=<ID>`, `?action=duplicate&orderId=<ID>`.
- Produto/validação/perfil são definidos **no lado do servidor pelo EAB KID** (não há URLs separadas por DV/OV/EV).

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB obrigatório (`meta.externalAccountRequired: true`):** algoritmo **`HS256`**, HMAC em Base64URL sem padding. Exibido apenas uma vez na criação no CertCentral/TLM; permanece válido até revogação/regeneração.
- **`keyChange`:** anunciado em `.../mpki/api/v1/acme/v2/key-change`.
- **`revokeCert`:** suportado em `.../mpki/api/v1/acme/v2/revoke-cert` com motivos `unspecified`, `keyCompromise`, `affiliationChanged`, `superseded` e `cessationOfOperation`.

## 4. DNS-01, wildcards, SANs, CAA, DNSSEC e pré-validação

- **DNS-01 e wildcards:** único desafio para wildcards. **Atenção:** ao emitir `*.example.com`, a DigiCert **inclui automaticamente o domínio base `example.com`** sem custo extra (exigindo validação e CAA para ambos).
- **Pré-validação:** em **DV** não há reuso de DCV (toda ordem exige novo desafio DNS-01); em **OV/EV**, se o domínio já estiver pré-validado no CertCentral, a autorização retorna `status: "valid"` dispensando desafio DNS-01.
- **Limite de SANs:** até **250 SANs** por credencial ACME / OV Multi-Domain (100 SANs em EV Multi-Domain).
- **CAA:** `digicert.com` (e marcas do grupo). Como `example.com` entra junto em wildcards, usar `issue "digicert.com"` mesmo quando houver `issuewild`. **Atenção 01/03/2027:** inicia enforcement de `accounturi` e `validationmethods` (`dns-01`, `ca-tbr-7`, `http-01`) — não adicionar `accounturi` antes de 01/03/2027.
- **DNSSEC e MPIC (`ALERT73`, `SO499`):** validação DNSSEC estrita desde 03/03/2026; **MPIC com 6 perspectivas remotas em ≥ 2 RIRs** desde 01/12/2026.

## 5. Algoritmos de chave e PQC

- **TLS público (CertCentral CP/CPS v7.07 §6.1.5):** RSA `2048`/`3072`/`4096`; ECDSA `P-256`, **`P-384`** e `P-521` (migração para raízes G5 RSA4096 e ECC P-384); **Ed25519 não aceito em TLS público** (apenas Private CA).
- **PQC (2026–2027):**
  - **PKI Privada (TLM + DigiCert Private CA — JÁ EM PRODUÇÃO VIA ACME!):** suporta **`ML-DSA-44`**, **`ML-DSA-65`** e **`ML-DSA-87`** (template *CA Manager Private Server Certificate* com clientes ACME compatíveis com ML-DSA e servidores Apache ≥ 2.4.52 / Nginx ≥ 1.22.1 + OpenSSL ≥ 3.5), além de **SLH-DSA** (12 variantes) e **ML-KEM** em Private CA.
  - **TLS Público:** em dez/2026 lançou o **Merkle Tree Certificates (MTC) Early Access Program** visando adoção pública em 2027.

## 6. Validade, ACME Profiles e ARI

- **Validade (sempre 1 dia abaixo do teto SC-081v3):** **199 dias** (desde 24/02/2026) → **99 dias** (01/03/2027 17:00 UTC) → **46 dias** (início de 2029). EKU `clientAuth` bloqueada a partir de 01/03/2027.
- **ACME Profiles:** não anunciado em `meta.profiles` (controlado pelo perfil EAB no CertCentral/TLM).
- **ACME ARI (RFC 9773):** ativo em produção em todas as regiões (`.../mpki/api/v1/acme/v2/renewal-info`) e no DigiCert Private CA.

## 7. Rate limits e peculiaridades corporativas

- Sem cota fixa pública por domínio; regido por contrato/assinatura, *seat licenses* (TLM), restrições configuráveis por chave (`allowed_order_count`, `sans` máx. 250) e `HTTP 429 rateLimited`. Services API: 100 req/5s e 1.000 req/3 min.
- Exige **aprovação automática** ativada no CertCentral para evitar ordens paradas.

## 8. Pegadinhas no cliente ACME em Go

1. Usar múltiplos perfis configuráveis (um por EAB KID / produto / organização / região), preservando query params da URL do Directory.
2. Tolerar campos extras em `meta` (`issuerDomainNames`, `accountHashPrefix` — não usar `DisallowUnknownFields()`).
3. Checar `authz.Status == "valid"` antes de tentar publicar DNS-01 (domínios pré-validados OV/EV).
4. Não incluir CN > 64 chars nem EKU `clientAuth` no CSR.
5. Alertar na checagem CAA de wildcard que `issue "digicert.com"` também é exigido.

## 9. Links oficiais para auditoria semanal

- Directories: `https://one.digicert.com/mpki/api/v1/acme/v2/directory` | `https://one.nl.digicert.com/mpki/api/v1/acme/v2/directory` | `https://one.digicert.co.jp/mpki/api/v1/acme/v2/directory` | `https://demo.one.digicert.com/mpki/api/v1/acme/v2/directory`
- Change Logs (prioritário): `https://docs.digicert.com/en/whats-new/change-log/certcentral-change-log.html`, `https://docs.digicert.com/en/whats-new/release-notes/trust-lifecycle-manager-release-notes.html`, `https://docs.digicert.com/en/digicert-private-ca/ca-manager-release-notes.html`
- Docs ACME CertCentral & TLM (incl. ML-DSA): `https://docs.digicert.com/en/certcentral/automate-certificate-lifecycle/third-party-acme-client-integration.html`, `https://docs.digicert.com/en/trust-lifecycle-manager/automate-management-of-certificates/acme-automation-service/create-and-manage-acme-automation-profiles/create-acme-based-certificate-profiles.html`
- PQC, MTC Early Access & Playbook: `https://docs.digicert.com/en/platform-overview/understand-the-digicert-one-platform/digicert-solutions-for-post-quantum-computing.html`, `https://www.digicert.com/news/digicert-opens-early-access-to-merkle-tree-certificates`
- Validade 99d (01/03/2027), CAA, DNSSEC, MPIC & CPS: `https://knowledge.digicert.com/general-information/99-day-validity-public-tls-certificates-2027`, `https://docs.digicert.com/en/certcentral/perform-domain-control-validation--dcv-/validate-domains-and-perform-validation-checks/manage-dns-caa-records/dns-caa-resource-record-check.html`, `https://knowledge.digicert.com/solution/using-mpic-to-verify-domain-control`, `https://www.digicert.com/legal-repository`
