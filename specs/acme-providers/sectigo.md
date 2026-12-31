# Provedor ACME: Sectigo (Certificate Manager — SCM e CaaS)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- CA comercial e corporativa (também absorveu a base pública da Entrust em set/2025) operando ACME v2 via **Sectigo Certificate Manager (SCM)** (*Sectigo Public ACME* e *Universal ACME* multi-CA) e **Partner Services / CaaS**, cobrindo DV, OV, EV e **Private CA** (incluindo Private PQC ML-DSA desde abr/2026).

## 2. Endpoints ACME Directory

- **Público DV:** `https://acme.sectigo.com/v2/DV`
- **Público OV:** `https://acme.sectigo.com/v2/OV` *(em fluxos CaaS também `https://acme.secure.trust-provider.com/v2/OV`)*
- **Público EV:** `https://acme.sectigo.com/v2/EV`
- **SCM Enterprise Universal ACME (US / Global):** `https://acme.enterprise.sectigo.com`
- **SCM Regional UE:** `https://acme.eu.sectigo.com`
- **Demo / Sandbox:** `https://acme.demo.sectigo.com`
- **SCM Private CA / Custom Tenant:** URL específica por tenant exibida em *Enrollment > ACME* no console SCM (`cert-manager.com`, `eu.cert-manager.com` ou `hard.cert-manager.com`).

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB obrigatório (`HS256`, Base64URL):** gerado no console SCM (*Enrollment > ACME > Accounts > Add*) ou via API CaaS.
  - **Pegadinha crítica de estado no SCM:** contas SCM individuais consomem o EAB no registro inicial (`Pending` → `Valid`); perder a chave/URL da conta e reenviar o mesmo EAB falha (*"not awaiting external account binding"*). Persistir e replicar `KindZoneCertAccount` no cluster resolve esse risco.
  - Organização e Departamento definidos na criação da conta são **imutáveis**.
- **`keyChange` e `revokeCert`:** anunciados nos diretórios ACME v2; em contas OV/EV/Enterprise no SCM, políticas administrativas podem exigir revogação pelo portal/API do SCM.

## 4. DNS-01, wildcards, SANs, CAA, DNSSEC e CNAME delegation

- **DNS-01 e CNAME delegation:** plenamente suportados em *Sectigo Public ACME* e CaaS. Em *Universal ACME* / OV / EV com domínios pré-validados no SCM, a autorização retorna `status: "valid"` sem desafio DNS-01.
- **Wildcards:** suportados em DV, OV e Private CA (incluindo Multi-Domain Wildcard via `dns-01`); **proibidos em EV**.
- **Limite de SANs:** varia por produto/contrato (3–100 iniciais; 250 padrão comercial; até 1.000 em contratos Enterprise SCM).
- **CAA:** **`sectigo.com`** *(legados `comodoca.com` e `usertrust.com` ainda aceitos no CPS)*; suporta RFC 8657 (`accounturi`, `validationmethods`).
- **DNSSEC e MPIC:** validação DNSSEC estrita (inclusive no destino de CNAME) e MPIC multi-perspectiva obrigatórios.

## 5. Algoritmos de chave e PQC

- **Conta ACME:** RSA `2048`–`4096` ou ECDSA `P-256`/`P-384` (**Ed25519 não suportado**; evitar `P-521`).
- **Certificado folha público:** RSA `2048`/`3072`/`4096`; ECDSA `P-256` e **`P-384`** *(recomendado)*; **Ed25519 não suportado** em WebPKI pública.
- **PQC (2026–2027):**
  - **Private PQC no SCM (lançado em abril/2026):** CAs privadas gerenciadas em HSM virtual emitindo **`ML-DSA-44`**, **`ML-DSA-65`** e **`ML-DSA-87`** (FIPS 204), integradas a ACME/SCEP/EST no SCM; **SLH-DSA** em desenvolvimento/Quantum Labs.
  - **WebPKI pública:** roadmap alinhado a 2027+ conforme aprovação dos root stores/MTCs.

## 6. Validade, ACME Profiles e ARI

- **Validade (SC-081v3):** **199 dias** (aplicado desde 12/03/2026; reuso DCV de 198d) → **100 dias** (15/03/2027) → **47 dias** (15/03/2029). **Não enviar `notBefore`/`notAfter`** (controlados pelo Certificate Profile no SCM; divergência retorna `malformed`).
- **ACME Profiles:** não expõe `meta.profiles` dinâmico; controlado por URL/conta EAB no SCM.
- **ACME ARI (RFC 9773):** adoção progressiva; detectar dinamicamente `renewalInfo` no JSON do directory.

## 7. Rate limits e peculiaridades corporativas

- Sem tabela fixa pública por domínio; regido por contrato/assinatura/saldo (`urn:sectigo:params:acme:error:unauthorized` em conta suspensa ou fora do escopo) + proteção `HTTP 429`.

## 8. Pegadinhas no cliente ACME em Go

1. Suportar URLs distintas por tipo/região/tenant sem assumir endpoint único.
2. Tratar `authz.Status == "valid"` / `order.Status == "ready"` pulando desafio DNS-01 em domínios pré-validados.
3. Persistir e replicar o estado da conta ACME (`KindZoneCertAccount`) para não queimar EAB single-use no SCM.
4. Suportar filas lentas (`processing`) e `Retry-After` elevados via agendamento assíncrono (`next_attempt_at`), sem `notBefore`/`notAfter` na ordem.
5. Usar ECDSA P-256/P-384 ou RSA 2048–4096 na conta ACME (nunca Ed25519).

## 9. Links oficiais para auditoria semanal

- Portal Docs & ACME SCM: `https://docs.sectigo.com/`, `https://docs.sectigo.com/scm/scm-administrator/enrollment-endpoints/acme/understanding-acme-endpoints.html`, `https://docs.sectigo.com/scm/scm-administrator/enrollment-endpoints/acme/adding-acme-accounts.html`
- Release Notes SCM (prioritário): `https://docs.sectigo.com/scm/scm-enterprise-release-notes/whats-new`
- Quantum Labs / PQC Readiness / Private PQC ML-DSA: `https://www.sectigo.com/quantum-labs`, `https://www.sectigo.com/resource-library/post-quantum-cryptography-readiness-hub`, `https://www.sectigo.com/news-releases/sectigo-advances-post-quantum-readiness-with-private-pqc-certificates-built-into-sectigo-certificate-manager`
- Ballot SC-081v3 & Repositório Legal (CPS): `https://www.sectigo.com/resource-library/sectigo-cab-reduce-ssl-tls-certificates-lifespan-47-days`, `https://www.sectigo.com/legal`
- Status: `https://sectigo.status.io`
