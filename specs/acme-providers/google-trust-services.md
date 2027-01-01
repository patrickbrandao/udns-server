# Provedor ACME: Google Trust Services (GTS / Google Cloud Public CA)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- Em Disponibilidade Geral (GA), **100% gratuito** por certificado emitido (exige apenas projeto GCP com `publicca.googleapis.com` habilitada para gerar EAB; pode ser usado em qualquer nuvem ou on-premises).
- **Atenção operacional:** excluir o projeto GCP invalida todas as contas ACME vinculadas a ele.
- **Marcos de 2026:** IDNs Punycode (fev/2026), fim de `clientAuth` EKU (abr/2026), fim definitivo de OCSP (01/05/2026), **ACME Profiles** (`standard`/`minimal`) e **`dns-account-01`** (jul/2026), **`dns-persist-01`** (set/2026), **chaves de conta ACME pós-quânticas ML-DSA em produção** e migração das intermediárias para ECDSA P-384 (`WE6`) e RSA 4096 (`WR6`) (dez/2026).

## 2. Endpoints ACME Directory

- **Produção:** `https://dv.acme-v02.api.pki.goog/directory`
  - Query opcional **`?chain_attributes=ecc`**: solicita emissão pela cadeia ECDSA P-384 (`WE6`) em vez do padrão global RSA.
  - Query opcional **`?issuer_tag=wr6`**: opt-in para intermediária RSA 4096 `WR6` (padrão RSA a partir de jan/2027).
- **Staging:** `https://dv.acme-v02.test-api.pki.goog/directory` (EAB gerado contra `https://preprod-publicca.googleapis.com/`; raízes de teste em `https://pki.goog/test_roots.pem`).

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB obrigatório (`meta.externalAccountRequired: true`):**
  - Gerado via `gcloud publicca external-account-keys create` (papel IAM `roles/publicca.externalAccountKeyCreator`).
  - Algoritmo **`HS256`** com `b64MacKey` em **Base64URL sem padding** (`base64.RawURLEncoding`).
  - **Validade de 7 dias e uso único (single-use):** deve ser consumido no `newAccount` em até 7 dias; após registrado, a conta ACME não expira e deve ser persistida/sincronizada no cluster (`KindZoneCertAccount`).
- **`keyChange`:** suportado em `/key-change`, inclusive migração in-place para chaves de conta **ML-DSA** preservando `Account URI`, cache de 8 dias e `dns-persist-01`.
- **`revokeCert`:** suportado em `/revoke-cert` (conta emissora, outra conta validada para todos os FQDNs ou chave privada do certificado).

## 4. Desafios DNS, wildcards, SANs, CAA, DNSSEC e MPIC

- **Desafios DNS suportados:**
  1. **`dns-01`** (padrão RFC 8555 — TXT em `_acme-challenge.<domínio>`);
  2. **`dns-account-01`** (jul/2026 — `_<hash>._acme-challenge.<domínio>`);
  3. **`dns-persist-01`** (set/2026 — `_validation-persist.<domínio>` com `pki.goog; accounturi=<URI>; policy=wildcard`).
- **Wildcards:** suportados via desafios DNS (`*.example.com`, `*.sub.example.com`). Cache de autorização ACME por conta: **8 dias**.
- **Limite de SANs:** referência operacional de até **100 SANs** por certificado.
- **CAA:** **`pki.goog`**, com suporte oficial a RFC 8657 (`accounturi` e `validationmethods`). Falhas de lookup CAA nunca permitem emissão.
- **DNSSEC e MPIC:** validação DNSSEC estrita e corroboração MPIC obrigatórias.

## 5. Algoritmos de chave e PQC

- **Certificados folha (CP/CPS v6.12 §6.1.5):**
  - **RSA:** `2048`, `3072` e **`4096`** bits apenas;
  - **ECDSA:** `P-256` e **`P-384`** apenas (`P-521` só para CAs; **Ed25519 não suportado**).
- **Chaves de conta ACME (PQC JÁ EM PRODUÇÃO!):**
  - Clássicas: RSA e ECDSA (`ES256`/`ES384`);
  - **Pós-quânticas (RFC 9964 — `kty: "AKP"`):** **`ML-DSA-44`**, **`ML-DSA-65`** e **`ML-DSA-87`** ativos em produção e staging desde dez/2026!
- **Roadmap PQC folha (2027):** endpoint de teste de **Merkle Tree Certificates (MTCs)** em **janeiro de 2027** seguido por produção em 2027; revogação total das intermediárias P-256 (`WE1`–`WE5`) até **15/03/2027**.

## 6. Validade, ACME Profiles, ARI e Reutilização de Chave

- **Validade:** padrão **90 dias** (teto CP/CPS 93d); aceita validade curta customizada de **1 a 90 dias** via `notBefore`/`notAfter` em `newOrder`.
- **ACME Profiles:** `standard` *(padrão)* e `minimal` *(cadeia ECC enxuta, sem CN/SKID/BasicConstraints/keyEncipherment)*.
- **ACME ARI (RFC 9773):** ativo em `/renewal-info` (produção e staging).
- **Reutilização de chave folha (IMPORTANTE!):** o CP/CPS v6.12 §4.6.1 declara que a GTS **não oferece renovação reutilizando o mesmo par de chaves folha** — o perfil GTS no `udns-server` deve manter `auto_rotate_on_ca_reject: true` (ou `rotate_on_renew: true`) para gerar automaticamente versão `vN+1` da chave identificada a cada renovação.

## 7. Rate limits oficiais (por projeto GCP)

- `newOrder`: **100 / hora**
- `newAccount`: **25 / min**, **100 / hora**
- `newAuthz`: **300 / hora**; `authz` poll: **600 / min**
- `challenge`: **100 / min**; `cert` poll: **50 / min**; `revokeCert`: **25 / 30s**
- Honrar `HTTP 429` + `Retry-After`.

## 8. Pegadinhas no cliente ACME em Go

1. **Quatro divergências oficiais da RFC 8555:**
   - Respostas `429` não trazem header `Link`;
   - Objeto `Account` não inclui o campo `orders`;
   - Ignora header `Accept` no download de certificado;
   - **Não suporta retry de challenge falho** — após erro, criar **nova ordem** na tentativa seguinte.
2. **Omitir `notBefore`/`notAfter` zero-value:** usar `*time.Time` com `omitempty` (zero-value causa `malformed`).
3. **Múltiplos TXT em `_acme-challenge`:** publicar **RRs `TXT` distintos**, nunca concatenar strings no mesmo RR.
4. **Cadeias alternativas (`Link: rel="alternate"`):** o download padrão inclui cross-sign GlobalSign; processar `rel="alternate"` se `preferred_chain` for pedido; lembrar que o emissor padrão é RSA salvo uso de `?chain_attributes=ecc` ou perfil `minimal`.
5. **Não incluir `ExtKeyUsageClientAuth`** no CSR (rejeitado desde abr/2026) nem exigir OCSP.

## 9. Links oficiais para auditoria semanal

- Directory Prod / Staging: `https://dv.acme-v02.api.pki.goog/directory` | `https://dv.acme-v02.test-api.pki.goog/directory`
- Feed RSS de atualizações GTS (prioritário): `https://pki.goog/updates/updates.rss`
- Feed XML Release Notes Certificate Manager: `https://docs.cloud.google.com/feeds/certificate-manager-release-notes.xml`
- Docs Public CA / Tutorial / Cotas: `https://docs.cloud.google.com/certificate-manager/docs/public-ca`, `https://docs.cloud.google.com/certificate-manager/docs/public-ca-tutorial`, `https://docs.cloud.google.com/certificate-manager/docs/quotas`
- Portal PKI / Profiles / Divergências ACME / Hierarquia: `https://developers.google.com/public-key-infrastructure`, `https://developers.google.com/public-key-infrastructure/profiles`, `https://developers.google.com/public-key-infrastructure/faq/acme-divergences`, `https://developers.google.com/public-key-infrastructure/faq/ca-hierarchy`
- Repositório / CP-CPS / Raízes / Status: `https://pki.goog/repository/`, `https://pki.goog/GTS-CP-CPS-TLS.html`, `https://pki.goog/roots.pem`, `https://status.pki.goog/`
- Anúncios PQC / ML-DSA / `dns-account-01` / `dns-persist-01`:
  - `https://developers.google.com/public-key-infrastructure/updates/december2026-mldsa-account-keys`
  - `https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults`
  - `https://developers.google.com/public-key-infrastructure/updates/july2026-dns-account-01`
  - `https://developers.google.com/public-key-infrastructure/updates/september2026-dns-persist-01`
