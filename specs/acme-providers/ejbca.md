# Provedor ACME: Keyfactor EJBCA (Corporativo / Privado / Pioneiro PQC)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação: **2026-12-31** (`EJBCA 9.9`, dez/2026)

## 1. Status atual e visão geral

- Uma das CAs corporativas/privadas mais completas em automação **ACME v2**, sendo referência líder em **PQC padronizado via ACME** (`ML-DSA`, `SLH-DSA` e `Composite ML-DSA`), **ACME ARI (RFC 9773)**, **`dns-account-01`** e **Open MPIC**.

## 2. Endpoints ACME Directory e `ca_bundle_file`

- **Padrão sem mTLS:** `https://<ejbca-host>:8442/ejbca/acme/directory` *(ou porta 443 atrás de proxy)*
- **Com mTLS:** `https://<ejbca-host>:8443/ejbca/acme/directory`
- **Por Alias nomeado:** `https://<ejbca-host>:8442/ejbca/acme/<alias>/directory` *(ou `?configurationId=<alias>`)*
- **`ca_bundle_file`:** configurar no perfil do `udns-server` quando a CA privada do EJBCA não estiver no trust store do SO.

## 3. Conta, EAB e `revokeCert`

- **EAB configurável por alias:** suporta tanto **EAB simétrico (`HS256`)** quanto **EAB assimétrico**, além de mTLS opcional.
- **`revokeCert` (pegadinha PQC!):** ao revogar assinando com a chave do próprio certificado (em vez da chave de conta), o EJBCA aceita apenas chaves **RSA e ECDSA** — para certificados PQC, assinar `revokeCert` com a **chave da conta ACME**.

## 4. DNS-01, `dns-account-01`, wildcards, CAA e Open MPIC

- **Desafios suportados:** `http-01`, **`dns-01`** (com IPv6 e recomendação DNSSEC), **`dns-account-01`** (desde EJBCA 9.3 — delegação CNAME por conta), `tls-alpn-01` e `device-attest-01`.
- **Wildcards:** habilitados por alias (`Wildcard Certificate Issuance Allowed`), exigindo `dns-01` por padrão.
- **Open MPIC + CAA RFC 8657 (`accounturi`, `validationmethods`):** suportados e expandidos até o EJBCA 9.9 (dez/2026).

## 5. Algoritmos de chave e PQC via ACME (JÁ EM PRODUÇÃO!)

Confirmado na matriz oficial *Supported Algorithms* com protocolo `ACME`:
- **Clássicos:** **RSA até `8192` bits** (PKCS#1 v1.5 e PSS), **ECDSA** (`P-256`, `P-384`, `P-521`, etc.), **`Ed25519`** e **`Ed448`**!
- **PQC suportado diretamente em CSR / `finalize` via ACME:**
  - **ML-DSA (FIPS 204 / RFC 9881):** **`ML-DSA-44`**, **`ML-DSA-65`**, **`ML-DSA-87`** (desde EJBCA 9.1);
  - **SLH-DSA (FIPS 205 / RFC 9909):** todas as variantes **`SLH-DSA-SHA2-*`** e **`SLH-DSA-SHAKE-*`** (`128/192/256`, `s/f`, desde EJBCA 9.3);
  - **Composite ML-DSA (RFC 10073):** assinaturas híbridas ML-DSA + RSA/ECDSA/Ed448 (desde EJBCA 9.5).
- **Atenção operacional (JWS vs CSR):** para máxima compatibilidade no EJBCA, usar chave de conta ACME clássica (`ECDSA P-384` ou `RSA 4096`) e enviar o CSR folha assinado em **ML-DSA / SLH-DSA / Composite**!
- *Nota de edição:* desde EJBCA 9.6, HSM Crypto Tokens exigem Enterprise Edition (Community mantém soft crypto tokens).

## 6. ACME ARI (RFC 9773) e Profiles

- **ACME ARI (RFC 9773):** suportado nativamente desde EJBCA 9.4 (`/ejbca/acme/renewalInfo/{uniqueIdentifier}`), com `replaces` em `newOrder` e janela sugerida configurável.
- **ACME Profiles:** controlado por alias nomeado na URL do directory.

## 7. Links oficiais para auditoria semanal

- Documentação ACME: `https://docs.keyfactor.com/ejbca/latest/acme`
- Matriz oficial de Algoritmos (coluna ACME + PQC): `https://docs.keyfactor.com/ejbca/latest/supported-algorithms`
- Documentação PQC (ML-DSA, SLH-DSA, RFC 9881, HSMs): `https://docs.keyfactor.com/ejbca/latest/post-quantum-cryptography-keys-and-signatures`
- Resumo do Changelog (prioritário): `https://docs.keyfactor.com/ejbca/latest/ejbca-change-log-summary`
- Releases EJBCA Community (GitHub): `https://github.com/Keyfactor/ejbca-ce/releases`
