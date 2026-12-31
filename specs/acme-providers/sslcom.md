# Provedor ACME: SSL.com

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- CA comercial operando ACME v2 sobre backend **EJBCA** atrás de AWS API Gateway / CloudFront.
- **Em produção via ACME:** apenas **DV** (mapeado automaticamente por SANs para Basic SSL, Wildcard SSL, Premium SSL e Multi-Domain UCC/SAN SSL). Endpoints ACME para OV/EV seguem como lançamento futuro.
- Em dez/2026 está concluindo a migração das intermediárias ECDSA P-256 para **P-384** antes do prazo Chrome de 15/03/2027.

## 2. Endpoints ACME Directory (separados por RSA vs ECC!)

| Ambiente | Algoritmo folha | Directory URL verificada ao vivo |
|---|---|---|
| **Produção** | **RSA** | `https://acme.ssl.com/sslcom-dv-rsa` |
| **Produção** | **ECDSA (ECC)** | `https://acme.ssl.com/sslcom-dv-ecc` |
| **Sandbox** | **RSA** | `https://acme-try.ssl.com/sslcom-dv-rsa` |
| **Sandbox** | **ECDSA (ECC)** | `https://acme-try.ssl.com/sslcom-dv-ecc` |

- *Atenção:* não usar `/sslcom-dv/directory` nem sufixo `/directory` — ambos retornam `HTTP 403 MissingAuthenticationTokenException` ao vivo.
- Contas e registros ACME precisam ser persistidos **separadamente** para o diretório RSA e o diretório ECC.

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB obrigatório na prática (`HS256`, Base64URL sem padding):** obtido no portal (Dashboard → Developers → API credentials) ou via `POST https://sws.sslpki.com/acme/create_credentials` (revendedores).
  - **Pegadinha crítica:** o JSON do directory retorna `"externalAccountRequired": false` mesmo exigindo EAB comercialmente! O cliente **nunca** deve omitir o EAB com base nesse booleano.
- **`keyChange`:** anunciado no directory.
- **`revokeCert`:** anunciado e suportado, porém revogar apenas com a conta ACME pode retornar erro genérico; a própria SSL.com recomenda assinar a revogação com a **chave privada do certificado folha**.
- **`Account.orders`:** não suportado.

## 4. DNS-01, wildcards, SANs, CAA e DNSSEC

- **DNS-01 e wildcards:** totalmente suportados (wildcards exigem `dns-01` e conta paga/saldo; múltiplos TXTs simultâneos em `_acme-challenge` para apex + wildcard, com remoção obrigatória após validação).
- **Limite de SANs:** até **500 SANs** (Multi-Domain UCC/SAN SSL).
- **CAA:** `ssl.com` (`issue` e `issuewild`).
- **DNSSEC e MPIC:** validação DNSSEC até a raiz IANA obrigatória desde 15/03/2026 + MPIC obrigatório.

## 5. Algoritmos de chave e PQC

- **Certificado folha:** RSA `2048`/`3072`/`4096` (CP/CPS prevê até `8192`, requer diretório `sslcom-dv-rsa`); ECDSA `P-256`, **`P-384` *(recomendado)*** e `P-521` (requer diretório `sslcom-dv-ecc`); **Ed25519/Ed448 não suportados** em TLS público.
- **PQC:** sem emissão WebPKI pública em dez/2026; **Private PKI (Digital Trust Platform)** já suporta `ML-DSA` (FIPS 204) e `SLH-DSA` (FIPS 205), e a SSL.com participa do roadmap de **Merkle Tree Certificates (MTCs)** com ACME para 2027+.

## 6. Validade, ACME Profiles e ARI

- **Validade:** máximo de **200 dias** desde 11/03/2026 (caindo para 100d em 15/03/2027 e 47d em 15/03/2029; reuso DCV de 200d).
- **ACME Profiles:** não suportado.
- **ACME ARI (RFC 9773):** **pegadinha verificada ao vivo** — o directory anuncia `"renewalInfo"`, mas requisições `GET` ao endpoint retornam **`HTTP 403 MissingAuthenticationTokenException`** no AWS API Gateway. Deve ser tratado como **best-effort não-fatal**.

## 7. Rate limits e faturamento

- A SSL.com declara **não impor rate limits artificiais** de emissão no ACME.
- Cada emissão bem-sucedida é cobrada automaticamente conforme o produto mapeado pelos SANs (Basic, Premium, Wildcard ou Multi-Domain UCC/SAN); wildcards não são gratuitos.

## 8. Pegadinhas no cliente ACME em Go

1. Usar dois perfis distintos (ex.: `sslcom-ecc` e `sslcom-rsa`) ou rotear pelo tipo de chave folha para o directory correspondente.
2. Enviar EAB `HS256` sempre que `eab_kid`/`eab_hmac_key` estiverem configurados, ignorando `meta.externalAccountRequired: false`.
3. Aceitar **`HTTP 204`** (além de `200`) em `HEAD newNonce`.
4. Tratar `HTTP 403` no endpoint `renewalInfo` (ARI) como indisponível sem falhar a renovação.
5. Implementar fallback de assinatura com a **chave privada do certificado** em `revokeCert`.

## 9. Links oficiais para auditoria semanal

- Directories Prod: `https://acme.ssl.com/sslcom-dv-rsa` | `https://acme.ssl.com/sslcom-dv-ecc`
- Directories Sandbox: `https://acme-try.ssl.com/sslcom-dv-rsa` | `https://acme-try.ssl.com/sslcom-dv-ecc`
- Guia ACME, Produto e Sandbox: `https://www.ssl.com/guide/ssl-tls-certificate-issuance-and-revocation-with-acme/`, `https://www.ssl.com/products/website-security/acme/`, `https://www.ssl.com/guide/using-sslcom-sandbox-testing-integration/`
- EAB Revendedores & CAA: `https://www.ssl.com/how-to/generate-acme-credentials-for-reseller-customers/`, `https://www.ssl.com/how-to/configure-caa-records-to-authorize-ssl.com/`
- Repositório & CP/CPS: `https://www.ssl.com/repository/`, `https://legal.ssl.com/documents/SSLcom-CP-CPS.pdf`
- PQC FAQ & Recomendações: `https://www.ssl.com/faqs/post-quantum-cryptography/`, `https://www.ssl.com/article/ssl-post-quantum-cryptography-recommendations/`
- Artigos ACME & Fork `acme4j`: `https://www.ssl.com/tag/acme/`, `https://github.com/SSLcom/acme4j`
