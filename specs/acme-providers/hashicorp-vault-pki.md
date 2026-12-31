# Provedor ACME: HashiCorp Vault PKI (Motor ACME Nativo)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação: **2026-12-31**

## 1. Status atual e visão geral

- O PKI Secrets Engine do HashiCorp Vault oferece servidor **ACME v2 (RFC 8555)** nativo (desde Vault 1.14, ativo no Vault 2.x) para emissão contra CAs privadas gerenciadas pelo Vault.

## 2. Endpoints ACME Directory e `ca_bundle_file`

- **Mount padrão:** `https://<vault-addr>/v1/<mount>/acme/directory`
- **Com escopo de issuer/role:**
  - `https://<vault-addr>/v1/<mount>/issuer/<issuer_ref>/acme/directory`
  - `https://<vault-addr>/v1/<mount>/roles/<role>/acme/directory`
  - `https://<vault-addr>/v1/<mount>/issuer/<issuer_ref>/roles/<role>/acme/directory`
- **`ca_bundle_file`:** obrigatório no cliente ACME do `udns-server` quando o HTTPS do Vault usa certificado de CA privada interna.

## 3. Conta e EAB

- **EAB configurável (`eab_policy`):** `not-required` *(padrão)*, `new-account-required` ou `always-required` (ou forçado globalmente via `VAULT_DISABLE_PUBLIC_ACME`).
- Gerado via `vault write -f <mount>/acme/new-eab` (`id` = KID, `key` = HMAC).
- Endpoints `/v1/<mount>/acme/*` não usam `X-Vault-Token`.

## 4. DNS-01 e wildcards

- Suporta `http-01`, **`dns-01`** e `tls-alpn-01`.
- **DNS interno / split-horizon:** suporta `dns_resolver` (`<host>:<port>`) em `config/acme` (apontável diretamente para o `udns-server`!).
- **Wildcards:** suportados via `dns-01` quando liberados na role (`allow_wildcard_certificates`, `allow_bare_domains`, `allow_subdomains`) ou `sign-verbatim`.

## 5. Algoritmos de chave e PQC

- **RSA:** `2048`, `3072`, `4096` e até **`8192`** bits.
- **ECDSA:** `P-224`, `P-256`, **`P-384`** e `P-521`.
- **Ed25519:** suportado no PKI e no ACME (CAs Ed25519 não suportam OCSP).
- **Status PQC (`ml-dsa`):** embora o **Vault Enterprise 2.2+** suporte X.509 `ml-dsa-44/65/87` no PKI engine, a documentação oficial declara expressamente que **ACME ainda NÃO suporta chaves ML-DSA** — fluxos ACME no Vault exigem CAs RSA, ECDSA ou Ed25519 até atualização futura.

## 6. Validade, ACME Profiles e ARI

- **Validade:** controlada por `max_ttl` em `config/acme` (padrão `2160h` / 90d) e pela role PKI.
- **ACME Profiles:** não suportado (selecionado via URL `/roles/<role>/acme/directory`).
- **ACME ARI (RFC 9773):** **não suportado nativamente**.

## 7. Peculiaridades operacionais (pré-requisitos no Vault)

1. O mount **precisa** de tuning de headers HTTP (`vault secrets tune -allowed-response-headers=Link,Location,Replay-Nonce,Last-Modified -passthrough-request-headers=If-Modified-Since <mount>/`), caso contrário clientes ACME falham.
2. Configurar `cluster_path` (`config/cluster`) antes de habilitar ACME.
3. Roles usadas por ACME exigem **`no_store=false`**.
4. Usar `delegation_check.mode: disabled` (ou resolver interno) no perfil do `udns-server` para domínios privados.

## 8. Links oficiais para auditoria semanal

- ACME no Vault PKI: `https://developer.hashicorp.com/vault/docs/secrets/pki/acme`
- Troubleshooting ACME & Considerações PKI (PQC/Ed25519): `https://developer.hashicorp.com/vault/docs/secrets/pki/troubleshooting-acme`, `https://developer.hashicorp.com/vault/docs/secrets/pki/considerations`
- Referência API PKI e Issuance: `https://developer.hashicorp.com/vault/api-docs/secret/pki`, `https://developer.hashicorp.com/vault/api-docs/secret/pki/issuance`
- Release Notes Vault (prioritário — monitorar liberação de ML-DSA em ACME e ARI): `https://developer.hashicorp.com/vault/docs/updates/release-notes`
- Blog Vault Enterprise 2.2 PQC: `https://www.hashicorp.com/en/blog/vault-enterprise-advances-identity-security-pki-and-crypto-agility`
