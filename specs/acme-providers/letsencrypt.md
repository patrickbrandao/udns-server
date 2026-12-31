# Provedor ACME: Let's Encrypt (ISRG)

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- CA pública gratuita e automatizada via ACME v2 (RFC 8555), executada sobre **Boulder** (Go).
- **Mudanças consolidadas em 2025–2026:**
  - Perfis ACME em produção (`classic`, `tlsserver`, `shortlived`);
  - Limitador de taxa **token bucket** com reposição contínua e *Self-Service Portal* de *unpause*;
  - Encerramento de e-mails de expiração (04/06/2025) e desligamento definitivo do OCSP (06/08/2025; revogação via CRLs);
  - Remoção do EKU `clientAuth` (perfil `tlsclient` encerrado em 08/07/2026);
  - Hierarquia **Generation Y** (mai/2026): raízes `ISRG Root YR` (RSA 4096) e `ISRG Root YE` (ECDSA P-384) com intermediárias `YR1`–`YR3` e `YE1`–`YE3` cross-signed por `ISRG Root X1`/`X2`;
  - **MPIC expandido para 7 perspectivas** (1 primária + 6 remotas) em 10/11/2026;
  - Testes PQC em staging com contas `ML-DSA-44` e **Merkle Tree Certificates (MTCs)**, com meta de GA em produção para **início de fevereiro de 2027**.

## 2. Endpoints ACME Directory

- **Produção:** `https://acme-v02.api.letsencrypt.org/directory`
- **Staging:** `https://acme-staging-v02.api.letsencrypt.org/directory`
- **Testes locais / CI:** **Pebble** (`https://github.com/letsencrypt/pebble`)
- *Atenção:* o Boulder injeta propositalmente uma **chave JSON aleatória** no `/directory` — nunca usar `DisallowUnknownFields()`.

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB:** não exigido.
- **Termos de Serviço:** ler dinamicamente de `meta.termsOfService` e enviar `"termsOfServiceAgreed": true`.
- **`contact`:** opcional (e-mails não são mais usados); se informado com formato inválido ou domínio reservado, falha com `invalidContact`.
- **`keyChange`:** suportado (RFC 8555 §7.3.5).
- **`revokeCert`:** suportado (assinado pela conta ou pela chave do certificado); revogar com `keyCompromise` coloca a chave pública em *blocklist* permanente e não restaura cota de rate limit.

## 4. DNS-01, wildcards, SANs, CAA, DNSSEC e MPIC

- **DNS-01:** único desafio para wildcards (`*.example.com`, `*.sub.example.com`). Pedir apex + wildcard gera **dois TXTs simultâneos** em `_acme-challenge.<domínio>` que devem coexistir e ser limpos após a validação. Suporta delegação CNAME.
- **Limite de SANs:** até **100 SANs** em `classic`; até **25 SANs** em `tlsserver` e `shortlived`.
- **CAA:** `letsencrypt.org` (`issue`, `issuewild`, além de `accounturi` e `validationmethods` da RFC 8657).
- **DNSSEC e MPIC (7 perspectivas):** DNSSEC é validado estritamente quando presente (`SERVFAIL` aborta emissão). Todos os nós NS do cluster precisam ter o TXT replicado antes de acionar a validação.

## 5. Algoritmos de chave e PQC

- **Folha e conta clássicos (`boulder/goodkey/good_key.go`):**
  - **RSA:** `2048`, `3072` e **`4096`** bits apenas (`8192` é rejeitado);
  - **ECDSA:** `P-256` e **`P-384`** *(padrão recomendado no `udns-server`)* (`P-521` desabilitado em produção);
  - **Ed25519 / Ed448:** não suportados em produção.
- **PQC (2026–2027):** chaves de conta `ML-DSA-44` e perfil `mtcshortlived` (MTCs com ML-DSA, 6 dias) em staging no fim de 2026; GA prevista para início de fevereiro de 2027.

## 6. Validade, Perfis ACME, ARI e Reutilização de Chave

| Perfil | Validade (dez/2026) | Reuso Authz | Máx. SANs | Observação |
|---|---|---|---|---|
| `classic` *(padrão)* | 90d → **64d** (10/02/2027) → **45d** (16/02/2028) | 30d → 10d → 7h | 100 | Inclui CN e SKID |
| `tlsserver` | **45 dias** | 7 horas | 25 | Sem CN/SKID |
| `shortlived` | **~160 horas (~6d)** | 7 horas | 25 | Suporta IPs (só HTTP/ALPN) |

- **ACME ARI (RFC 9773):** ativo em `/acme/renewal-info` via **`GET` HTTP puro** (não POST-as-GET). Renovações com `replaces` válido dentro da janela ARI são **isentas** dos rate limits de domínio e duplicata.
- **Reutilização de chave folha:** permitida pelo servidor (desde que diferente da chave da conta e não revogada por `keyCompromise`).

## 7. Rate Limits (Token Bucket)

- **Certificates per Registered Domain:** `50 / 7d` (refill 1 / 202 min; **renovações ARI com `replaces` isentas**).
- **Duplicate Certificates (exact SAN set):** `5 / 7d` (refill 1 / 34h; **ARI isento**).
- **New Orders per Account:** `300 / 3h`.
- **Authorization Failures:** `5 / hora` por identificador/conta; **1.152 falhas consecutivas** pausam o identificador e retornam URL JWT de *unpause* no erro `429`.
- **Pending Authorizations:** `300` por conta.
- **Infraestrutura (`503` + `Retry-After`):** `/new-nonce` 20/s, `/new-order` 300/s, `/renewal-info` 1000/s, `/directory` 40/s.

## 8. Pegadinhas no cliente ACME em Go

1. Aceitar campos desconhecidos no `/directory` (chave JSON aleatória do Boulder).
2. Serializar o pool de `Replay-Nonce` por conta e evitar alternância de IP de saída IPv4/IPv6 durante a mesma ordem.
3. Usar `GET` puro no ARI e `POST-as-GET` nos demais recursos; tratar `alreadyReplaced` sem entrar em loop.
4. Preservar o texto completo de erros `429` para não perder o link JWT de *unpause*.
5. Parsear `Retry-After` tanto como segundos inteiros quanto HTTP-date.
6. Nunca fazer pinning de intermediárias (`YR*`/`YE*`); suportar `Link: rel="alternate"` quando `preferred_chain` for configurado.

## 9. Links oficiais para auditoria semanal

- Directory Prod / Staging: `https://acme-v02.api.letsencrypt.org/directory` | `https://acme-staging-v02.api.letsencrypt.org/directory`
- Documentação / Integração / Rate Limits / Profiles: `https://letsencrypt.org/docs/`, `https://letsencrypt.org/docs/integration-guide/`, `https://letsencrypt.org/docs/rate-limits/`, `https://letsencrypt.org/docs/profiles/`
- Desafios / CAA / Staging / Revogação / Cadeias: `https://letsencrypt.org/docs/challenge-types/`, `https://letsencrypt.org/docs/caa/`, `https://letsencrypt.org/docs/staging-environment/`, `https://letsencrypt.org/docs/revoking/`, `https://letsencrypt.org/certificates/`
- Upcoming Features & Blog RSS: `https://letsencrypt.org/upcoming-features/`, `https://letsencrypt.org/feed.xml`
- Cronograma 90→45d & Roadmap PQC: `https://letsencrypt.org/2025/12/02/from-90-to-45`, `https://letsencrypt.org/2026/06/03/pq-certs`
- Guia ARI: `https://letsencrypt.org/2024/04/25/guide-to-integrating-ari-into-existing-acme-clients`
- API Announcements RSS (prioritário): `https://community.letsencrypt.org/c/api-announcements/18.rss`
- Status: `https://letsencrypt.status.io/`
- Código-fonte Boulder (`good_key.go`) e Pebble: `https://github.com/letsencrypt/boulder/blob/main/goodkey/good_key.go`, `https://github.com/letsencrypt/pebble`
