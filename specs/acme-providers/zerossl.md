# Provedor ACME: ZeroSSL

Status: aprovada (referência operacional de [025](../025-certificados-automaticos-e-chaves-pqc.md))
Última verificação ao vivo: **2026-12-31**

## 1. Status atual e visão geral

- Provedor comercial DV operando sobre a infraestrutura de CA da **Sectigo** (`Sectigo Public Server Authentication Root R46/E46` cross-signed por `USERTrust`).
- **Mudança crítica de planos 2027 (*ZeroSSL 2027 Pricing*):**
  - Unificação da cota entre Web App, REST API e ACME, encerrando o modelo anterior de ACME gratuito ilimitado com wildcards.
  - **Plano Free:** limitado a **3 certificados** e **sem wildcards** (Web App/API em **01/01/2027**; ACME previsto para o **Q1 2027**).
  - Wildcards via ACME exigem plano pago (**Premium** ou superior).
- **Migração ECC P-384 (14/12/2026):** CA emissora ECC migrada de `ZeroSSL ECC DV SSL CA 2` (P-256) para **`ZeroSSL ECC DV SSL CA 3` (P-384)** antes do corte Chrome P-256 de 15/03/2027.

## 2. Endpoints ACME Directory

- **Produção:** `https://acme.zerossl.com/v2/DV90`
- **ARI exposto no Directory:** `https://ari.trust-provider.com/renewalInfo` *(origem HTTPS distinta do Directory!)*
- **Staging:** **não existe** ambiente de staging próprio (testes de protocolo devem usar Pebble ou Let's Encrypt Staging).

## 3. Conta, EAB, `keyChange` e `revokeCert`

- **EAB obrigatório (`meta.externalAccountRequired: true`):** algoritmo **`HS256`**, `eab_hmac_key` em Base64URL sem padding. Credenciais EAB são **reutilizáveis** entre múltiplos clientes da mesma conta; obtidas no portal (`app.zerossl.com` → Developer) ou via `POST https://api.zerossl.com/acme/eab-credentials` (nunca gerar a cada reinício — há cota diária `2904`/`2905`).
- **`keyChange`:** anunciado em `https://acme.zerossl.com/v2/DV90/keyChange`.
- **`revokeCert`:** **obrigatório via ACME** (`https://acme.zerossl.com/v2/DV90/revokeCert`); certificados emitidos por ACME **não podem** ser revogados pelo painel web do ZeroSSL.

## 4. DNS-01, wildcards, SANs, CAA e DNSSEC

- **DNS-01 e wildcards:** suportados (`*.example.com`, `*.sub.example.com`), sujeitos ao plano pago no Q1 2027.
- **Limites específicos de nome no ACME ZeroSSL:** máximo de **6 labels** em subdomínios (excluindo public suffix e incluindo `*`), teto de **64 caracteres** por nome de domínio e máximo de **100 SANs** por certificado (recomenda-se ordens menores pela lentidão do backend).
- **CAA (pegadinha crítica!):** deve autorizar **`sectigo.com`** (e **NÃO** `zerossl.com`, que faz a emissão falhar!):
  - `meta.caaIdentities`: `["sectigo.com", "trust-provider.com", "usertrust.com", "comodoca.com", "comodo.com"]`.
- **DNSSEC:** validação estrita obrigatória quando presente (`SERVFAIL` bloqueia emissão).

## 5. Algoritmos de chave e PQC

- **Certificado folha:** RSA `2048`/`3072`/`4096` (`8192` rejeitado); ECDSA `P-256` e **`P-384`** *(recomendado)*. Evitar `P-521` (erros recorrentes no backend); **Ed25519 rejeitado**.
- **Conta ACME:** RSA `2048`–`4096` ou ECDSA `P-256`/`P-384` (**Ed25519 rejeitado**; evitar `P-521`).
- **PQC:** sem emissão pública ML-DSA no `DV90` em dez/2026; acompanha o roadmap WebPKI/MTC da controladora Sectigo (2027+).

## 6. Validade, ACME Profiles, ARI e Reutilização de Chave

- **Validade:** **90 dias** no `DV90` (já compatível com o teto de 100d em mar/2027; exigirá redução para ≤ 47d até mar/2029).
- **ACME Profiles:** não suportado.
- **ACME ARI (RFC 9773):** suportado em `https://ari.trust-provider.com/renewalInfo` (com validação estrita do campo `replaces` retornando `401` se o certificado for de outra conta ou sem SAN em comum).
- **Reutilização de chave folha:** sem garantia contratual contra rejeição futura; manter `auto_rotate_on_ca_reject: true` no perfil.

## 7. Rate limits e comportamento operacional

- Sem tabela numérica pública fixa, mas aplica `HTTP 429` e headers **`Retry-After` de até `86400s` (24h)** sob rajadas.
- Erros de cota EAB diária na REST API: `2904`/`2905`; cota de plano: `certificate_limit_reached`.
- Validação/emissão frequentemente lenta (**1 a 10+ minutos** em `processing`), com ocorrência intermitente de `502`/`504` em HTML (Nginx).

## 8. Pegadinhas no cliente ACME em Go

1. **Permitir origem HTTPS distinta no ARI:** `renewalInfo` (`ari.trust-provider.com`) tem host diferente do Directory (`acme.zerossl.com`).
2. **Não bloquear goroutines com `Retry-After` longo:** persistir `next_attempt_at` no estado do certificado em vez de `time.Sleep`.
3. **Tratar `502`/`504` HTML (Nginx) como falhas transitórias retentáveis** e preservar `resp.Body` intacto em erros `4xx` para retry de `badNonce`.
4. **Configurar `caa_identities: ["sectigo.com"]`** no perfil para a checagem prévia local de CAA.
5. **Fallback limpo em erro `401` no campo `replaces`** do ARI.
6. **Validar antes da ordem:** máx. 6 labels (com `*`) e máx. 64 chars por nome.

## 9. Links oficiais para auditoria semanal

- Directory ACME: `https://acme.zerossl.com/v2/DV90`
- Endpoint ARI: `https://ari.trust-provider.com/renewalInfo`
- Docs ACME e EAB: `https://zerossl.com/documentation/acme/`, `https://zerossl.com/documentation/acme/generate-eab-credentials/`
- REST API EAB e códigos de erro: `https://zerossl.com/documentation/api/acme/eab-credentials/`, `https://zerossl.com/documentation/api/error-codes/`
- Planos e cotas (monitorar Q1 2027): `https://zerossl.com/pricing/`
- Ajuda/FAQ, Status e Blog: `https://help.zerossl.com/hc/en-us`, `https://status.zerossl.com/`, `https://zerossl.com/blog/`
- Roadmap PQC da CA subjacente (Sectigo): `https://www.sectigo.com/resource-library`
