# Padrões PQC, X.509, PKCS#8, ACME, OpenSSL 3.5+ e CA/Browser Forum

Status: aprovada (referência técnica normativa para [025](../025-certificados-automaticos-e-chaves-pqc.md), `D-0074`)
Última verificação: **2026-12-31**

## 1. Padrões NIST e IETF LAMPS para X.509, PKCS#8 e CSR

### 1.1 ML-DSA (NIST FIPS 204) — **RFC 9881** (out/2025)
- **OIDs oficiais** (ramo NIST CSOR `2.16.840.1.101.3.4.3`):
  - `id-ml-dsa-44` (Categoria 2, ~128 bits): `2.16.840.1.101.3.4.3.17` — pub `1.312 B`, sig `2.420 B`, seed `32 B`, expanded `2.560 B`.
  - `id-ml-dsa-65` (Categoria 3, ~192 bits): `2.16.840.1.101.3.4.3.18` — pub `1.952 B`, sig `3.309 B`, seed `32 B`, expanded `4.032 B`.
  - `id-ml-dsa-87` (Categoria 5, ~256 bits): `2.16.840.1.101.3.4.3.19` — pub `2.592 B`, sig `4.627 B`, seed `32 B`, expanded `4.896 B`.
- **PKCS#8 (`OneAsymmetricKey`, RFC 5958):** `privateKey` usa `CHOICE` ASN.1 com três representações:
  1. `seed [0] OCTET STRING (SIZE (32))` *(formato padrão recomendado pela RFC e usado na exportação do `udns-server`)*;
  2. `expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896))`;
  3. `both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }`.
  - **Regra obrigatória de validação:** ao importar `both`, rederivar `expandedKey` a partir de `seed` e **rejeitar** a chave se houver qualquer divergência bit-a-bit.
- **X.509 / CSR PKCS#10:** `AlgorithmIdentifier.parameters` **ausente** (nunca `NULL`); *context string* (`ctx`) obrigatoriamente vazia; **Pure ML-DSA apenas** (HashML-DSA não é permitido em X.509 pela RFC 9881).
- **Suporte nativo no `udns-server`:** Go `1.27.5` stdlib (`crypto/mldsa` + suporte nativo em `crypto/x509.MarshalPKCS8PrivateKey`, `ParsePKCS8PrivateKey` e `CreateCertificateRequest`).

### 1.2 SLH-DSA (NIST FIPS 205) — **RFC 9909** (22/12/2025)
- **Modos:** 12 OIDs Pure SLH-DSA (`2.16.840.1.101.3.4.3.20` a `.31`) e 12 OIDs HashSLH-DSA (`.35` a `.46`). `parameters` sempre ausentes; `ctx` vazia; isolamento estrito entre chave Pure e HashSLH-DSA.
- **Tabela de OIDs Pure e tamanhos (FIPS 205 / RFC 9909):**

| Variante | Cat. NIST | OID Pure (`2.16.840.1.101.3.4.3.x`) | Pub | Priv | Assinatura |
|---|---|---|---|---|---|
| `slh-dsa-sha2-128s` / `128f` | 1 | `.20` / `.21` | 32 B | 64 B | 7.856 B / 17.088 B |
| `slh-dsa-sha2-192s` / `192f` | 3 | `.22` / `.23` | 48 B | 96 B | 16.224 B / 35.664 B |
| `slh-dsa-sha2-256s` / `256f` | 5 | `.24` / `.25` | 64 B | 128 B | 29.792 B / 49.856 B |
| `slh-dsa-shake-128s` / `128f` | 1 | `.26` / `.27` | 32 B | 64 B | 7.856 B / 17.088 B |
| `slh-dsa-shake-192s` / `192f` | 3 | `.28` / `.29` | 48 B | 96 B | 16.224 B / 35.664 B |
| `slh-dsa-shake-256s` / `256f` | 5 | `.30` / `.31` | 64 B | 128 B | 29.792 B / 49.856 B |

- **PKCS#8:** `privateKey` carrega diretamente os bytes brutos `SK.seed || SK.prf || PK.seed || PK.root` (64/96/128 B), sem wrapper ASN.1 interno.
- **Suporte no `udns-server`:** `github.com/cloudflare/circl/sign/slhdsa` (já em `go.mod`, com codificador ASN.1 PKCS#8/SPKI/CSR PKCS#10 próprio).

### 1.3 ML-KEM (NIST FIPS 203) — **RFC 9935** (mar/2026)
- **OIDs oficiais** (`2.16.840.1.101.3.4.4`):
  - `id-alg-ml-kem-512` (`.1`): pub `800 B`, seed `64 B`, expanded `1.632 B` (`circl/kem/mlkem/mlkem512`).
  - `id-alg-ml-kem-768` (`.2`): pub `1.184 B`, seed `64 B`, expanded `2.400 B` (stdlib Go `crypto/mlkem`).
  - `id-alg-ml-kem-1024` (`.3`): pub `1.568 B`, seed `64 B`, expanded `3.168 B` (stdlib Go `crypto/mlkem`).
- **PKCS#8:** `CHOICE { seed [0] OCTET STRING (SIZE (64)), expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }`.
- **Uso:** cofre/armazenamento/exportação de chaves de encapsulamento; não assina CSR PKCS#10 (X.509 usa CRMF ou RFC 9883).

### 1.4 Assinaturas Compostas / Híbridas (Composite ML-DSA) — **RFC 10073** (nov/2026)
- **18 combinações oficiais** sob `1.3.6.1.5.5.7.6.37` a `.54`:
  - `.37` `MLDSA44-RSA2048-PSS-SHA256`, `.38` `MLDSA44-RSA2048-PKCS15-SHA256`, `.39` `MLDSA44-Ed25519-SHA512`, `.40` `MLDSA44-ECDSA-P256-SHA256`;
  - `.41` `MLDSA65-RSA3072-PSS-SHA512`, `.42` `MLDSA65-RSA3072-PKCS15-SHA512`, `.43` `MLDSA65-RSA4096-PSS-SHA512`, `.44` `MLDSA65-RSA4096-PKCS15-SHA512`, `.45` `MLDSA65-ECDSA-P256-SHA512`, `.46` `MLDSA65-ECDSA-P384-SHA512`, `.47` `MLDSA65-ECDSA-brainpoolP256r1-SHA512`, `.48` `MLDSA65-Ed25519-SHA512`;
  - `.49` `MLDSA87-ECDSA-P384-SHA512`, `.50` `MLDSA87-ECDSA-brainpoolP384r1-SHA512`, `.51` `MLDSA87-Ed448-SHAKE256`, `.52` `MLDSA87-RSA3072-PSS-SHA512`, `.53` `MLDSA87-RSA4096-PSS-SHA512`, `.54` `MLDSA87-ECDSA-P521-SHA512`.
- **Serialização PKCS#8 final (RFC 10073 §4.2):** concatenação direta `mldsaSeed (32 B) || tradSK` (sem `SEQUENCE OF OneAsymmetricKey` dos drafts preliminares).

## 2. Extensões ACME modernas e JWS PQC

- **RFC 9773 (jun/2025) — ACME Renewal Information (ARI):** `GET` HTTP não autenticado em `<renewalInfo>/<base64url(AKI)>.<base64url(DERSerial)>` + campo `replaces` em `newOrder`.
- **RFC 9964 (mai/2026) — ML-DSA para JOSE/COSE:** introduz `kty: "AKP"` (*Algorithm Key Pair*, campos `pub`/`priv` base64url) e algoritmos JWS **`ML-DSA-44`**, **`ML-DSA-65`** e **`ML-DSA-87`** (já usados em contas ACME em produção na Google Trust Services, `step-ca v0.31.0` e Let's Encrypt staging!).
- **`draft-ietf-acme-profiles-03` (out/2026, IESG Evaluation jan/2027):** campo `meta.profiles` no Directory e `"profile"` em `newOrder`.
- **IETF PLANTS WG (`draft-ietf-plants-merkle-tree-certs`):** Merkle Tree Certificates (MTCs) — rota consolidada da WebPKI pública (Chrome CQRP, Let's Encrypt, GTS, DigiCert, SSL.com) para certificados TLS pós-quânticos em **2027** após retirada do Ballot SC-106 do CA/B Forum.

## 3. OpenSSL 3.5 LTS, 4.0 e 4.1 (interoperabilidade até dez/2026)

- **Releases ativas:** OpenSSL **3.5 LTS** (EOL abr/2030, PQC nativo no default provider), **4.0** (abr/2026, PKCS#8 padrão em todos os utilitários), **4.1** (out/2026, otimizações ML-DSA).
- **Algoritmos nativos no default provider:** RSA (`2048` até **`16384` bits** via `OPENSSL_RSA_MAX_MODULUS_BITS`), ECDSA/ECDH NIST (`P-224`, `P-256`, `P-384`, `P-521`), Brainpool (`P256r1`/`P384r1`/`P512r1`), `Ed25519`, `Ed448`, `X25519`, `X448`, `ML-DSA-44/65/87`, todas as 12 variantes `SLH-DSA`, `ML-KEM-512/768/1024` e `SM2`.
- **Parâmetros PKCS#8 PQC do OpenSSL (`-provparam`):** `seed-only` (recomendado pelas RFCs 9881/9935), `seed-priv` (`both`, padrão quando a seed é retida) e `priv-only` (`expandedKey`). O `udns-server` importa todos os três e exporta `seed-only` por padrão (com opção de escolher `expanded` ou `both`).

## 4. Cronograma CA/Browser Forum — Ballot SC-081v3

| Vigência (data de emissão) | Validade máxima TLS | Reuso máximo de DCV | Reuso máximo SII (OV/EV) |
|---|---|---|---|
| Até 14/03/2026 | 398 dias | 398 dias | 825 dias |
| **15/03/2026** | **200 dias** | **200 dias** | **398 dias** |
| **15/03/2027** | **100 dias** | **100 dias** | **398 dias** |
| **15/03/2029** | **47 dias** | **10 dias** | **398 dias** |

## 5. Links oficiais para monitoramento semanal

- IETF LAMPS WG: `https://datatracker.ietf.org/wg/lamps/documents/`
- IETF ACME WG: `https://datatracker.ietf.org/wg/acme/documents/`
- IETF PLANTS WG (MTCs): `https://datatracker.ietf.org/wg/plants/documents/`
- RFC 9881 (ML-DSA X.509): `https://www.rfc-editor.org/info/rfc9881`
- RFC 9909 (SLH-DSA X.509): `https://www.rfc-editor.org/info/rfc9909`
- RFC 9935 (ML-KEM X.509): `https://www.rfc-editor.org/info/rfc9935`
- RFC 10073 (Composite ML-DSA): `https://www.rfc-editor.org/info/rfc10073`
- RFC 9964 (ML-DSA JOSE/COSE): `https://www.rfc-editor.org/info/rfc9964`
- RFC 9773 (ACME ARI): `https://www.rfc-editor.org/info/rfc9773`
- NIST PQC Project & OIDs CSOR: `https://csrc.nist.gov/projects/post-quantum-cryptography` e `https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration`
- FIPS 203 / 204 / 205: `https://csrc.nist.gov/pubs/fips/203/final`, `https://csrc.nist.gov/pubs/fips/204/final`, `https://csrc.nist.gov/pubs/fips/205/final`
- OpenSSL Releases & EOL: `https://www.openssl-library.org/policies/releasestrat/`
- CA/B Forum SCWG Ballots: `https://cabforum.org/working-groups/server/ballots/`
- Ballot SC-081v3: `https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/`
