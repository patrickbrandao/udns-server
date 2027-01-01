# Zone Certificates & Managed Asymmetric / Post-Quantum Keys

`udns-server` can automatically issue, renew, store, replicate, and distribute TLS certificates for authoritative primary
zones (`zone` + `*.zone`) and individual DNS records (`mail.zone`, `api.zone`, etc.), backed by a unified versioned
asymmetric and Post-Quantum Cryptography (PQC) private key vault.

All cryptographic primitives — including NIST PQC standards — are implemented natively without third-party DNS or
cryptographic libraries (`D-0024`), and private material is encrypted at rest under `master.key` and replicated across
cluster nodes over P2P protocol `v5`.

## Supported Asymmetric & Post-Quantum Algorithms

Managed keys support generating, importing, rotating, signing PKCS#10 CSRs, and exporting PKCS#8 PEMs (`seed`,
`expanded`, or `both` encoding for PQC keys, compatible with OpenSSL 3.5+):

| Family | Algorithms | Notes |
|---|---|---|
| **ML-DSA (FIPS 204, RFC 9881)** | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | Post-Quantum signatures; default `seed` PKCS#8 format |
| **SLH-DSA (FIPS 205, RFC 9909)** | `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-sha2-192s`, `slh-dsa-sha2-192f`, `slh-dsa-sha2-256s`, `slh-dsa-sha2-256f`, `slh-dsa-shake-128s`, `slh-dsa-shake-128f`, `slh-dsa-shake-192s`, `slh-dsa-shake-192f`, `slh-dsa-shake-256s`, `slh-dsa-shake-256f` | Stateless hash-based Post-Quantum signatures |
| **ML-KEM (FIPS 203, RFC 9935) & X-Wing** | `ml-kem-512`, `ml-kem-768`, `ml-kem-1024`, `xwing` | Post-Quantum and hybrid key encapsulation (`can_sign: false`) |
| **Composite ML-DSA (RFC 10073)** | `mldsa44-rsa2048-pss-sha256`, `mldsa44-rsa2048-pkcs15-sha256`, `mldsa44-ed25519-sha512`, `mldsa44-ecdsa-p256-sha256`, `mldsa65-rsa3072-pss-sha512`, `mldsa65-rsa3072-pkcs15-sha512`, `mldsa65-rsa4096-pss-sha512`, `mldsa65-rsa4096-pkcs15-sha512`, `mldsa65-ecdsa-p256-sha512`, `mldsa65-ecdsa-p384-sha512`, `mldsa65-ecdsa-brainpoolp256r1-sha512`, `mldsa65-ed25519-sha512`, `mldsa87-ecdsa-p384-sha512`, `mldsa87-ecdsa-brainpoolp384r1-sha512`, `mldsa87-ed448-shake256`, `mldsa87-rsa3072-pss-sha512`, `mldsa87-rsa4096-pss-sha512`, `mldsa87-ecdsa-p521-sha512` | All 18 official hybrid PQC + classical signatures |
| **ECDSA** | `ecdsa-p224`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521` | Default ACME leaf algorithm: `ecdsa-p384` (via `auto`) |
| **RSA** | `rsa-2048`, `rsa-3072`, `rsa-4096`, `rsa-8192`, `rsa-16384` | `rsa-16384` is import-only unless `keys.allow_rsa_16384_generate: true` |
| **Edwards & Montgomery** | `ed25519`, `ed448`, `x25519`, `x448` | `x25519` and `x448` are key-agreement only (`can_sign: false`) |

## Automatic ACME DNS-01 Issuance & Multi-Provider Profiles

Configure `zone_certificates` in `config.yaml` (see [Configuration](configuration.md)) with one or more ACME provider
profiles. Only the `letsencrypt` profile is pre-populated by default; operators can add any RFC 8555 ACME v2 provider
such as `letsencrypt-staging`, `zerossl`, `google-trust-services`, `digicert`, `sectigo`, `sslcom`, `step-ca`, `ejbca`,
or another private/commercial CA with optional External Account Binding (`eab_kid` / `eab_hmac_key`):

```yaml
zone_certificates:
  enabled: true
  default_enabled: false
  default_profile: letsencrypt
  default_include_apex: true
  default_include_wildcard: true
  default_key_algorithm: auto # resolves to ecdsa-p384 for classical profiles or ml-dsa-65 for PQC profiles
  default_rotate_on_renew: false
  require_quorum: true
  delegation_check:
    mode: iterative # iterative | resolvers | disabled
    timeout: 10s
  profiles:
    letsencrypt:
      directory: https://acme-v02.api.letsencrypt.org/directory
      email: ops@example.com
      accept_terms: true
      caa_identities:
        - letsencrypt.org
```

Key operational behaviors:

- **Shared ACME accounts per profile:** each profile registers one shared ACME account replicated across the cluster.
  Global Administrators can roll the shared account key via RFC 8555 §7.3.5 `keyChange`
  (`POST /api/v1/keys/zone-certificates/accounts/{profile}/roll-key` or MCP `roll_zone_acme_account_key`).
- **Pre-issuance delegation & CAA checks:** before contacting the CA, the coordinator verifies that the zone is
  publicly delegated to this server (`iterative` root-to-zone resolver by default, or configured recursive `resolvers`,
  or `disabled` for lab/private CAs) and that local `CAA` records authorize the profile's `caa_identities`. Zones not
  yet delegated enter `waiting_delegation` with exponential backoff (`30s` -> `6h`) without consuming CA rate limits;
  incompatible CAA records enter `caa_blocked`.
- **Cluster leader election & quorum:** in multi-node clusters, deterministic rendezvous hashing elects one node per
  `(zone, cert_id)` to run the ACME order, publish `_acme-challenge` TXT records, wait for peer replication, clean up
  the TXT records, and commit the issued certificate version + private key into P2P `v5`.
- **ACME Renewal Information (ARI, RFC 9773):** renewals automatically honor CA-suggested maintenance/revocation
  windows when supported by the provider, falling back to `renew_before_fraction` (default `1/3` remaining lifetime).
- **Key reuse by default (`rotate_on_renew: false`):** renewals reuse the bound managed key version by default to
  preserve DANE/TLSA pinning; enable `rotate_on_renew: true` (or call `/rotate` manually) to generate `vN+1` on
  renewal. If a CA rejects key reuse, `auto_rotate_on_ca_reject: true` automatically rotates the key and retries.

## Manual Certificates & 5-Year History Retention

Operators can upload externally purchased or long-lived (1+ year) certificates via
`PUT /api/v1/zones/{zone}/certificate/upload` (or `/zones/{zone}/certificates/{cert}/upload` and MCP
`upload_zone_certificate`). If `private_key_pem` is omitted, the server matches the certificate's public key against
existing managed keys in the vault (ideal after generating a CSR with `POST /zones/{zone}/keys/{key}/csr`).

Every certificate version (`v1`, `v2`, ...) and every managed key version is retained for `retention.certificates`
(default `5y`, configurable `90d`–`30y`). Daily retention cleanup never deletes the active official version or any key
version still referenced by a retained certificate version.

## Per-Record Self-Service (`dns01_enabled`)

When `dns01_enabled: true` is active on a zone (automatically true when the primary ACME wildcard certificate is active,
or enabled independently on `PUT /zones/{zone}/certificate/config`):

- Any user or API token with edit permission on a specific record in the `@default` view (strictly respecting
  `record_rules`) can create, renew, configure, upload, revoke, delete, and download a dedicated `scope: "record"`
  certificate for that exact FQDN (and a dedicated managed key with `owner_record`), without gaining access to the
  zone-wide wildcard `default` certificate or other records.
- Marking `auto_certificate: true` on an RRset write (`PUT /zones/{zone}/rrsets/{name}/{type}`,
  `POST /zones/{zone}/batches`, or MCP `apply_changes`) automatically creates or links the dedicated record certificate.

## Configurable Private Key & Download Policy (`keys.*` and `mcp.*`)

To support frictionless automation (`curl`, `udns-server cert pull`, AI agents) by default while permitting strict
enterprise compliance when needed, all private-key download gates are configurable in `config.yaml`:

| Setting | Default | Effect when `true` |
|---|---|---|
| `keys.require_reauth_for_download` | `false` | Requires recent password reauthentication (`POST /session/reauthenticate`) for web sessions downloading private keys |
| `keys.require_encrypted_export` | `false` | Forces PKCS#8 encrypted PEM with a passphrase (`>= 12` chars in `X-UDNS-Export-Passphrase` or request body) on all private key downloads and exports |
| `keys.zone_cert_require_special_capability` | `false` | Requires explicit `download_certificates` (account) or `download_zone_certificates: true` (token) even for administrators and zone editors |
| `keys.require_special_token_capability` | `true` | Governs `specs/020` keys (DNSSEC, TSIG, server TLS, and system keys), requiring `manage_keys: true` / `export_private_keys: true` on API and MCP tokens (zone certificates and managed keys use `keys.zone_cert_require_special_capability`) |
| `mcp.zone_certificates_private_key` | `true` | When `false`, hides `download_zone_certificate_bundle` and `get_managed_key_private` from MCP and refuses `include_private: true` |

Regardless of policy, every response carrying private key material sets `Cache-Control: no-store` and
`Pragma: no-cache`, zeroes temporary secret buffers in memory (`clear()`), emits a `security` log and `audit_log`
record, and never logs private key bytes or passphrases.

## Pulling Certificates on Web Servers (`udns-server cert pull`)

`udns-server cert pull` fetches a certificate bundle over HTTPS, uses `If-None-Match` (`<out>/.udns-etag`) to exit `0`
on `304 Not Modified` without touching files or reloading the web server, verifies all 6 SHA-256 digests and
certificate↔private-key cryptographic match, writes files atomically (`0600` on `privkey.pem`, `0644` on `pubkey.pem`,
`cert.pem`, `chain.pem`, `fullchain.pem`, and `SHA256SUMS`), and only then executes `--reload-cmd`:

```sh
# Pull the primary wildcard certificate once (ideal for cron or systemd timer)
UDNS_API_URL="https://dns.example.net" \
UDNS_API_TOKEN="udns_..." \
udns-server cert pull \
  --zone example.com \
  --out /etc/ssl/example.com \
  --reload-cmd "nginx -t && systemctl reload nginx"

# Pull a dedicated per-record certificate continuously (sidecar mode)
udns-server cert pull \
  --url https://dns.example.net \
  --token-file /run/secrets/udns-cert-token \
  --zone example.com \
  --cert mail.example.com \
  --out /etc/ssl/mail.example.com \
  --watch --interval 5m \
  --reload-cmd "postfix reload"
```

Create a dedicated read-only API token with `role: viewer`, `download_zone_certificates: true`, and optional
`certificates: ["mail.example.com"]` allowlist so web servers can pull only the certificates they need without DNS edit
or DNSSEC/TSIG permissions.
