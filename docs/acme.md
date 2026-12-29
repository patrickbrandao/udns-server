# ACME DNS-01 and DNS UPDATE

`udns-server` supports automated ACME DNS-01 certificate validation through two mechanisms:

1. **HTTP API** with an ACME-restricted API token (`acme_only: true`).
2. **DNS UPDATE (RFC 2136 / RFC 3007)** authenticated with an ACME-restricted **TSIG key (RFC 8945)** on the DNS port
   (UDP and TCP).

> **Important: always point each ACME client to the same server.**
>
> Issuing a certificate for a domain and its wildcard (for example `example.com` and `*.example.com`) writes two TXT
> values to the same `_acme-challenge.example.com` RRset at the same time. If two concurrent writes hit **different**
> servers in the group at the same instant, the newer RRset version wins and overwrites the other value. Configure every
> ACME client to talk to a single server (for example `ns1.example.net`); changes propagate automatically to all
> connected servers in the group.

## ACME restriction

Both API tokens and TSIG keys accept `acme_only: true` and an optional `acme_name`:

- Only `TXT` records whose **first label is `_acme-challenge`** can be read or modified.
- Access is restricted to the allowed zone(s) and, when `acme_name` is set, only to `_acme-challenge.<acme_name>` and
  `_acme-challenge.<subdomains>.<acme_name>`.
- Attempting to touch any other record type or name is refused (`403` in the API, `REFUSED` in DNS UPDATE).
- If the owning account is deactivated or loses editor permission on the zone, the token or TSIG key stops working
  immediately (re-checked inside the write transaction).

---

## Option 1: ACME DNS-01 via the HTTP API

### 1. Create an ACME-restricted token

Create a token while signed in with a browser or CLI **session** (tokens cannot create other tokens). The secret is
returned once:

```sh
curl -sS -X POST https://ns1.example.net/api/v1/tokens \
  -H 'Content-Type: application/json' \
  -H 'X-UDNS-Request: web' \
  -b cookies.txt \
  -d '{
    "name": "certbot-app",
    "role": "editor",
    "zones": ["example.com"],
    "acme_only": true,
    "acme_name": "app.example.com",
    "expires_at": null
  }'
```

Save the returned `secret` in a file readable only by the ACME client (`0600`), for example `/etc/letsencrypt/udns.token`.

### 2. Reading, updating and cleaning `_acme-challenge` TXT records

Record names in `/api/v1/zones/{zone}/rrsets/{name}/{type}` are **relative to the zone** (for example
`_acme-challenge` for `example.com`, or `_acme-challenge.app` for `app.example.com`). Always use optimistic concurrency
(`If-None-Match: *` when creating, `If-Match: "<version>"` when updating or deleting) so concurrent validations for a
domain and its wildcard preserve each other's TXT values.

#### Certbot manual hooks (`curl` + `jq`)

Point both hooks at the **same** `UDNS_API` server (for example `https://ns1.example.net`).

`/etc/letsencrypt/udns-auth.sh` (`chmod 0700`):

```sh
#!/usr/bin/env bash
set -euo pipefail

UDNS_API="https://ns1.example.net/api/v1"
UDNS_ZONE="example.com"
UDNS_TOKEN="$(cat /etc/letsencrypt/udns.token)"

# Compute relative RRset name: "_acme-challenge" for apex or "_acme-challenge.sub" for sub.example.com.
if [[ "${CERTBOT_DOMAIN}" == "${UDNS_ZONE}" ]]; then
  REL_NAME="_acme-challenge"
else
  SUB="${CERTBOT_DOMAIN%.${UDNS_ZONE}}"
  REL_NAME="_acme-challenge.${SUB}"
fi

URL="${UDNS_API}/zones/${UDNS_ZONE}/rrsets/${REL_NAME}/TXT"
VALUE="\"${CERTBOT_VALIDATION}\""

for _ in 1 2 3 4 5; do
  RESP="$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer ${UDNS_TOKEN}" "${URL}")"
  CODE="${RESP##*$'\n'}"
  BODY="${RESP%$'\n'*}"

  if [[ "${CODE}" == "404" ]]; then
    HDR="If-None-Match: *"
    RECORDS="$(jq -cn --arg v "${VALUE}" '[$v]')"
  elif [[ "${CODE}" == "200" ]]; then
    VER="$(jq -r '.version' <<<"${BODY}")"
    HDR="If-Match: \"${VER}\""
    RECORDS="$(jq -c --arg v "${VALUE}" '(.records + [$v]) | unique' <<<"${BODY}")"
  else
    echo "unexpected GET status ${CODE}: ${BODY}" >&2
    exit 1
  fi

  PUT_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "${URL}" \
    -H "Authorization: Bearer ${UDNS_TOKEN}" \
    -H 'Content-Type: application/json' \
    -H "${HDR}" \
    -d "$(jq -cn --argjson recs "${RECORDS}" '{ttl: 60, records: $recs}')")"

  if [[ "${PUT_CODE}" == "200" || "${PUT_CODE}" == "201" ]]; then
    sleep 2
    exit 0
  fi
  if [[ "${PUT_CODE}" != "412" ]]; then
    echo "unexpected PUT status ${PUT_CODE}" >&2
    exit 1
  fi
done
echo "failed after retries due to concurrent updates" >&2
exit 1
```

`/etc/letsencrypt/udns-cleanup.sh` (`chmod 0700`):

```sh
#!/usr/bin/env bash
set -euo pipefail

UDNS_API="https://ns1.example.net/api/v1"
UDNS_ZONE="example.com"
UDNS_TOKEN="$(cat /etc/letsencrypt/udns.token)"

if [[ "${CERTBOT_DOMAIN}" == "${UDNS_ZONE}" ]]; then
  REL_NAME="_acme-challenge"
else
  SUB="${CERTBOT_DOMAIN%.${UDNS_ZONE}}"
  REL_NAME="_acme-challenge.${SUB}"
fi

URL="${UDNS_API}/zones/${UDNS_ZONE}/rrsets/${REL_NAME}/TXT"
VALUE="\"${CERTBOT_VALIDATION}\""

for _ in 1 2 3 4 5; do
  RESP="$(curl -sS -w '\n%{http_code}' -H "Authorization: Bearer ${UDNS_TOKEN}" "${URL}")"
  CODE="${RESP##*$'\n'}"
  BODY="${RESP%$'\n'*}"
  [[ "${CODE}" == "404" ]] && exit 0
  [[ "${CODE}" == "200" ]] || exit 1

  VER="$(jq -r '.version' <<<"${BODY}")"
  REMAINING="$(jq -c --arg v "${VALUE}" '[.records[] | select(. != $v)]' <<<"${BODY}")"

  if [[ "${REMAINING}" == "[]" ]]; then
    STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE "${URL}" \
      -H "Authorization: Bearer ${UDNS_TOKEN}" \
      -H "If-Match: \"${VER}\"")"
    [[ "${STATUS}" == "204" || "${STATUS}" == "404" ]] && exit 0
  else
    STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "${URL}" \
      -H "Authorization: Bearer ${UDNS_TOKEN}" \
      -H 'Content-Type: application/json' \
      -H "If-Match: \"${VER}\"" \
      -d "$(jq -cn --argjson recs "${REMAINING}" '{ttl: 60, records: $recs}')")"
    [[ "${STATUS}" == "200" ]] && exit 0
  fi
  [[ "${STATUS}" == "412" ]] || exit 1
done
exit 1
```

Run Certbot:

```sh
certbot certonly --manual --preferred-challenges dns \
  --manual-auth-hook /etc/letsencrypt/udns-auth.sh \
  --manual-cleanup-hook /etc/letsencrypt/udns-cleanup.sh \
  -d app.example.com -d '*.app.example.com'
```

---

## Option 2: ACME DNS-01 via DNS UPDATE (RFC 2136 + TSIG)

DNS UPDATE runs on the regular DNS port (`dns.listen`, port `53` on host or `2053` in container) over both UDP and TCP.
Every DNS UPDATE message **must** be signed with TSIG (RFC 8945).

- **Algorithms:** `hmac-sha256` (default, 32-byte key) and `hmac-sha512` (64-byte key). `hmac-sha1` is rejected with
  `BADKEY`.
- **Clock tolerance:** 300 seconds (or the client's fudge, whichever is smaller).
- **Replay protection:** Each server rejects repeated TSIG signatures within the clock window.

### 1. Create or import a TSIG key

Create or import a TSIG key for the zone while signed in with a **session** or an API token granted `manage_keys: true`
(tokens without `manage_keys: true` are refused with `403 forbidden`):

```sh
curl -sS -X POST https://ns1.example.net/api/v1/zones/example.com/tsig-keys \
  -H 'Content-Type: application/json' \
  -H 'X-UDNS-Request: web' \
  -b cookies.txt \
  -d '{
    "name": "acme-app",
    "algorithm": "hmac-sha256",
    "acme_only": true,
    "acme_name": "app.example.com",
    "expires_at": null
  }'
```

To migrate an existing key instead of generating a new secret, pass either a Base64 `secret` or a BIND `bind_conf`
stanza (`key "<name>" { algorithm <alg>; secret "<b64>"; };`, mutually exclusive; minimum RFC 8945 §8 sizes: 32 bytes
for `hmac-sha256` and 64 bytes for `hmac-sha512`). All responses returning a TSIG secret set `Cache-Control: no-store`
and `Pragma: no-cache`.

TSIG keys can also be updated, rotated, and exported via the API (`/api/v1/zones/{zone}/tsig-keys/{key}*`) and MCP:

- **Update scope (`PUT /zones/{zone}/tsig-keys/{key}`, `If-Match`):** updates `expires_at`, `acme_only`, `acme_name`,
  and `rules` atomically and refreshes the in-memory TSIG cache immediately. Each key reports `allow_transfer_eligible`
  (`true` only when unrestricted and not expired) and `private_status`.
- **Rotate secret (`POST /zones/{zone}/tsig-keys/{key}/rotate`, `If-Match`):** replaces the secret atomically (random
  when `secret` is `null`, or imported via `secret`/`bind_conf`), refreshes the in-memory TSIG cache, and returns the
  new secret once.
- **Controlled export (`POST /zones/{zone}/tsig-keys/{key}/export`):** exports the secret in `base64` (default) or BIND
  `bind_conf` format. Requires recent session password confirmation (`POST /session/reauthenticate`) or an API token
  with `export_private_keys: true`, and records a `security` audit event without logging the secret.

The response includes the full DNS key name (`tsig_key.key_name`, here `acme-app.example.com`) and the Base64 `secret`
(shown once):

```json
{
  "tsig_key": {
    "id": "a1b2c3d4e5f60708",
    "name": "acme-app",
    "key_name": "acme-app.example.com",
    "algorithm": "hmac-sha256",
    "owner": "admin",
    "acme_only": true,
    "acme_name": "app.example.com",
    "created_at": "2026-12-16T12:00:00Z",
    "expires_at": null,
    "version": "019c..."
  },
  "secret": "BASE64_SECRET_HERE"
}
```

### 2. Example with `nsupdate`

Add and remove a challenge TXT record against a single server (`198.51.100.11`):

```sh
nsupdate -v -y "hmac-sha256:acme-app.example.com.:BASE64_SECRET_HERE" <<'EOF'
server 198.51.100.11 53
zone example.com.
update add _acme-challenge.app.example.com. 60 TXT "challenge-token-1"
send
EOF
```

Remove that exact TXT value when finished (leaving any other concurrent challenge TXT intact):

```sh
nsupdate -v -y "hmac-sha256:acme-app.example.com.:BASE64_SECRET_HERE" <<'EOF'
server 198.51.100.11 53
zone example.com.
update delete _acme-challenge.app.example.com. TXT "challenge-token-1"
send
EOF
```

### 3. Example with Certbot (`certbot-dns-rfc2136`)

Create `/etc/letsencrypt/rfc2136.ini` with mode `0600`, pointing to **one** server IP:

```ini
dns_rfc2136_server = 198.51.100.11
dns_rfc2136_port = 53
dns_rfc2136_name = acme-app.example.com.
dns_rfc2136_secret = BASE64_SECRET_HERE
dns_rfc2136_algorithm = HMAC-SHA256
```

Request the certificate:

```sh
certbot certonly \
  --dns-rfc2136 \
  --dns-rfc2136-credentials /etc/letsencrypt/rfc2136.ini \
  --dns-rfc2136-propagation-seconds 5 \
  -d app.example.com -d '*.app.example.com'
```

### 4. Example with `acme.sh` (`dns_nsupdate`)

Create `/etc/acme.sh/acme-app.key` with mode `0600`:

```text
key "acme-app.example.com." {
  algorithm hmac-sha256;
  secret "BASE64_SECRET_HERE";
};
```

Issue the certificate pointing to **one** server IP:

```sh
export NSUPDATE_SERVER="198.51.100.11"
export NSUPDATE_SERVER_PORT="53"
export NSUPDATE_KEY="/etc/acme.sh/acme-app.key"
export NSUPDATE_ZONE="example.com"

acme.sh --issue --dns dns_nsupdate -d app.example.com -d '*.app.example.com'
```

### 5. Example with `lego` (`rfc2136`)

```sh
export RFC2136_NAMESERVER="198.51.100.11:53"
export RFC2136_TSIG_KEY="acme-app.example.com."
export RFC2136_TSIG_SECRET="BASE64_SECRET_HERE"
export RFC2136_TSIG_ALGORITHM="hmac-sha256."
export RFC2136_PROPAGATION_TIMEOUT="60"

lego --email admin@example.com --dns rfc2136 \
  --domains app.example.com --domains '*.app.example.com' run
```

## DNS UPDATE behavior and response codes

| Situation | Response |
|---|---|
| Missing TSIG | `REFUSED` |
| Unknown key, wrong signature, expired key, replayed message, or unsupported algorithm (`hmac-sha1`) | `NOTAUTH` (with TSIG error) |
| Target record or prerequisite outside key scope (wrong zone, non-TXT or non-`_acme-challenge` for `acme_only`, or outside `acme_name`) | `REFUSED` |
| Apex `SOA`/`NS`, DNSSEC-generated types (`RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `DNSKEY`, `CDS`, `CDNSKEY`), or unsupported record type | `REFUSED` |
| Zone not hosted on this server | `NOTAUTH` |
| Prerequisite not met | RFC 2136 code (`YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`) |
| Accepted and committed atomically as a single batch | `NOERROR` (TSIG-signed) |

- Every DNS UPDATE is applied atomically as one batch on the server that receives it and replicated to all peers.
- Regular DNS `QUERY` messages signed with a valid TSIG key are also verified and returned with a TSIG-signed answer.
- Deleting a TSIG key (`DELETE /api/v1/zones/{zone}/tsig-keys/{key}`) revokes it immediately.

## Cleanup and history retention

ACME clients should delete their `_acme-challenge` TXT record once validation finishes. `udns-server` never deletes
leftover TXT records automatically; any `_acme-challenge` TXT older than 24 hours triggers a warning in the zone view.
Changes to `_acme-challenge` records are kept in history for `retention.acme_history` (`7d` by default).

## Server TLS certificates and built-in ACME management

Unrestricted Global Administrators can inspect and manage the server's own TLS certificate and built-in ACME client via
`/api/v1/keys/tls*` (and MCP tools `get_tls_status`, `install_tls_certificate`, `generate_tls_csr`, `export_tls_key`,
`renew_acme_certificate`, and `roll_acme_account_key`):

- **Managed upload & CSR workflow:** `PUT /keys/tls/certificate` installs a PEM certificate chain and private key
  (unencrypted or PBES2 encrypted with `passphrase`) or completes a server-generated CSR (`POST /keys/tls/csr`,
  `complete_csr: true`), persisting under `<data_dir>/tls/` encrypted with `master.key` and hot-reloading HTTPS, DoH
  (HTTP/1.1, HTTP/2, HTTP/3), DoT, DoQ, XoT, and XoQ with zero dropped connections.
- **Built-in ACME operations:** `POST /keys/tls/acme/renew` triggers an immediate renewal attempt, and
  `POST /keys/tls/acme/roll-account-key` rolls the ACME account private key with the CA via RFC 8555 §7.3.5 `keyChange`.
- **Private key export:** `POST /keys/tls/export` exports the server TLS (`target: "tls"`) or ACME account
  (`target: "acme"`) private key (default PBES2 encrypted PKCS#8 PEM) after recent password reauthentication or with an
  `export_private_keys: true` token.
