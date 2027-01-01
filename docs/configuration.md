# Configuration

Each server has a local configuration: addresses, folders, the group secret and retention periods. Zones, accounts
and permissions live in the database, not here. The configuration is not synchronized between servers.

A commented example with every key is in [deploy/examples/config.yaml](../deploy/examples/config.yaml).

## Where it is read from

The configuration is a YAML file plus `UDNS_*` environment variables. A variable takes precedence over the file.
A variable set to an empty value counts as not set: it neither overrides the file nor clears a value. The exception
are the listening addresses (`UDNS_DNS_LISTEN`, `UDNS_DOT_LISTEN`, `UDNS_DOQ_LISTEN`, `UDNS_HTTP_LISTEN`,
`UDNS_HTTPS_LISTEN`, `UDNS_SYNC_LISTEN` and `UDNS_METRICS_LISTEN`): an empty value turns that service off, as in the
file. To empty a list, use the file.

> **Docker Compose:** `UDNS_DNS_LISTEN: ${DNS_LISTEN:-}` passes an empty value when `DNS_LISTEN` is missing on the
> host, and so turns the DNS service off. For a listening address, give a default (`${DNS_LISTEN:-:2053}`) or leave
> the variable out. If every service ends up off this way, the server refuses to start and the message points to
> this case.

The file is the first one found among:

1. the `--config` option;
2. the `UDNS_CONFIG` variable;
3. `/etc/udns/server/config.yaml`, or `/data/config.yaml` in the Docker image.

The default file is optional: a server can be configured only with variables. A file named by `--config` or
`UDNS_CONFIG` must exist, and its path must not hold a control character, a line break, an invisible character or a
mark that changes the direction of the text: such a path is refused without being shown (see [Command line](cli.md)).

Sections are nested mappings: write `dns:` and, below it, `listen: ":53"`. A dotted name such as `dns.listen` is an
unknown key.

## Values

| Kind | Format | Examples |
|---|---|---|
| Duration | numbers with a unit: `ms`, `s`, `m`, `h` or `d` | `500ms`, `30m`, `24h`, `90d`, `1h30m` |
| Size | a number with a unit: `B`, `KB`, `MB`, `GB` or `TB`, in powers of 1024 | `100MB`, `1GB` |
| Boolean | `true` or `false` | `true` |
| Address | `host:port`; the host may be omitted to listen on every address | `:53`, `127.0.0.1:2055`, `[::1]:53` |
| Network | an IP address or a CIDR network | `192.0.2.0/24`, `2001:db8::1` |
| List | a YAML list in the file; a comma-separated value in a variable | `[stdout, file]`; `stdout,file` |
| URL | an absolute `https://` or `http://` URL, without user name, password, query (`?`) or fragment (`#`) | `https://acme.example.net/dir` |

An empty address, in the file or in its variable, turns that service off. HTTPS starts only with a certificate file or ACME.
At least one of `dns.listen`, `dot.listen`, `doq.listen`, `http.listen`, `http.unix_socket`, `https.listen` and
`sync.listen` must stay on: with all of them off, the server has nothing to serve and does not start. `metrics.listen`
alone does not count.

## Secrets

The group secret, the first administrator password, the backup key and the S3 credentials are secrets. Each one
accepts a second form that points to a file holding only the secret: the `_file` key in YAML, or the `_FILE`
variable. The file holds the secret on a single line; its final line break, and a byte order mark at its start, are
ignored. A file with more lines, with a NUL character, or with any other byte order mark (U+FEFF), is refused, and
so is a path that is not a regular file, such as a folder, a named pipe or a device. Symbolic links are followed.

```yaml
sync:
  group_secret_file: /etc/udns/server/group.secret
```

```sh
UDNS_SYNC_GROUP_SECRET_FILE=/run/secrets/group_secret
```

- Setting both forms of a secret in the file, or both in the environment, is an error.
- A relative `_file` path in the YAML file is resolved against the folder of that file.
- The path of a secret file is not a secret: like the values that are not secret, it must not hold a control
  character, a line break, a mark that changes the direction of the text, an invisible character or bytes that are
  not UTF-8 text (see Validation). Such a path is refused without being shown. The content of the secret file is a
  secret, and keeps every character.
- A secret file, or a configuration file holding a secret, that the group or other users can access gets a warning.
  Use `chmod 600`.
- Secrets are never shown: the configuration output replaces them with `[redacted]`.

## Validation

The server does not start with an invalid configuration. Every problem is reported at once, with where it was found
(file, line and column, or variable name) and why. Problems of the file come first, in the order of its lines, and
then the others:

```text
invalid configuration:
  /etc/udns/server/config.yaml:12:3: dns: unknown key in this section; see the list of keys in the configuration documentation
  /etc/udns/server/config.yaml:20:3: sync.peers: item 2: invalid address: the port must be a number from 1 to 65535
  UDNS_LOG_LEVEL: log.level: unknown log level; use debug, info, warn or error
```

Refused:

- an unknown key in the file, or an unknown `UDNS_*` variable;
- a value that spans more than one line of the file, in any key: a quote left open, a line indented below its key,
  or a block scalar (`|` or `>`), even of a single line; no key needs such a value, and that is how the value of one
  key swallows the lines below it, a secret among them. Lists may still be written as YAML sequences, one item per
  line, and CR LF line ends are accepted;
- a value that starts on a line below its key, as in `data_dir:` with the path on the next line, even after a
  comment, and an item of a YAML sequence that starts on a line below its `-`: write the value on the same line as
  its key, and the item on the same line as its `-`. Sections, YAML sequences and flow sequences (`[a, b]`) still
  start on the line below their key, and the items of a flow sequence may take a line each;
- in the value of a key that is not secret, from the file, written as it is or as an escape such as `"\u200B"`, or
  from a variable: a control character (tab included), a line break, a line or paragraph separator (U+2028,
  U+2029), a mark that changes the direction of the text, an invisible character, or bytes that are not UTF-8 text.
  The invisible characters are the code points that Unicode makes ignorable by default
  (`Default_Ignorable_Code_Point`), in the Unicode version of the Go release that built the binary: every format
  character (general category Cf), such as U+200B (zero width space), U+200C (zero width non-joiner), U+200D (zero
  width joiner), U+2060 to U+2064 (word joiner and invisible operators), U+00AD (soft hyphen), U+180E (Mongolian
  vowel separator), U+FEFF (byte order mark), U+FFF9 to U+FFFB (interlinear annotation) and the tags U+E0001 and
  U+E0020 to U+E007F; the variation selectors (U+180B to U+180D, U+180F, U+FE00 to U+FE0F, U+E0100 to U+E01EF); and
  the other code points ignorable by default, such as U+034F (combining grapheme joiner), U+115F, U+1160, U+3164
  and U+FFA0 (Hangul fillers), U+17B4 and U+17B5, and the unassigned U+2065, U+FFF0 to U+FFF8 and U+E0000 to
  U+E0FFF. The format characters that the property leaves out, the Egyptian hieroglyph format controls and the
  prepended concatenation marks such as U+0600 (Arabic number sign), are refused too: no value needs them.
  `config check` would show a value, such as a user name `root` with a hidden character, that looks like another
  one. The same rule holds for the path of the configuration file and for the path of a secret file, so that a
  path with a zero width joiner or non-joiner, as in some folder names in Persian or Hindi, or with a soft hyphen,
  is refused. Out of the rule, by decision: combining marks, letters that look like other letters, and U+2800
  (Braille pattern blank). Secrets are not checked for those, and are never shown;
- a key defined twice, YAML anchors and aliases, and more than one YAML document;
- an explicit YAML tag that does not match the key, such as `!!binary`, or `!!int` on a name, and the
  non-specific tag `!` anywhere: on a value, as in `data_dir: ! /srv/udns`, on a key, a section, a list, or the
  whole document, as in `--- !`; `!!str` and `!!null` are accepted on values, `!!int` on numbers, `!!bool` on
  booleans, `!!map` on sections and the document, and `!!seq` on lists; `!!null` with a value, as in
  `!!null text`, is refused, because YAML would discard the value; a key takes no tag but `!!str`;
- a `%YAML` directive other than a single `%YAML 1.1` on the first lines of the file, followed by a line `---`, the
  start of the document, before the first key: the only version and the only form that the YAML reader accepts, as
  in `%YAML 1.1`, then `---`, then the keys. `%TAG` directives are accepted, and comments, blank lines and `%TAG`
  directives may come between `%YAML 1.1` and `---`. The message says which: a version not accepted, a directive
  repeated, a directive without the `---` after it, or a directive after the start of the document, such as after a
  key or after `---`; it gives the line of the directive;
- a configuration file that is not a regular file, or that is UTF-16 or UTF-32 text instead of UTF-8;
- a byte order mark (U+FEFF, an invisible character) anywhere but at the very start of the file: a file saved as
  UTF-8 may start with one mark, which is ignored, but a second one, or one in the middle of a line, in a comment or
  in a value, is refused, with its line and column. With two marks at the start, YAML would drop the first
  character of each line, and a commented line, such as `#  password: ...`, would become a key. The same rule holds
  for every text file that the configuration reads, the secret files of the `_file` forms included;
- an invalid value, even in the file when a variable overrides it;
- combinations that make no sense, listed below.

| Combination | Rule |
|---|---|
| `https.cert_file`, `https.key_file` | both or neither |
| `https.acme.enabled` | not with certificate files; requires `https.acme.accept_terms: true`, a TLS listener (`https.listen`, `dot.listen` or `doq.listen`), either `http.listen` (HTTP-01) or `https.listen` (TLS-ALPN-01) to solve validation challenges, and an `https://` URL when `https.acme.directory` is set |
| `dot.listen` | requires a TLS certificate (`https.cert_file` and `https.key_file`, or `https.acme.enabled: true`) |
| `doq.listen` | requires a TLS certificate (`https.cert_file` and `https.key_file`, or `https.acme.enabled: true`) |
| `doh.enabled` | when `true`, requires `http.listen`, `http.unix_socket` or `https.listen` |
| `transfer.min_*`, `transfer.max_*` | `min_refresh <= max_refresh`, `min_retry <= max_retry`, and `min_expire <= max_expire` |
| `sync.peers` | requires `sync.group_secret` |
| `sync.group_secret_previous` | requires `sync.group_secret`, and must differ from it |
| `admin.username`, `admin.password` | both or neither; they follow the [rules of every account](accounts.md#user-names): the password must not contain the user name, nor be a common one |
| `auth.session_idle` | not longer than `auth.session_max` |
| `syslog-remote` destination | requires `log.syslog.address` |
| `dnstap` destination | allowed only in `log.query`; requires `log.dnstap.address`; `log.dnstap.tls_cert_file` and `log.dnstap.tls_key_file` must be set together or neither; `log.dnstap.tls_*` requires a `tls://` address |
| `backup.s3.*` | any S3 key requires `endpoint`, `bucket`, `access_key` and `secret_key` |
| addresses | two services cannot use the same TCP port on overlapping addresses, nor the same UDP port (`dns.listen`, `doq.listen`, and `https.listen` when `doh.enabled` and `doh.http3` are active); TCP `dot.listen` and UDP `doq.listen` may share port `853`/`2853` |
| `dns.listen`, `dot.listen`, `doq.listen`, `http.listen`, `http.unix_socket`, `https.listen`, `sync.listen` | not all empty |

Messages, errors and warnings alike, never repeat a value read from the file or from a variable, of any key, secret
or not, nor the name of an unknown key of the file. A malformed file can put a secret anywhere: a quote left open, or
a line indented below a key, makes the value of that key swallow the lines below it, and a secret typed on a line of
its own reads as a key. A message gives instead:

- the known key, such as `log.level`; for an unknown key, the known section that holds it (nothing at the top
  level), as in `dns: unknown key in this section`;
- where it was found: the configuration file with line and column, or the name of the variable; for an item of a
  list, its number, counted from 1 without the empty items, and its line and column when the list is a YAML
  sequence. Lines are counted as YAML counts them: CR LF, LF, a CR alone, NEL (U+0085), LS (U+2028) and PS (U+2029)
  each end a line;
- why the value was refused and, when it helps, the values accepted, as in
  `unknown log level; use debug, info, warn or error`; for a value of more than one line, the position where it
  starts and `the value spans more than one line of the file`, with a note to check for a quote left open or a
  wrong indentation; for a value below its key, the position where it starts and `the value starts on a line below
  its key`, or `the list item starts on a line below its "-"`, with what to write instead.

Names of known keys, names of variables, and the path of the configuration file itself (`--config` or
`UDNS_CONFIG`) are shown. The name of an unknown `UDNS_*` variable is shown only when it has only uppercase letters,
digits and `_`; the others are only counted, as in `a variable whose name starts with UDNS_ has characters other
than uppercase letters, digits and "_"`, so that a line break or an escape sequence in a name cannot forge a line
of the output. The path in a `_file` form is not: the message names the key or the
variable that holds it and the reason, such as `the secret file named by UDNS_ADMIN_PASSWORD_FILE does not exist`,
`cannot be read: permission denied`, `is not a regular file: it is a directory`, `is larger than 64KB`, `is empty`,
`has more than one line` or `holds a byte order mark (U+FEFF, an invisible character) other than a single one at its
very start`, without a column, which would tell where the secret holds the mark. A YAML syntax error gives only
the line, the column and the kind of error: a tab in the indentation is named, and a quote never closed is reported
where it opens. After 50 problems, the rest are only counted, in a last line.

The values themselves are shown only by `udns-server config check`, for a valid configuration, and never for
secrets, which show `[redacted]`.

Quote a value that starts with a YAML special character, such as `!`, `*`, `&`, `%`, `@`, `` ` ``, `|`, `>`, `[`,
`{`, `"`, `'` or `#`: unquoted, YAML reads it as a tag, an alias, a comment or other syntax. A secret is the usual
case:

```yaml
admin:
  password: "!correct-horse-battery-staple"
```

Warnings do not stop the server: a missing `backup.key` (no automatic backups), a new group without
`sync.group_secret`, first administrator credentials on a server without `sync.new_group`, an unused
`log.syslog.address` or `log.dnstap.address`, a metrics address reachable from other machines, an empty `dns.listen`
when DoT, DoQ and DoH are also off (the server answers no DNS queries), an empty `sync.listen` with `sync.peers` set
(this server connects to the others, but they cannot connect to it), an empty `https.listen` with `https.cert_file` and
`https.key_file` set while `dot.listen` and `doq.listen` are also empty (the certificate is not used), and
`doh.enabled: true` without HTTPS enabled (when only `http.listen` or `http.unix_socket` is active without
`http.trusted_proxies`, or when both `http.listen` and `http.unix_socket` are empty and no TLS certificate is
configured). A warning names the file position or the variable that set the key, never its value.

## Reloading

Most changes require a restart. Sending `SIGHUP` reloads the configuration file and applies the following 11 keys
without restarting the server (see [Command line](cli.md#serve)):

| Key | Behavior on `SIGHUP` |
|---|---|
| `log.level` | applied at once |
| `dns.proxy_protocol` | applied at once to UDP and TCP DNS sockets (never applies to DoT or DoQ) |
| `dns.firewall` | applied at once to incoming DNS queries |
| `dns.confine_to_zone`, `dns.report_channel` | applied at once to all zones that inherit server defaults |
| `geoip.file` | applied at once; the GeoIP database is also reloaded automatically when the file changes on disk |
| `http.trusted_proxies` | applied at once to the HTTP API, `/mcp` and DoH (`/dns-query`) |
| `https.cert_file`, `https.key_file` | reloaded when TLS is already enabled (`https.listen`, `dot.listen` or `doq.listen` is active; the certificate files are also re-read even if the paths did not change); turning HTTPS, DoT or DoQ on or off requires a restart |
| `sync.group_secret`, `sync.group_secret_previous` | applied at once when synchronization is already running (see [Synchronization](sync.md#rotating-the-group-secret-without-downtime)); enabling or disabling synchronization requires a restart |

Changes to any other key — including `dot.listen`, `doq.listen`, `doh.enabled`, `doh.http3`, `http.unix_socket`,
`api.max_all_items`, `mcp.key_management`, `mcp.zone_certificates_private_key`, `keys.*`, `zone_certificates.*`,
`retention.certificates`, `dnssec.*` and `transfer.max_xfr_expand` —
are logged by name as needing a restart. If the new configuration is invalid, the server logs the reason and keeps the
running configuration.

## Keys

Defaults marked "image" apply in the Docker image.

| Key | Variable | Default | Description |
|---|---|---|---|
| `server.name` | `UDNS_SERVER_NAME` | machine name | name in the group and in the ACME certificate; a host name |
| `data_dir` | `UDNS_DATA_DIR` | `/var/lib/udns/server`; image: `/data` | database, master key, logs and local backups |
| `dns.listen` | `UDNS_DNS_LISTEN` | `:53`; image: `:2053` | UDP and TCP address of the DNS service |
| `dns.rate_limit` | `UDNS_DNS_RATE_LIMIT` | `20` | identical responses per second and network; `0` turns it off |
| `dns.rate_limit_network` | `UDNS_DNS_RATE_LIMIT_NETWORK` | `200` | responses per second and network, identical or not; `0` turns it off |
| `dns.rate_limit_exempt` | `UDNS_DNS_RATE_LIMIT_EXEMPT` | empty | networks exempt from both limits |
| `dns.proxy_protocol` | `UDNS_DNS_PROXY_PROTOCOL` | empty | trusted L4 proxies allowed to send PROXY Protocol v1/v2 headers on UDP/TCP DNS sockets (never applies to DoT or DoQ); reloaded on `SIGHUP` |
| `dns.firewall` | `UDNS_DNS_FIREWALL` | empty | local edge DNS firewall rules for silent drop (space-separated clauses `cidr:<prefix>`, `qtype:<TYPE>`, `qname:<exact\|*.suffix>`); reloaded on `SIGHUP` |
| `dns.confine_to_zone` | `UDNS_DNS_CONFINE_TO_ZONE` | `false` | isolate answers strictly to the queried local zone (can be overridden per zone via API/UI); reloaded on `SIGHUP` |
| `dns.report_channel` | `UDNS_DNS_REPORT_CHANNEL` | empty | RFC 9567 monitoring agent domain advertised in EDNS option 18 when requested (opt-in; can be overridden or disabled per zone); reloaded on `SIGHUP` |
| `dns.reuseport` | `UDNS_DNS_REUSEPORT` | `true` (Linux), `false` (other OS) | enable `SO_REUSEPORT` multi-socket UDP listeners on Linux |
| `dns.udp_batch_size` | `UDNS_DNS_UDP_BATCH_SIZE` | `64` | UDP batch size for Linux `recvmmsg`/`sendmmsg` (`1`–`1024`) |
| `dns.ip_freebind` | `UDNS_DNS_IP_FREEBIND` | `false` | enable `IP_FREEBIND`/`IPV6_FREEBIND` on Linux sockets for Anycast/VIP binding |
| `dns.udp_rcvbuf` | `UDNS_DNS_UDP_RCVBUF` | `0` (2 MiB default) | UDP socket `SO_RCVBUF` in bytes (`0` uses built-in 2 MiB default) |
| `dns.udp_sndbuf` | `UDNS_DNS_UDP_SNDBUF` | `0` (2 MiB default) | UDP socket `SO_SNDBUF` in bytes (`0` uses built-in 2 MiB default) |
| `dns.tcp_fastopen` | `UDNS_DNS_TCP_FASTOPEN` | `false` | enable Linux `TCP_FASTOPEN` on TCP/DoT listeners |
| `dns.tcp_overload_timeout` | `UDNS_DNS_TCP_OVERLOAD_TIMEOUT` | `500ms` | adaptive TCP/DoT idle timeout applied when active connections exceed 50% of the limit |
| `dnssec.dynamic_cache_size` | `UDNS_DNSSEC_DYNAMIC_CACHE_SIZE` | `16384` | LRU cache capacity (`0`–`262144` entries; `0` disables caching) for on-the-fly DNSSEC signatures and RFC 4470 NSEC proofs on zones with dynamic `$GENERATE` or `Auto-PTR` rules; changing requires restart |
| `dnssec.dynamic_sig_ttl` | `UDNS_DNSSEC_DYNAMIC_SIG_TTL` | `6h` | signature validity window (`1h`–`24h`) added to current time for on-the-fly DNSSEC signatures on dynamic zones; changing requires restart |
| `dnssec.dynamic_sign_rate` | `UDNS_DNSSEC_DYNAMIC_SIGN_RATE` | `2000` | global rate limit (`0`–`1000000` signatures/s; `0` turns it off) for on-the-fly DNSSEC signing; changing requires restart |
| `dnssec.dynamic_sign_rate_per_net` | `UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET` | `50` | per-source-network (IPv4 `/24`, IPv6 `/56`) rate limit (`0`–`1000000` signatures/s; `0` turns it off) for on-the-fly DNSSEC signing; changing requires restart |
| `geoip.file` | `UDNS_GEOIP_FILE` | empty | path to an operator-provided MaxMind DB (`.mmdb`) file for country-based views; empty turns country matching off; reloaded on `SIGHUP` |
| `http.listen` | `UDNS_HTTP_LISTEN` | `:80`; image: `:2080` | HTTP address |
| `http.trusted_proxies` | `UDNS_TRUSTED_PROXIES` | empty | proxies whose `X-Forwarded-*` headers are trusted |
| `http.unix_socket` | `UDNS_HTTP_UNIX_SOCKET` | empty | optional absolute Unix domain socket path (`0600`) for serving HTTP, API, MCP and DoH behind a local reverse proxy; changing requires restart |
| `https.listen` | `UDNS_HTTPS_LISTEN` | `:443`; image: `:2443` | HTTPS address (TCP, plus UDP on the same port for QUIC/HTTP/3 when `doh.enabled` and `doh.http3` are active) |
| `https.cert_file` | `UDNS_HTTPS_CERT_FILE` | empty | PEM certificate |
| `https.key_file` | `UDNS_HTTPS_KEY_FILE` | empty | PEM private key |
| `https.acme.enabled` | `UDNS_HTTPS_ACME_ENABLED` | `false` | obtain the certificate of `server.name` by ACME |
| `https.acme.email` | `UDNS_HTTPS_ACME_EMAIL` | empty | contact address sent to the issuer |
| `https.acme.directory` | `UDNS_HTTPS_ACME_DIRECTORY` | empty: `https://acme-v02.api.letsencrypt.org/directory` | ACME directory `https://` URL (must use `https://` when `https.acme.enabled` is `true`); account and certificate are stored in `<data_dir>/acme/` (`0700`/`0600`) |
| `https.acme.accept_terms` | `UDNS_HTTPS_ACME_ACCEPT_TERMS` | `false` | accept the terms of service of the issuer |
| `dot.listen` | `UDNS_DOT_LISTEN` | empty | TCP address of DNS over TLS (RFC 7858) and XoT (RFC 9103), such as `:853` (host) or `:2853` (image); empty turns DoT off; requires a TLS certificate; changing requires restart |
| `doq.listen` | `UDNS_DOQ_LISTEN` | empty (opt-in) | UDP address of DNS over QUIC (RFC 9250) and XoQ, such as `:853` (host) or `:2853` (image; may share port `853`/`2853` with TCP `dot.listen`); empty turns DoQ off; requires a TLS certificate; changing requires restart |
| `doh.enabled` | `UDNS_DOH_ENABLED` | `false` | serve DNS over HTTPS (RFC 8484) at `/dns-query` on the HTTP/HTTPS server; requires `http.listen`, `http.unix_socket` or `https.listen`; changing requires restart |
| `doh.http3` | `UDNS_DOH_HTTP3` | `true` | serve DoH over HTTP/3 (QUIC/UDP on `https.listen`) and advertise `Alt-Svc` when `doh.enabled` and `https.listen` are active |
| `api.max_all_items` | `UDNS_API_MAX_ALL_ITEMS` | `10000` | maximum items returned in a single list-all (`per_page=all` or `limit=all`) HTTP API or MCP response (`1`–`100000`); changing requires restart |
| `mcp.key_management` | `UDNS_MCP_KEY_MANAGEMENT` | `lifecycle` | private-key management tools exposed over MCP (`/mcp`): `disabled`, `lifecycle` (default, omits raw private-key export tools), or `full` (also exposes export tools for tokens with `export_private_keys: true`); changing requires restart |
| `mcp.zone_certificates_private_key` | `UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY` | `true` | allow authorized MCP tokens to retrieve zone/record certificate and managed private keys (`download_zone_certificate_bundle`, `get_managed_key_private`, and `include_private: true`); set `false` to hide and refuse private-key tools over MCP |
| `keys.require_reauth_for_download` | `UDNS_KEYS_REQUIRE_REAUTH_FOR_DOWNLOAD` | `false` | require recent web session password reauthentication (`POST /session/reauthenticate`) before downloading private keys |
| `keys.require_encrypted_export` | `UDNS_KEYS_REQUIRE_ENCRYPTED_EXPORT` | `false` | require PKCS#8 encrypted PEM with a passphrase (`>= 12` chars) for all private key downloads and exports |
| `keys.zone_cert_require_special_capability` | `UDNS_KEYS_ZONE_CERT_REQUIRE_SPECIAL_CAPABILITY` | `false` | require explicit `download_certificates` account capability or `download_zone_certificates: true` token flag even for administrators and zone editors |
| `keys.require_special_token_capability` | `UDNS_KEYS_REQUIRE_SPECIAL_TOKEN_CAPABILITY` | `true` | require `manage_keys: true` / `export_private_keys: true` on API and MCP tokens for `specs/020` keys (DNSSEC, TSIG, server TLS, and system keys); F23 zone certificates and managed keys are governed separately by `keys.zone_cert_require_special_capability` |
| `keys.allow_rsa_16384_generate` | `UDNS_KEYS_ALLOW_RSA_16384_GENERATE` | `false` | permit server-side generation of `rsa-16384` managed keys (import is always allowed) |
| `zone_certificates.enabled` | `UDNS_ZONE_CERTIFICATES_ENABLED` | `false` | enable the automatic ACME DNS-01 zone and per-record TLS certificate coordinator ([Zone certificates](zone-certificates.md)) |
| `zone_certificates.default_enabled` | `UDNS_ZONE_CERTIFICATES_DEFAULT_ENABLED` | `false` | automatically enable wildcard certificate issuance on newly created primary zones when `auto_certificate` is omitted |
| `zone_certificates.default_profile` | `UDNS_ZONE_CERTIFICATES_DEFAULT_PROFILE` | `letsencrypt` | default ACME provider profile name used when a certificate omits `profile` |
| `zone_certificates.default_include_apex` | `UDNS_ZONE_CERTIFICATES_DEFAULT_INCLUDE_APEX` | `true` | include the zone apex in default zone certificates |
| `zone_certificates.default_include_wildcard` | `UDNS_ZONE_CERTIFICATES_DEFAULT_INCLUDE_WILDCARD` | `true` | include `*.zone` in default zone certificates |
| `zone_certificates.default_key_algorithm` | `UDNS_ZONE_CERTIFICATES_DEFAULT_KEY_ALGORITHM` | `auto` | default leaf key algorithm (`auto` resolves to `ecdsa-p384` for classical profiles or `ml-dsa-65` for PQC profiles; or specify an explicit signing algorithm such as `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096`, `ed25519`, `ml-dsa-65`, etc.) |
| `zone_certificates.default_rotate_on_renew` | `UDNS_ZONE_CERTIFICATES_DEFAULT_ROTATE_ON_RENEW` | `false` | whether newly created certificates rotate their managed key on every renewal by default |
| `zone_certificates.renew_before_fraction` | `UDNS_ZONE_CERTIFICATES_RENEW_BEFORE_FRACTION` | `0.333` | fraction of certificate lifetime remaining before renewal when ARI is unavailable |
| `zone_certificates.max_sans_per_cert` | `UDNS_ZONE_CERTIFICATES_MAX_SANS_PER_CERT` | `25` | maximum SANs allowed per zone or record certificate (`1`–`100`) |
| `zone_certificates.max_certs_per_zone` | `UDNS_ZONE_CERTIFICATES_MAX_CERTS_PER_ZONE` | `50` | maximum certificates per primary zone (`1`–`1000`) |
| `zone_certificates.require_quorum` | `UDNS_ZONE_CERTIFICATES_REQUIRE_QUORUM` | `true` | require cluster quorum before issuing or renewing automatic certificates in multi-node groups |
| `zone_certificates.delegation_check.mode` | `UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_MODE` | `iterative` | pre-issuance DNS delegation check mode: `iterative` (built-in root-to-zone resolver), `resolvers` (configured resolvers), or `disabled` |
| `zone_certificates.delegation_check.resolvers` | `UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_RESOLVERS` | empty | recursive DNS resolver `ip[:port]` addresses used when `delegation_check.mode: resolvers` |
| `zone_certificates.delegation_check.root_hints_file` | `UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_ROOT_HINTS_FILE` | empty (embedded IANA roots) | optional BIND root hints file overriding the built-in IANA root servers when `delegation_check.mode: iterative` |
| `zone_certificates.delegation_check.timeout` | `UDNS_ZONE_CERTIFICATES_DELEGATION_CHECK_TIMEOUT` | `10s` | timeout for each delegation probe |
| `zone_certificates.profiles.<name>.*` | — | built-in `letsencrypt` default | ACME provider profile settings (`directory`, `email`, `accept_terms`, `acme_profile`, `preferred_chain`, `challenge_type`, `caa_identities`, `account_key_algorithm`, `default_key_algorithm`, `pqc_leaf_supported`, `auto_rotate_on_ca_reject`, `ari_enabled`, `eab_kid`, `eab_hmac_key` / `eab_hmac_key_file`, `ca_bundle_file`, `delegation_check.{mode,resolvers,root_hints_file,timeout}`) |
| `transfer.max_concurrent` | `UDNS_TRANSFER_MAX_CONCURRENT` | `16` | maximum simultaneous inbound/outbound zone transfers and forwarded updates |
| `transfer.timeout` | `UDNS_TRANSFER_TIMEOUT` | `30s` | timeout for a single zone transfer exchange |
| `transfer.max_zone_size` | `UDNS_TRANSFER_MAX_ZONE_SIZE` | `64MB` | maximum size accepted during an inbound Secondary zone transfer, capping received wire bytes, uncompressed record bytes during transfer, cumulative IXFR state, and the resulting in-memory zone footprint |
| `transfer.ixfr_fallback_ttl` | `UDNS_TRANSFER_IXFR_FALLBACK_TTL` | `24h` | in-memory negative cache TTL for IXFR→AXFR fallback per `(zone, primary)` |
| `transfer.min_refresh` | `UDNS_TRANSFER_MIN_REFRESH` | `60s` | minimum SOA `Refresh` interval enforced on Secondary zones |
| `transfer.max_refresh` | `UDNS_TRANSFER_MAX_REFRESH` | `24h` | maximum SOA `Refresh` interval enforced on Secondary zones |
| `transfer.min_retry` | `UDNS_TRANSFER_MIN_RETRY` | `30s` | minimum SOA `Retry` interval enforced on Secondary zones |
| `transfer.max_retry` | `UDNS_TRANSFER_MAX_RETRY` | `1h` | maximum SOA `Retry` interval enforced on Secondary zones |
| `transfer.min_expire` | `UDNS_TRANSFER_MIN_EXPIRE` | `1h` | minimum SOA `Expire` interval enforced on Secondary zones |
| `transfer.max_expire` | `UDNS_TRANSFER_MAX_EXPIRE` | `30d` | maximum SOA `Expire` interval enforced on Secondary zones |
| `transfer.max_xfr_expand` | `UDNS_TRANSFER_MAX_XFR_EXPAND` | `4096` | maximum synthetic `$GENERATE` records (`0`–`65536`; `0` refuses expansion) expanded in outbound AXFR when a rule sets `expand_in_xfr: true`; changing requires restart |
| `sync.listen` | `UDNS_SYNC_LISTEN` | `:2054` | synchronization address |
| `sync.advertise` | `UDNS_SYNC_ADVERTISE` | empty: detected | `host:port` addresses where others reach this one |
| `sync.peers` | `UDNS_SYNC_PEERS` | empty | `host:port` addresses of servers already in the group |
| `sync.new_group` | `UDNS_SYNC_NEW_GROUP` | `false` | create a new group; only on the first server |
| `sync.group_secret` | `UDNS_SYNC_GROUP_SECRET` | empty | secret; at least 32 characters; required with other servers |
| `sync.group_secret_previous` | `UDNS_SYNC_GROUP_SECRET_PREVIOUS` | empty | secret; also accepted while replacing it |
| `admin.username` | `UDNS_ADMIN_USERNAME` | empty | first administrator, created only with `sync.new_group` |
| `admin.password` | `UDNS_ADMIN_PASSWORD` | empty | secret; 12 to 128 characters; changed at the first login |
| `auth.session_idle` | `UDNS_AUTH_SESSION_IDLE` | `30m` | web session idle time |
| `auth.session_max` | `UDNS_AUTH_SESSION_MAX` | `24h` | maximum web session time |
| `log.level` | `UDNS_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.service` | `UDNS_LOG_SERVICE` | `stdout` | destinations of service logs |
| `log.query` | `UDNS_LOG_QUERY` | `file` | destinations of query logs (`file`, `syslog`, `syslog-remote`, `stdout`, `dnstap`) |
| `log.debug` | `UDNS_LOG_DEBUG` | `file` | destinations of debug logs |
| `log.file.dir` | `UDNS_LOG_FILE_DIR` | `logs` in `data_dir` | folder of the log files; relative to `data_dir` |
| `log.file.max_size` | `UDNS_LOG_FILE_MAX_SIZE` | `1GB` | total size limit for the log folder; each individual log file rotates at 10% of this limit (`102.4 MiB` for the default `1GB`) |
| `log.file.max_age` | `UDNS_LOG_FILE_MAX_AGE` | `7d` | how long rotated log files are kept |
| `log.syslog.address` | `UDNS_LOG_SYSLOG_ADDRESS` | empty | remote syslog, such as `tls://logs.example.net:6514` |
| `log.dnstap.address` | `UDNS_LOG_DNSTAP_ADDRESS` | empty | DNSTAP collector endpoint: `unix:///path`, `tcp://host:port` or `tls://host:port` (required when `dnstap` is in `log.query`) |
| `log.dnstap.tls_ca_file` | `UDNS_LOG_DNSTAP_TLS_CA_FILE` | empty | optional PEM CA bundle for `tls://` DNSTAP collectors |
| `log.dnstap.tls_cert_file` | `UDNS_LOG_DNSTAP_TLS_CERT_FILE` | empty | optional client PEM certificate for mTLS DNSTAP collectors (paired with `tls_key_file`) |
| `log.dnstap.tls_key_file` | `UDNS_LOG_DNSTAP_TLS_KEY_FILE` | empty | optional client PEM private key for mTLS DNSTAP collectors (paired with `tls_cert_file`) |
| `log.dnstap.identity` | `UDNS_LOG_DNSTAP_IDENTITY` | `server.name` | DNSTAP `identity` field override |
| `metrics.listen` | `UDNS_METRICS_LISTEN` | `127.0.0.1:2055` | address of `/metrics`, `/healthz` and `/readyz` |
| `metrics.inhibit_zero` | `UDNS_METRICS_INHIBIT_ZERO` | `false` | omit zero-valued DNS metric series (unused transports and zero counters) to reduce Prometheus cardinality |
| `retention.history` | `UDNS_RETENTION_HISTORY` | `90d` | zone history |
| `retention.acme_history` | `UDNS_RETENTION_ACME_HISTORY` | `7d` | `_acme-challenge` changes in the history |
| `retention.access` | `UDNS_RETENTION_ACCESS` | `365d` | web, API and MCP access records; operators subject to Marco Civil da Internet art. 15 must not lower this below 6 months (`180d`); adjust per LGPD data-minimization rules ([Logs and retention](logs.md#legal-obligations-and-adjusting-retention-periods)) |
| `retention.audit` | `UDNS_RETENTION_AUDIT` | `365d` | audit of accounts and servers |
| `retention.sync_min` | `UDNS_RETENTION_SYNC_MIN` | `7d` | minimum time batches and deletion marks are kept |
| `retention.profiles` | `UDNS_RETENTION_PROFILES` | `7d` | diagnostic profiles |
| `retention.ixfr_min` | `UDNS_RETENTION_IXFR_MIN` | `24h` | minimum local retention for IXFR diff history (`max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)`) |
| `retention.certificates` | `UDNS_RETENTION_CERTIFICATES` | `5y` | local retention period for historical versions of zone/record certificates and managed private keys (`90d`–`30y`; active versions and referenced keys are never purged) |
| `backup.key` | `UDNS_BACKUP_KEY` | empty | secret; 32 bytes, as 64 hex digits or base64; required for backups |
| `backup.schedule` | `UDNS_BACKUP_SCHEDULE` | `03:00` | daily start time, `HH:MM` in UTC |
| `backup.local.keep` | `UDNS_BACKUP_LOCAL_KEEP` | `7` | local copies kept |
| `backup.s3.endpoint` | `UDNS_BACKUP_S3_ENDPOINT` | empty | `https://` or `http://` URL of the S3 service |
| `backup.s3.bucket` | `UDNS_BACKUP_S3_BUCKET` | empty | bucket name |
| `backup.s3.prefix` | `UDNS_BACKUP_S3_PREFIX` | empty | path in the bucket; copies go to `<prefix>/<server name>/` |
| `backup.s3.region` | `UDNS_BACKUP_S3_REGION` | empty | region, such as `us-east-1` |
| `backup.s3.access_key` | `UDNS_BACKUP_S3_ACCESS_KEY` | empty | secret |
| `backup.s3.secret_key` | `UDNS_BACKUP_S3_SECRET_KEY` | empty | secret |
| `backup.s3.max_age` | `UDNS_BACKUP_S3_MAX_AGE` | `30d` | copies in S3 older than this are removed |

Log destinations are `file`, `syslog` (the local socket), `syslog-remote`, and `stdout` (`log.query` additionally
accepts `dnstap`). An empty list discards that
type of log, except `security` events, which still go to `stdout` when `log.service` is empty. See [Operational logs](logs.md) and [Logging](logging.md) for queues, query logging, DNSTAP, debug mode and
retention.
