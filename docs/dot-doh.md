# DNS over TLS (DoT), DNS over HTTPS (DoH) and DNS over QUIC (DoQ)

`udns-server` supports encrypted authoritative DNS queries natively over **DNS over TLS (DoT, RFC 7858)**, **DNS over HTTPS (DoH, RFC 8484 over HTTP/1.1, HTTP/2 and HTTP/3 RFC 9114)**, and **DNS over QUIC (DoQ, RFC 9250)**. All reuse the server's existing TLS certificate (managed in `<data_dir>/tls/`, PEM files, or ACME) with zero-downtime hot-reload.

Answers over DoT, DoH (H1/H2/H3) and DoQ are identical to UDP and TCP — including DNSSEC signatures, EDNS(0)/ECS, TSIG, named views, and `REFUSED` for unhosted zones. When a client sends an EDNS(0) Padding option (RFC 7830 / RFC 8467, option code `12`) over an encrypted transport (DoT, DoH, or DoQ), `udns-server` pads responses to multiples of `468` bytes; plain UDP and TCP never apply padding.

## DNS over TLS (DoT — RFC 7858)

Enable DoT by setting `dot.listen` (or `UDNS_DOT_LISTEN`) alongside a TLS certificate (`https.cert_file`/`https.key_file` or `https.acme.enabled: true`):

```yaml
https:
  listen: ":443"
  cert_file: /etc/udns/server/fullchain.pem
  key_file: /etc/udns/server/privkey.pem

dot:
  listen: ":853"
```

```sh
UDNS_DOT_LISTEN=:853
```

In containers running as a non-root user, use the unprivileged port `:2853` and map host port `853` to container port `2853` (for example `-p 853:2853/tcp`).

Key properties:

- **Direct TLS only:** DoT is always served directly by `udns-server`, without a reverse proxy in front of it.
- **TLS 1.2+ and ALPN `dot`:** Connections require TLS 1.2 or newer and advertise the `dot` ALPN protocol.
- **Zero-downtime certificate rotation:** Certificates are served dynamically via `GetCertificate` (backed by `<data_dir>/tls/` managed certificates, ACME, or PEM files). Uploading a new certificate, completing a server-generated CSR, reloading files, or renewing via ACME takes effect immediately for new connections without dropping in-flight DoT, DoH, DoQ, XoT, or XoQ sessions.
- **Limits:** DoT shares the same TCP connection (`1000` global, `50` per source, LRU eviction, `500ms` overload idle timeout), buffer, and idle timeout limits as plain DNS over TCP, plus a concurrent TLS handshake gate (`dotHandshakeGate`) allowing up to `8` handshakes per client network (`/32` for IPv4, `/56` for IPv6) and `64` globally. Connections must send the initial 5-byte TLS handshake record header before acquiring a `dotHandshakeGate` slot, so silent 0-byte TCP connections and non-TLS payloads never consume handshake slots or TLS state. TLS handshakes use an explicit `5s` timeout that drops adaptively to `1s` when `dotHandshakeGate` exceeds 50% capacity (`> 32` concurrent handshakes), and under global saturation a brand-new source with `0` active slots fairly preempts the oldest pending handshake from a source holding more than `1` slot (aborting the evicted connection before starting the new handshake); excess connections from already-active sources or when every active source holds only `1` slot are closed immediately. Unlike plain DNS over TCP — which does not rate-limit `QUERY` lookups and only rate-limits `DNS UPDATE` messages through a dedicated `UPDATE` limiter — DoT applies an independent per-network rate limit to all messages (`QUERY` and `UPDATE`), honoring `dns.rate_limit_exempt`.

## DNS over HTTPS (DoH — RFC 8484)

Enable DoH by setting `doh.enabled: true` (or `UDNS_DOH_ENABLED=true`). DoH is mounted exclusively at `/dns-query` on the existing HTTP/HTTPS server, so at least one of `http.listen`, `http.unix_socket` or `https.listen` must be active:

```yaml
https:
  listen: ":443"
  cert_file: /etc/udns/server/fullchain.pem
  key_file: /etc/udns/server/privkey.pem

doh:
  enabled: true
```

```sh
UDNS_DOH_ENABLED=true
```

### Transport security and reverse proxies (Traefik, Nginx, etc.)

DoH follows the same HTTP transport rules as the [API](api.md#where-it-listens):

- **Direct HTTPS:** Served directly over TLS on `https.listen`. Any forged `X-Forwarded-*` headers from untrusted peers are ignored; rate limits and views use the peer's real TCP address.
- **Behind a trusted reverse proxy:** Terminate TLS at a reverse proxy such as Traefik and list the proxy's address or subnet in `http.trusted_proxies`:

  ```yaml
  http:
    listen: ":8080"
    trusted_proxies:
      - 192.0.2.10/32
  doh:
    enabled: true
  ```

  When the proxy forwards requests with `X-Forwarded-Proto: https` and `X-Forwarded-For`, `udns-server` accepts the request and passes the resolved client IP to the DNS responder so **views** and **per-source rate limits** operate on the real client IP rather than the proxy's IP.
- **Plain HTTP refused:** Plain HTTP requests to `/dns-query` from outside loopback (`127.0.0.0/8`, `::1`) without a trusted proxy reporting `X-Forwarded-Proto: https` are refused with `403 Forbidden`. Forged `X-Forwarded-Proto: https` headers from untrusted sources are also refused with `403 Forbidden`.

### RFC 8484 protocol details

- **Endpoint:** Exact path `/dns-query` only. No authentication is required, and DoH requests are excluded from the API `access_log` and API HTTP answer counters (they are recorded in the DNS query log and DNS metrics instead).
- **Methods:** `GET` and `POST` only. Other methods receive `405 Method Not Allowed` with `Allow: GET, POST`.
- **`GET /dns-query?dns=<base64url>`:** Expects a single `dns` query parameter containing the wire-format DNS query encoded in base64url **without padding (`=`)**. Invalid encoding or missing/repeated parameters return `400 Bad Request`.
- **`POST /dns-query`:** Requires `Content-Type: application/dns-message` without `Content-Encoding` (`415 Unsupported Media Type` otherwise) and a non-empty wire-format DNS body (`400 Bad Request` if empty).
- **Size limit:** Queries up to `65535` bytes (`dns.MaxMessageLen`); larger payloads return `413 Payload Too Large`.
- **Content negotiation:** If an `Accept` header is sent and does not permit `application/dns-message` (or `application/*` / `*/*`), the server replies `406 Not Acceptable`.
- **Caching (`Cache-Control`):** Successful (`NOERROR` / `NXDOMAIN`) replies set `Cache-Control: max-age=<min_ttl>` derived from the lowest RR TTL in the DNS response. Error replies (`REFUSED`, `SERVFAIL`, `FORMERR`, etc.) or replies with TTL `0` set `Cache-Control: no-cache`.
- **Rate limiting:** When a client exceeds the per-source DNS rate limit, `/dns-query` replies `429 Too Many Requests` with `Retry-After: 1`.
- **Concurrency limit:** Request method, `Accept`, `POST` headers (`Content-Type`, absence of `Content-Encoding`, `Content-Length <= 65535`), `GET` requests with `Content-Length > 0` (`400 Bad Request`), and `GET` `?dns=` base64url decoding are validated before acquiring concurrency slots. A dedicated concurrency gate (`dohGate`) then allows up to `8` in-flight DoH requests per client network (`/32` for IPv4, `/56` for IPv6), `64` active slots globally, and at most `16` globally draining evicted slots (`total + totalDraining <= 80`, keeping DoH buffers within the `8 MiB` memory budget), covering request body reading (with an adaptive `3s` read deadline that drops to `500ms` whenever active plus draining slots exceed `32`), DNS processing, and writing the HTTP response (held through `w.Write` with a `5s` write deadline so slow readers cannot pin slots or hold unbounded response buffers). Under global saturation (`total + totalDraining >= 64`) while fewer than `16` slots are draining, a brand-new source with `0` active or draining slots fairly preempts the oldest active slot from a source holding more than `1` active slot — canceling its request context and immediately expiring its HTTP read/write deadlines via `http.ResponseController` (without re-arming a `5s` write deadline for the evicted `503` response) while keeping it accounted against both its source's `8`-slot limit and the global draining cap until its handler exits; additional requests when a source reaches its limit, when the global draining cap is full, or when no preemption victim exists receive `503 Service Unavailable` with `Retry-After: 1` (plus `Connection: close` on HTTP/1.1) before reading the request body.
- **DNS UPDATE over DoH:** TSIG-signed `DNS UPDATE` messages sent over `/dns-query` are processed by `4` concurrent workers with a bounded queue of `64` waiting updates. When the queue is full, the server immediately replies with DNS `SERVFAIL` (with `Cache-Control: no-cache`) without blocking regular DoH queries.
- **Malformed DNS wire messages:** Queries shorter than 12 bytes or with the response flag (`QR=1`) set return `400 Bad Request`.

## Client examples

### DoT with `kdig`

```sh
kdig +tls @ns1.example.net -p 853 www.example.com A
```

### DoT with `doggo`

```sh
doggo A www.example.com @tls://ns1.example.net:853
```

### DoH `GET` with `curl`

Encode a DNS query in base64url without padding and send it via `GET`:

```sh
# Example DNS query for www.example.com A (wire format, base64url without padding)
curl -sS --http2 \
  -H 'Accept: application/dns-message' \
  'https://ns1.example.net/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB' \
  --output reply.bin
```

### DoH `POST` with `curl`

```sh
curl -sS --http2 -X POST \
  -H 'Content-Type: application/dns-message' \
  -H 'Accept: application/dns-message' \
  --data-binary @query.bin \
  https://ns1.example.net/dns-query \
  --output reply.bin
```

### DoH with `kdig` and `doggo`

```sh
kdig +https @ns1.example.net www.example.com A
doggo A www.example.com @https://ns1.example.net/dns-query
```

## DNS over QUIC (DoQ — RFC 9250)

Enable DoQ by setting `doq.listen` (or `UDNS_DOQ_LISTEN`) alongside a TLS certificate (`https.cert_file`/`https.key_file` or `https.acme.enabled: true`). DoQ uses UDP and may share port `853` (host) or `2853` (container) with DoT (TCP):

```yaml
doq:
  listen: ":853"
```

```sh
UDNS_DOQ_LISTEN=:853
```

Key properties:

- **TLS 1.3 and ALPN `doq`:** Direct UDP/QUIC transport only (no PROXY Protocol); 0-RTT is disabled so side-effect operations (`DNS UPDATE`) are never executed in 0-RTT.
- **Framing:** One DNS query per bidirectional QUIC stream with a 2-byte big-endian length prefix; non-zero Message IDs are tolerated and echoed back (RFC 9250 §4.2.1).
- **Limits:** `IdleTimeout = 60s`, handshake timeout `5s`, up to `100` concurrent bidirectional streams per connection, unidirectional streams disabled (`-1`), QUIC receive windows of `16 KiB` initial / `68 KiB` max per stream and `32 KiB` initial / `128 KiB` max per connection (with an `8 MiB` global cap on connection window auto-tuning growth via `AllowConnectionWindowIncrease`), a stream concurrency gate of `256` global streams and `16` per source network (`/32` IPv4, `/56` IPv6) with adaptive timeout reduction once occupancy reaches `50%` (`>= 128`), an `8 MiB` global buffer budget in `doqTable.held` covering query buffers, a bounded pool of up to `16` 64 KiB response-assembly scratch buffers (accounted globally without charging individual connections), and exact-sized response buffers before stream writes, plus per-source connection limits (`/32` IPv4, `/56` IPv6) and per-network rate limiting. Outbound XoQ transfers disable server-initiated bidirectional and unidirectional streams and cap client receive windows at `64 KiB`→`128 KiB` per stream and `128 KiB`→`256 KiB` per connection.
- **DNS UPDATE over DoQ:** `DNS UPDATE` messages received over DoQ are routed through the same isolated update queue as UDP/TCP/DoT (`4` workers, `64` global queue, up to `8` in-flight updates per `/32` IPv4 or `/56` IPv6 source network), releasing the DoQ query stream gate immediately upon enqueueing and replying `SERVFAIL` when the queue or per-source cap is full so update bursts never stall regular DoQ queries.
- **Hot-reload:** Certificate rotations apply immediately to new QUIC connections without dropping active sessions.

### DoQ with `kdig` and `doggo`

```sh
kdig +quic @ns1.example.net -p 853 www.example.com A
doggo A www.example.com @quic://ns1.example.net:853
```

## DoH over HTTP/3 (RFC 8484 + RFC 9114)

When `doh.enabled: true`, `doh.http3: true` (default) and `https.listen` terminates TLS directly, `udns-server` also listens on UDP on the same port as `https.listen` (`443` on host, `2443` in container), advertises `Alt-Svc: h3=":<port>"; ma=86400` on H1/H2 responses, and serves `/dns-query` over HTTP/3 (`GET` and `POST`, TLS 1.3, 0-RTT disabled).

- **QUIC transport limits (aligned with HTTP/2):** `5s` handshake timeout, `60s` idle timeout, up to `20` concurrent bidirectional streams and `8` concurrent unidirectional streams per connection (covering RFC 9114 §6.2 control/QPACK streams plus GREASE), fixed `64 KiB` stream receive window and `128 KiB` connection receive window, and up to `256` total QUIC connections (`64` per `/32` IPv4 or `/56` IPv6 prefix, exempting trusted proxies) with LRU eviction of idle sessions, fair preemption of the oldest busy session from the highest-count untrusted multi-connection peer (strictly above `1` and above the incoming peer's count; trusted proxies are never preempted while busy), and an adaptive `5s` response write deadline when occupancy exceeds `50%` (`> 128` connections).

## Query logs and metrics

All encrypted transports are tracked alongside `udp` and `tcp`:

- **Query log (`query.log` and `GET /api/v1/query-log/entries`):** Every logged query records `"transport"` as `"udp"`, `"tcp"`, `"dot"`, `"doh"`, `"doh-h3"`, or `"doq"`, along with the resolved client IP and matched view name (or `null` for the default view).
- **Prometheus metrics (`/metrics`):** DNS answer counters and latency histograms include `transport="dot"`, `transport="doh"`, `transport="doh-h3"`, and `transport="doq"` labels (see [Metrics and health](metrics.md)).
