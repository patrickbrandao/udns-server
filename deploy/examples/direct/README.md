# Production Docker example: Direct HTTPS with published ports

This example runs `udns-server` in a hardened read-only container that terminates HTTPS directly and publishes its
ports on the host:

| Host port | Container port | Protocol | Purpose |
|---|---|---|---|
| `53` | `2053` | UDP and TCP | Authoritative DNS |
| `80` | `2080` | TCP | ACME HTTP-01 challenge and HTTP listener (sign-in over HTTP is refused for remote clients) |
| `443` | `2443` | TCP and UDP | HTTPS for the web interface, HTTP API, MCP server, ACME TLS-ALPN-01 and DoH (including HTTP/3 over UDP/QUIC when `doh.enabled` and `doh.http3` are active) |
| `853` *(optional)* | `2853` | TCP and UDP | DNS over TLS (`UDNS_DOT_LISTEN=:2853`, TCP) and DNS over QUIC (`UDNS_DOQ_LISTEN=:2853`, UDP); uncomment in `docker-compose.yml` to expose |
| `2054` | `2054` | TCP | Multi-server TLS 1.3 synchronization (**restrict in firewall to group peers**) |
| `127.0.0.1:2055` | `2055` | TCP | Prometheus `/metrics`, `/healthz` and `/readyz` (host loopback only) |

> **Source IP preservation:** Docker's userland port forwarding can rewrite DNS client source IPs to the bridge gateway
> address. If you rely on per-client rate limiting or source-IP/country views, use the
> [host-network example](../host-network/README.md) or [systemd](../../systemd/README.md) instead.

## 1. Prepare `.env`

Copy `.env.example` to `.env` with `0600` permissions and generate the required secrets:

```sh
umask 077
cp .env.example .env
```

Generate the shared group secret (identical across all servers in the group) and the backup encryption key (keep a
copy outside the server):

```sh
{
  echo "UDNS_SYNC_GROUP_SECRET=$(docker run --rm tmsoftbrasil/udns-server:0.18.0 group secret)"
  echo "UDNS_BACKUP_KEY=$(openssl rand -hex 32)"
} >> .env
```

Edit `.env` to set `UDNS_SERVER_NAME`, `UDNS_SYNC_ADVERTISE`, `UDNS_SYNC_PEERS` (on joining servers), and your ACME
settings (`UDNS_HTTPS_ACME_ENABLED=true`, `UDNS_HTTPS_ACME_EMAIL`, and `UDNS_HTTPS_ACME_ACCEPT_TERMS=true` after
reading the issuer's terms of service).

### Using PEM certificate files instead of ACME

If you provide your own certificate and key, leave `UDNS_HTTPS_ACME_ENABLED=false`, mount the certificate directory
read-only (readable by UID `10001`), and set `UDNS_HTTPS_CERT_FILE` and `UDNS_HTTPS_KEY_FILE`:

```yaml
    environment:
      UDNS_HTTPS_CERT_FILE: /certs/fullchain.pem
      UDNS_HTTPS_KEY_FILE: /certs/privkey.pem
    volumes:
      - udns-data:/data
      - /etc/ssl/udns:/certs:ro
```

`udns-server` watches the certificate files and reloads them automatically when they change (or immediately on
`docker compose kill -s HUP udns`).

## 2. Bootstrap the first server (new group only)

Skip this step on servers joining an existing group.

On the **first server**, create a temporary `first-admin.env` file (`0600`) to start the group and create the initial
administrator:

```sh
(umask 077 && {
  echo "UDNS_SYNC_NEW_GROUP=true"
  echo "UDNS_ADMIN_USERNAME=admin"
  echo "UDNS_ADMIN_PASSWORD=$(openssl rand -base64 18)"
} > first-admin.env)
```

Start the container:

```sh
docker compose up -d
docker compose ps
```

1. Open `https://<UDNS_SERVER_NAME>/` and sign in with `admin` and the temporary password from `first-admin.env`.
2. Change the password on first sign-in.
3. Delete `first-admin.env` and recreate the container so the temporary credentials are no longer present in the
   environment:
   ```sh
   rm -f first-admin.env
   docker compose up -d
   ```

## 3. Join additional servers

On each additional server:

1. Use the **same** `UDNS_SYNC_GROUP_SECRET` in `.env`.
2. Set `UDNS_SERVER_NAME` and `UDNS_SYNC_ADVERTISE` to that server's own hostname and `ip:2054`.
3. Set `UDNS_SYNC_PEERS` to the `ip:2054` address(es) of existing servers in the group.
4. Do **not** create `first-admin.env` (no `UDNS_SYNC_NEW_GROUP` and no `UDNS_ADMIN_*`).
5. Start with `docker compose up -d`. The container stays unhealthy (`waiting`) until its initial copy finishes, then
   automatically switches to `healthy`.

## 4. Verify and operate

```sh
docker compose exec udns udns-server healthcheck
docker compose exec udns udns-server status
curl -fsS http://127.0.0.1:2055/readyz
```

Note that `UDNS_METRICS_LISTEN=":2055"` inside the container is intentional so the host loopback binding
`127.0.0.1:2055:2055/tcp` can reach `/metrics`, `/healthz`, and `/readyz` from the host without exposing port `2055` to
external interfaces. The configuration validator logs a warning for non-loopback `metrics.listen`; verify with
`ss -tlnp` on the host that port `2055` is bound only to `127.0.0.1`.

See [Installation](../../../docs/installation.md) for firewall rules, secret rotation and rolling upgrades.
