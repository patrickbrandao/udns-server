# Production Docker example: udns-server behind Traefik

This example places `udns-server` behind a pinned Traefik reverse proxy:

- **Traefik** runs as non-root UID `10001:10001` with `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges:true`, `ipc: none`, zeroed IPC sysctls, and a read-only `/dev/mqueue` tmpfs. It publishes host
  ports `80` and `443` (mapped internally to unprivileged ports `8080` and `8443`), loads static routing from
  `dynamic.yml` (mounted read-only, with **no** `/var/run/docker.sock` mount), terminates HTTPS with Let's Encrypt,
  redirects HTTP to HTTPS, and forwards requests to `udns:2080` over the private `proxy` bridge network.
- **`udns-server`** disables its own HTTPS listener (`UDNS_HTTPS_LISTEN=""`), trusts `X-Forwarded-For` and
  `X-Forwarded-Proto` **only** from the dedicated `proxy` subnet (`UDNS_TRUSTED_PROXIES`), and publishes DNS
  (`53->2053` UDP/TCP), synchronization (`2054->2054` TCP) and loopback-only metrics (`127.0.0.1:2055->2055`) directly.
- **Every service** (`traefik` and `udns`) enforces explicit `cpus`, `mem_limit`, `memswap_limit` (equal to `mem_limit`,
  no swap), `pids_limit`, and `ulimits.nofile` (`4096`/`8192`).

> **Trusted proxy rules:** `udns-server` ignores `X-Forwarded-For` and `X-Forwarded-Proto` from any address outside
> `http.trusted_proxies` (`UDNS_TRUSTED_PROXIES`) and refuses sign-in or authenticated API/MCP requests over plain HTTP
> unless a trusted proxy reports `X-Forwarded-Proto: https`. Never set `UDNS_TRUSTED_PROXIES` to `0.0.0.0/0`.

## 1. Prepare `.env`

Copy `.env.example` to `.env` with `0600` permissions and generate the required secrets:

```sh
umask 077
cp .env.example .env
{
  echo "UDNS_SYNC_GROUP_SECRET=$(docker run --rm tmsoftbrasil/udns-server:0.18.0 group secret)"
  echo "UDNS_BACKUP_KEY=$(openssl rand -hex 32)"
} >> .env
```

Edit `.env` to set `UDNS_SERVER_NAME`, `ACME_EMAIL`, `UDNS_SYNC_ADVERTISE`, `UDNS_SYNC_PEERS` (on joining servers),
and `TRAEFIK_PROXY_SUBNET` if `172.30.0.0/24` overlaps with your network.

To pin Traefik by image digest instead of a tag, resolve the digest on a trusted machine and update the `image:` line
in `docker-compose.yml`:

```sh
docker pull traefik:v3.3.5
docker inspect --format='{{index .RepoDigests 0}}' traefik:v3.3.5
```

> **No Docker socket:** This example uses Traefik's read-only file provider (`./dynamic.yml:/etc/traefik/dynamic.yml:ro`,
> `--providers.file.watch=false`) instead of mounting `/var/run/docker.sock`. Mounting `docker.sock` — even with `:ro` —
> still allows write API calls to the Docker daemon over the Unix socket and would let a compromised reverse proxy
> escalate to host `root`.

Initialize the `traefik-letsencrypt` volume once so non-root UID `10001` can write `/letsencrypt/acme.json` with mode
`0600`. Because the `traefik` service runs with `cap_drop: [ALL]`, pass `--cap-add CHOWN --cap-add DAC_OVERRIDE
--cap-add FOWNER` to this one-off initialization command, and create the file under `umask 077` before `chmod 600` and
`chown` so `acme.json` is never world-readable even briefly:

```sh
docker compose run --rm --user 0:0 \
  --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --entrypoint sh traefik -c \
  'umask 077 && touch /letsencrypt/acme.json && chmod 600 /letsencrypt/acme.json && chown 10001:10001 /letsencrypt /letsencrypt/acme.json'
```

## 2. Bootstrap the first server (new group only)

Skip this step on servers joining an existing group.

On the **first server**, create a temporary `first-admin.env` file (`0600`):

```sh
(umask 077 && {
  echo "UDNS_SYNC_NEW_GROUP=true"
  echo "UDNS_ADMIN_USERNAME=admin"
  echo "UDNS_ADMIN_PASSWORD=$(openssl rand -base64 18)"
} > first-admin.env)
```

Start the stack:

```sh
docker compose up -d
docker compose ps
```

1. Open `https://<UDNS_SERVER_NAME>/` (served by Traefik) and sign in with `admin` and the temporary password from
   `first-admin.env`.
2. Change the password at the first sign-in.
3. Delete `first-admin.env` and recreate `udns` so the temporary credentials leave the container environment:
   ```sh
   rm -f first-admin.env
   docker compose up -d udns
   ```

## 3. Join additional servers

On each additional server:

1. Use the **same** `UDNS_SYNC_GROUP_SECRET` in `.env`.
2. Set `UDNS_SERVER_NAME`, `UDNS_SYNC_ADVERTISE` (this server's `ip:2054`), and `UDNS_SYNC_PEERS` (existing peer
   `ip:2054` address(es)).
3. Restrict host TCP port `2054` in your firewall so only group peers can connect.
4. Start with `docker compose up -d` (without `first-admin.env`).

## 4. Verify

```sh
docker compose exec udns udns-server healthcheck
docker compose exec udns udns-server status
curl -fsS http://127.0.0.1:2055/readyz
```

Note that `UDNS_METRICS_LISTEN=":2055"` inside the container is intentional so the host loopback binding
`127.0.0.1:2055:2055/tcp` can reach `/metrics`, `/healthz`, and `/readyz` from the host without exposing port `2055` to
external interfaces. The configuration validator logs a warning for non-loopback `metrics.listen`; verify with
`ss -tlnp` on the host that port `2055` is bound only to `127.0.0.1`.

If you need original client source IPs on authoritative DNS queries (for per-client rate limiting or source-IP/country views),
see the [host-network example](../host-network/README.md) or [Installation](../../../docs/installation.md).
