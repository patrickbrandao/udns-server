# Production Docker example: Host networking (Linux)

This example runs `udns-server` in a hardened, unprivileged, read-only container using `network_mode: host` on Linux.
Host networking avoids Docker's bridge NAT and userland proxy so `udns-server` sees the **real client source IP** on
every DNS query and HTTP/HTTPS connection — essential for accurate per-source DNS rate limiting and for source-IP /
GeoIP views (planned in phase F6).

> **Linux only:** `network_mode: host` shares the host network stack natively on Linux servers. It is not intended for
> Docker Desktop on macOS or Windows.

## 1. Expose ports 53, 80 and 443 without granting root or capabilities

The container runs strictly as user `10001:10001` with `read_only: true`, `cap_drop: [ALL]`, and
`no-new-privileges:true`. Do **not** switch the container to `root` to bind privileged ports. Choose one of the two
approaches below on the Linux host:

### Option A: Lower `ip_unprivileged_port_start` on the host (recommended)

On Linux kernels 4.11+, allow unprivileged users (including UID `10001` in the container) to bind ports from `53`
upward:

```sh
echo 'net.ipv4.ip_unprivileged_port_start=53' | sudo tee /etc/sysctl.d/99-udns-unprivileged-ports.conf
sudo sysctl --system
```

With this sysctl in place, the defaults in `.env.example` (`UDNS_DNS_LISTEN=:53`, `UDNS_HTTP_LISTEN=:80`,
`UDNS_HTTPS_LISTEN=:443`) bind directly without granting any Linux capabilities to the container. Note that this
sysctl applies to both IPv4 and IPv6 sockets on Linux.

If the host runs `systemd-resolved` on `127.0.0.53:53`, either disable its stub listener or bind `UDNS_DNS_LISTEN` to
the host's public IP address(es) (for example `198.51.100.11:53`) instead of `:53`.

### Option B: Keep unprivileged container ports (`2053`/`2080`/`2443`) and redirect with `nftables`

If you prefer not to change `ip_unprivileged_port_start` on the host:

1. Set high ports in `.env`:
   ```sh
   UDNS_DNS_LISTEN=:2053
   UDNS_HTTP_LISTEN=:2080
   UDNS_HTTPS_LISTEN=:2443
   ```
2. Add `nftables` redirect rules in `prerouting` so incoming packets reach the high ports while preserving the client's
   original source IP:
   ```nft
   table inet udns_redirect {
     chain prerouting {
       type nat hook prerouting priority dstnat; policy accept;
       udp dport 53 redirect to :2053
       tcp dport 53 redirect to :2053
       tcp dport 80 redirect to :2080
       tcp dport 443 redirect to :2443
     }
   }
   ```

## 2. Prepare `.env`

Copy `.env.example` to `.env` with `0600` permissions and generate the required secrets:

```sh
umask 077
cp .env.example .env
{
  echo "UDNS_SYNC_GROUP_SECRET=$(docker run --rm ghcr.io/patrickbrandao/udns-server:0.1.0 group secret)"
  echo "UDNS_BACKUP_KEY=$(openssl rand -hex 32)"
} >> .env
```

Edit `.env` to set `UDNS_SERVER_NAME`, `UDNS_SYNC_ADVERTISE`, `UDNS_SYNC_PEERS` (on joining servers), and your ACME
options (`UDNS_HTTPS_ACME_ENABLED=true`, `UDNS_HTTPS_ACME_EMAIL`, `UDNS_HTTPS_ACME_ACCEPT_TERMS=true`) — or mount PEM
certificate files read-only at `/certs` and set `UDNS_HTTPS_CERT_FILE` / `UDNS_HTTPS_KEY_FILE`.

Restrict TCP port `2054` in the host firewall so only other servers in the group can reach it. Because
`network_mode: host` is used, `UDNS_METRICS_LISTEN=127.0.0.1:2055` binds directly on the host loopback interface.

## 3. Bootstrap the first server (new group only)

Skip this step on servers joining an existing group.

On the **first server**, create a temporary `first-admin.env` file (`0600`):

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
2. Change the password at the first sign-in.
3. Delete `first-admin.env` and recreate the container so the temporary credentials leave the environment:
   ```sh
   rm -f first-admin.env
   docker compose up -d
   ```

## 4. Verify

```sh
docker compose exec udns udns-server healthcheck
docker compose exec udns udns-server status
curl -fsS http://127.0.0.1:2055/readyz
```

See [Installation](../../../docs/installation.md) for firewall rules, secret rotation and rolling upgrades.
