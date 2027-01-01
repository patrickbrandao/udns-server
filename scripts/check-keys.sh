#!/bin/sh
# Step [keys] of `make check-full` (specs/020, D-0071, D-0074; task 130, task 179):
# proves all Phase F20 (Private Key Management across Web, API, and MCP) acceptance criteria
# across both D-0074 export modes — hardened `ns1` (`keys.require_reauth_for_download=true`)
# and simplified default `ns2` (`require_reauth_for_download=false`,
# `require_encrypted_export=false`) — end-to-end against real read-only, non-root
# udns-server Docker containers (1 CPU / 256 MB each),
# pinned BIND 9.20 (`dnssec-keygen`, `dnssec-dsfromkey`, `delv`) + NLnet Labs `unbound` (1.26.2),
# and a real Pebble ACME CA:
#   1. BIND v1.3 `dnssec-keygen` import for all 5 required algorithms (ECDSA P-256 alg 13,
#      ECDSA P-384 alg 14, Ed25519 alg 15 via MCP, Ed448 alg 16, RSA 2048 alg 8) + encrypted
#      PKCS#8 PEM import, `ds_already_published: true`, identical key_tag/DS, independent `delv`
#      + `unbound` validation, and P2P replication to `ns2`;
#   2. Controlled export in both D-0074 modes: hardened `ns1` (`403 reauth_required` before
#      `POST /session/reauthenticate`, success after in `pkcs8_encrypted_pem`/`pkcs8_pem`/
#      `bind_private` with `Cache-Control: no-store` + `Pragma: no-cache`), simplified default
#      `ns2` (immediate `200 OK` `pkcs8_pem` export without reauth or passphrase), token
#      `export_private_keys` gating, and MCP `lifecycle` vs `full`;
#   3. Strict D-0053 regression + multi-tenant isolation (`D-0067` / `022`): regular tokens without
#      `manage_keys: true` refused across API & all 16 MCP key tools (including `manage_dnssec`);
#      `@default: none` and other-tenant accounts never see or export foreign keys;
#   4. Complete TSIG lifecycle: `bind_conf` & Base64 import, `PUT` with `If-Match` scope enforcement,
#      `rotate` + live RFC 2136 DNS UPDATE (old secret NOTAUTH, new secret NOERROR + `ns2` sync),
#      and controlled export;
#   5. Managed TLS upload + CSR flow (`POST /keys/tls/csr` -> CA sign -> `complete_csr: true`)
#      with zero-drop hot-reload across HTTPS, DoH, DoT, and DoQ + Pebble ACME `renew` and
#      RFC 8555 §7.3.5 `roll-account-key` (`keyChange`) with post-roll renewal;
#   6. Atomic `rotate-master-key` surviving `docker stop` + `docker start` on the SAME volume
#      (DNSSEC, rotated TSIG, `tls/managed.key.enc` across HTTPS/DoH/DoT/DoQ, `/readyz`);
#   7. Mandatory zero-leak scan across 100% of container stdout/stderr, `service.log`, `query.log`,
#      `debug.log`, `audit_log`, and `access_log` for all private keys, TSIG secrets, passphrases,
#      passwords, generated secrets, tokens, and old/new `master.key`, plus cgroup peak <= 256 MiB.
#
# Usage: scripts/check-keys.sh <output dir>
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <output dir>" >&2
	exit 2
fi
out=$1
shift

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "keys: Docker is not running (docker info failed)" >&2
	exit 1
fi

# Pinned multi-arch (linux/amd64 + linux/arm64) Pebble ACME CA test image (never part of product).
PEBBLE_IMAGE="ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"

work=$(mktemp -d "$out/keys.XXXXXX")
id=${work##*/keys.}
name=udns-server-keys-$id
net=$name-net
image=udns-server-keys:$id
val_image=udns-server-keys-val:$id
child=

clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	for c in $(docker ps -aq --filter "name=^$name-" 2>/dev/null || true); do
		docker rm -f -v "$c" >/dev/null 2>&1 || left=1
	done
	if [ -n "$(docker network ls -q --filter "name=^$net\$")" ]; then
		docker network rm "$net" >/dev/null 2>&1 || left=1
	fi
	for v in $(docker volume ls -q --filter "name=^$name-" 2>/dev/null || true); do
		docker volume rm "$v" >/dev/null 2>&1 || left=1
	done
	for img in "$image" "$val_image"; do
		if [ -n "$(docker image ls -q "$img")" ]; then
			docker image rm "$img" >/dev/null 2>&1 || left=1
		fi
	done
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "keys: could not remove all Docker resources for $name" >&2
	return "$left"
}
trap 'trap - EXIT; clean || true; exit 130' INT TERM
trap 'rc=$?; trap - EXIT; clean || rc=1; exit "$rc"' EXIT

run() {
	"$@" &
	child=$!
	run_rc=0
	wait "$child" || run_rc=$?
	child=
	return "$run_rc"
}

arch=$(docker version --format '{{.Server.Arch}}')
mkdir -p "$work/image/data" "$work/pki" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/keys" ./test/keys
go build -o "$work/keys-host" ./test/keys
chmod 0755 "$work" "$work/image/udns-server" "$work/image/keys" "$work/keys-host"
chmod 0700 "$work/image/data" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

"$work/keys-host" cert -dir "$work/pki" -hosts "ns1,ns2,localhost,127.0.0.1"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server keys data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "keys: failed to import scratch image" >&2
	exit 1
fi

echo "keys: building pinned Debian Trixie BIND/Unbound validator image (dnssec-keygen + delv + unbound)"
docker_build_val() { exec docker build --progress plain --load -t "$val_image" - <test/keys/Dockerfile >"$work/val-build.log" 2>&1; }
if ! run docker_build_val; then
	cat "$work/val-build.log" >&2
	echo "keys: failed to build test/keys/Dockerfile" >&2
	exit 1
fi

docker network create "$net" >/dev/null
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")
acme1_ip=$("$work/keys-host" pick-ip -subnet "$subnet")

for v in ns1 ns2 acme1 val-out val-logs; do
	docker volume create "$name-$v" >/dev/null
done

wait_ready() {
	cname=$1
	i=0
	while [ "$i" -lt 160 ]; do
		if docker exec "$cname" /udns-server healthcheck >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
		i=$((i + 1))
	done
	docker logs "$cname" 2>&1 | tail -n 40 >&2
	echo "keys: $cname did not become ready" >&2
	return 1
}

export_master_key() {
	cname=$1
	label=$2
	dst="$work/master-keys/$label.key"
	(umask 077 && docker cp "$cname:/data/master.key" "$dst")
	chmod 0600 "$dst"
	if [ ! -s "$dst" ]; then
		echo "keys: exported master.key for $label is empty" >&2
		exit 1
	fi
}

collect_node_logs() {
	cname=$1
	label=$2
	(umask 077 && docker logs "$cname" >"$work/logs-all/stdout-$label.log" 2>&1)
	mkdir -p "$work/logs-all/$label-files"
	(umask 077 && docker cp "$cname:/data/logs/." "$work/logs-all/$label-files/" >/dev/null 2>&1 || true)
}

export_val_artifacts() {
	(umask 077 && docker cp "$name-val:/out/state.json" "$work/out/state.json" >/dev/null)
	chmod 0600 "$work/out/state.json"
	if [ ! -s "$work/out/state.json" ]; then
		echo "keys: exported validator state.json is empty" >&2
		exit 1
	fi
	(umask 077 && docker cp "$name-val:/logs-export/." "$work/logs-export/" >/dev/null)
	chmod -R u+rwX,go= "$work/logs-export"
}

check_container_healthy() {
	cname=$1
	label=$2
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$cname")
	if [ "$state" != "true false" ]; then
		docker logs "$cname" 2>&1 | tail -n 30 >&2
		echo "keys: $label state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$cname" /keys proc-mem -label "$label" -max-mib 256
}

# Generate ephemeral runtime passwords & group secret (never versioned or logged).
boot_pass="KeysBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
perm_pass="KeysPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
acme_boot_pass="AcmeBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
acme_perm_pass="AcmePerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

# ==============================================================================
# Start 2-node synchronized P2P cluster:
#   - ns1: mcp.key_management=full + keys.require_reauth_for_download=true (hardened F20 reauth)
#          + HTTPS/DoH/DoT/DoQ + debug/query/service file logs
#   - ns2: mcp.key_management=lifecycle + D-0074 defaults (require_reauth_for_download=false,
#          require_encrypted_export=false) + debug/query/service file logs
# ==============================================================================
echo "keys: starting 2-node P2P cluster (ns1=full+reauth + DoT/DoQ/DoH, ns2=lifecycle+D-0074 defaults)"
docker run -d --pull never --name "$name-ns1" --network "$net" --network-alias ns1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns1:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=ns1.keys.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_DOH_ENABLED=true \
	-e UDNS_DOT_LISTEN=:2853 \
	-e UDNS_DOQ_LISTEN=:2853 \
	-e UDNS_MCP_KEY_MANAGEMENT=full \
	-e UDNS_KEYS_REQUIRE_REAUTH_FOR_DOWNLOAD=true \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=ns1:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$boot_pass" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-ns1"
ns1_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-ns1")

docker run -d --pull never --name "$name-ns2" --network "$net" --network-alias ns2 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns2:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=ns2.keys.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=ns2:2054 \
	-e UDNS_SYNC_PEERS=ns1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-ns2"

# Enable timed query-log & debug switches BEFORE executing secret-bearing operations so
# service.log, query.log, and debug.log all record every scenario for the zero-leak scan!
for node in ns1 ns2; do
	docker exec "$name-$node" /udns-server query-log on --hours 1 --json >/dev/null
	docker exec "$name-$node" /udns-server debug on --hours 1 --json >/dev/null
done

# Start pinned BIND/Unbound validator & E2E driver container.
# State and exported audit/access logs live inside container-managed Docker volumes
# initialized to 65534:65534 (0700) in test/keys/Dockerfile and are extracted via
# `docker cp` under umask 077 so non-root Linux hosts never hit EACCES or use 0777 dirs.
docker run -d --pull never --name "$name-val" --network "$net" --ipc none \
	--user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/image/keys:/keys:ro" \
	-v "$work/pki:/pki:ro" \
	-v "$name-val-out:/out" \
	-v "$name-val-logs:/logs-export" \
	"$val_image" sleep 900 >/dev/null

# ==============================================================================
# Scenarios 1, 2, 3, 4, 5a (BIND import 5 algs + P2P + delv/unbound, export hygiene,
# D-0053 + multi-tenant isolation, TSIG + live RFC 2136, TLS upload/CSR zero-drop
# hot-reload across HTTPS/DoH/DoT/DoQ)
# ==============================================================================
run docker exec "$name-val" /keys run-main \
	-ns1-url https://ns1:2443 \
	-ns2-url https://ns2:2443 \
	-ns1-dns ns1:2053 \
	-ns2-dns ns2:2053 \
	-ns1-dot ns1:2853 \
	-ns1-doq ns1:2853 \
	-ca /pki/ca.crt \
	-ca-key /pki/ca.key \
	-boot-pass "$boot_pass" \
	-perm-pass "$perm_pass" \
	-acme1-ip "$acme1_ip" \
	-state-out /out/state.json

# ==============================================================================
# Scenario 5b: Real Pebble ACME CA — POST /keys/tls/acme/renew + RFC 8555 §7.3.5
# roll-account-key (keyChange) + post-roll renewal + ACME account key export
# ==============================================================================
echo "keys: starting Pebble ACME CA (dnsserver=$ns1_ip:2053) and acme1 ($acme1_ip)"
docker run -d --name "$name-pebble" --network "$net" --network-alias pebble \
	--read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 \
	-v "$work/pki:/pki:ro" \
	-p 127.0.0.1::14000/tcp \
	-e PEBBLE_VA_NOSLEEP=1 \
	-e PEBBLE_WFE_NONCEREJECT=0 \
	"$PEBBLE_IMAGE" -config /pki/pebble-config.json -dnsserver "$ns1_ip:2053" >/dev/null

pebble_dir=$(docker port "$name-pebble" 14000/tcp | head -n 1)
i=0
pebble_ok=0
while [ "$i" -lt 80 ]; do
	if [ -n "$pebble_dir" ] && curl -sf --cacert "$work/pki/ca.crt" "https://$pebble_dir/dir" >/dev/null 2>&1; then
		pebble_ok=1
		break
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ "$pebble_ok" -ne 1 ]; then
	docker logs "$name-pebble" 2>&1 | tail -n 30 >&2
	echo "keys: Pebble ACME CA did not become ready" >&2
	exit 1
fi

docker run -d --pull never --name "$name-acme1" --network "$net" --ip "$acme1_ip" \
	--network-alias acme1 --network-alias acme1.keys.test \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-acme1:/data" -v "$work/pki:/pki:ro" \
	-e SSL_CERT_FILE=/pki/ca.crt \
	-e UDNS_SERVER_NAME=acme1.keys.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN= \
	-e UDNS_HTTP_LISTEN=:5002 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_ACME_ENABLED=true \
	-e UDNS_HTTPS_ACME_ACCEPT_TERMS=true \
	-e UDNS_HTTPS_ACME_EMAIL=ops@keys.test \
	-e UDNS_HTTPS_ACME_DIRECTORY=https://pebble:14000/dir \
	-e UDNS_MCP_KEY_MANAGEMENT=full \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$acme_boot_pass" \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-acme1"
docker exec "$name-acme1" /udns-server debug on --hours 1 --json >/dev/null

run docker exec "$name-val" /keys run-acme \
	-acme-url https://acme1.keys.test:2443 \
	-acme-addr acme1.keys.test:2443 \
	-pebble-mgmt https://pebble:15000 \
	-ca /pki/ca.crt \
	-boot-pass "$acme_boot_pass" \
	-perm-pass "$acme_perm_pass" \
	-state /out/state.json \
	-log-dir /logs-export

# ==============================================================================
# Scenario 6: Atomic master.key rotation + docker stop/start on the SAME volume
# ==============================================================================
export_master_key "$name-ns1" "ns1-before"

run docker exec "$name-val" /keys rotate-master \
	-ns1-url https://ns1:2443 \
	-ca /pki/ca.crt \
	-state /out/state.json

export_master_key "$name-ns1" "ns1-after"
if cmp -s "$work/master-keys/ns1-before.key" "$work/master-keys/ns1-after.key"; then
	echo "keys: master.key on disk did not change after rotate-master-key" >&2
	exit 1
fi

# Capture ns1's pre-restart cgroup memory.peak before `docker stop` resets the cgroup counter.
check_container_healthy "$name-ns1" "ns1-pre-restart"

echo "keys: stopping and restarting ns1 on the SAME data volume ($name-ns1)"
docker stop -t 10 "$name-ns1" >/dev/null
stop_rc=$(docker inspect --format '{{.State.ExitCode}}' "$name-ns1")
if [ "$stop_rc" != "0" ]; then
	docker logs "$name-ns1" 2>&1 | tail -n 30 >&2
	echo "keys: ns1 exited with code $stop_rc on stop (want 0)" >&2
	exit 1
fi
docker start "$name-ns1" >/dev/null
wait_ready "$name-ns1"

run docker exec "$name-val" /keys verify-restart \
	-ns1-url https://ns1:2443 \
	-ns2-url https://ns2:2443 \
	-ns1-dns ns1:2053 \
	-ns1-dot ns1:2853 \
	-ns1-doq ns1:2853 \
	-ca /pki/ca.crt \
	-state /out/state.json \
	-log-dir /logs-export

# ==============================================================================
# Scenario 7: Container health/memory check + mandatory ZERO-LEAK scan across ALL logs
# ==============================================================================
for node in ns1 ns2 acme1; do
	check_container_healthy "$name-$node" "$node"
	collect_node_logs "$name-$node" "$node"
done
export_master_key "$name-ns2" "ns2"
export_master_key "$name-acme1" "acme1"
export_val_artifacts

KEYS_SECRET_BOOT="$boot_pass" \
	KEYS_SECRET_PERM="$perm_pass" \
	KEYS_SECRET_ACME_BOOT="$acme_boot_pass" \
	KEYS_SECRET_ACME_PERM="$acme_perm_pass" \
	KEYS_SECRET_SYNC="$sync_secret" \
	"$work/keys-host" scan-secrets \
	-state "$work/out/state.json" \
	-dir "$work/logs-all" \
	-dir "$work/logs-export" \
	-secret-file "initial_server_key=$work/pki/server.key" \
	-secret-file "master_key_ns1_before=$work/master-keys/ns1-before.key" \
	-secret-file "master_key_ns1_after=$work/master-keys/ns1-after.key" \
	-secret-file "master_key_ns2=$work/master-keys/ns2.key" \
	-secret-file "master_key_acme1=$work/master-keys/acme1.key"

echo "keys: passed"
