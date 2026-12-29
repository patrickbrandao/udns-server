#!/bin/sh
# Step [multitenancy] of `make check-full` (specs/022, D-0034, D-0070; task 119):
# proves all Phase F19 (Multi-tenancy & Granular Permissions) acceptance criteria end-to-end
# against real read-only, non-root udns-server Docker containers (1 CPU / 256 MB each):
#   Part 1 — Full multi-tenant matrix on HTTP API + MCP (v0.16.0):
#     1a. Strict single-view isolation (views_mode="explicit": @default=none, internal=editor,
#         external=none): edit internal (200), 404 external, 403 view_access_denied on @default,
#         filtered /views and MCP list_views, zero @default inheritance leak on include_inherited=true,
#         filtered history, anti-hijack 403 on view metadata without manage_views, plus zone_admin;
#     1b. Explicit record-group permissions (KindGroupPermission): none=404 across all HTTP & MCP,
#         viewer attach + 403 edit + zero cross-tenant zone leak (D-0067), editor edit + 403 delete,
#         group_admin update + delete, and restricted Global Admin token zero leak;
#     1c. Tenants, quotas & tenant_admin (D-0070): max_zones/max_record_groups/max_views_per_zone
#         (409 quota_exceeded), allowed_zone_suffixes (403 zone_suffix_forbidden), delegated tenant
#         zone/view/group permissions, 403 on global user creation, 404 on outsider/Global Admin/other
#         tenant resources, and MCP get_servers hidden/refused;
#     1d. Extended token scopes: view-scoped token (HTTP+MCP, manage_views blocked), record_groups:[]
#         hiding/blocking all group tools in MCP, and capability-restricted token enforcement.
#   Part 2 — Real P2P Rolling Upgrade v0.15.0 <-> v0.16.0 (D-0034, D-0070):
#     Runs a real 2-node P2P cluster (ns-new on v0.16.0 + ns-old on tmsoftbrasil/udns-server:0.15.0,
#     with offline reproducible fallback from git tag v0.15.0):
#       1. Legacy KindPermission works for alice on both ns-new (v0.16.0) and ns-old (v0.15.0);
#       2. v3 tenant t1 is created FIRST, then alice is restricted to views_mode="explicit" and bob
#          is created directly with views_mode="explicit" + KindGroupPermission;
#       3. CRITICAL FAIL-CLOSED PROOF: both alice and bob get 404 not_found on ns-old (v0.15.0)
#          (zero unauthorized access, no head-of-line blocking behind t1), while normal DNS edits
#          continue replicating to ns-old with 0 invalid_batches;
#       4. REAL UPGRADE & CONVERGENCE: ns-old is stopped and restarted on the SAME data volume with
#          v0.16.0 -> reconnects on protocol v3, converges 100% (synchronized, 0 pending), clears
#          incompatible_version, serves KindScopedPermission/KindTenant/KindGroupPermission, and
#          replicates bidirectionally back to ns-new.
#   Higiene: cgroup memory.peak <= 256 MiB on every server, 0 OOM, and 0 leaked secrets in logs.
#
# Usage: scripts/check-multitenancy.sh <output dir>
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
	echo "multitenancy: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/multitenancy.XXXXXX")
id=${work##*/multitenancy.}
name=udns-server-mt-$id
net=$name-net
image_new=udns-server-mt-new:$id
image_old_tmp=udns-server-mt-v015:$id
built_old_tmp=0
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
	if [ -n "$(docker image ls -q "$image_new")" ]; then
		docker image rm "$image_new" >/dev/null 2>&1 || left=1
	fi
	if [ "$built_old_tmp" -eq 1 ] && [ -n "$(docker image ls -q "$image_old_tmp")" ]; then
		docker image rm "$image_old_tmp" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "multitenancy: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/usr/local/bin" "$work/image/data" "$work/cert" "$work/docker-logs" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/usr/local/bin/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/multitenancy" ./test/multitenancy
go build -o "$work/mt-host" ./test/multitenancy
chmod 0755 "$work" "$work/image/usr/local/bin/udns-server" "$work/image/multitenancy" "$work/mt-host"
chmod 0700 "$work/image/data" "$work/docker-logs" "$work/master-keys"

"$work/mt-host" cert -dir "$work/cert" -hosts "mt,ns-new,ns-old,127.0.0.1,localhost"
chmod 0644 "$work/cert/ca.crt" "$work/cert/cert.pem" "$work/cert/key.pem"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image-new.tar" \
	-C "$work/image" usr multitenancy data

docker_import_new() { exec docker import "$work/image-new.tar" "$image_new" >"$work/import-new.log" 2>&1; }
if ! run docker_import_new; then
	cat "$work/import-new.log" >&2
	echo "multitenancy: failed to import v0.16.0 scratch image" >&2
	exit 1
fi

# Resolve v0.15.0 image: prefer local release image tmsoftbrasil/udns-server:0.15.0,
# with a 100% offline reproducible fallback compiled from git tag v0.15.0.
old_ref="tmsoftbrasil/udns-server:0.15.0"
old_arch=$(docker image inspect --format '{{.Architecture}}' "$old_ref" 2>/dev/null || true)
if [ "$old_arch" = "$arch" ]; then
	old_image="$old_ref"
	echo "multitenancy: using local release image $old_image ($old_arch) for v0.15.0 rolling-upgrade peer"
else
	echo "multitenancy: local image $old_ref ($old_arch != $arch) unavailable; building offline fallback from git tag v0.15.0"
	mkdir -p "$work/v015-src" "$work/v015-image/usr/local/bin" "$work/v015-image/data"
	git archive v0.15.0 | tar -xf - -C "$work/v015-src"
	(cd "$work/v015-src" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/v015-image/usr/local/bin/udns-server" ./cmd/udns-server)
	chmod 0755 "$work/v015-image/usr/local/bin/udns-server"
	chmod 0700 "$work/v015-image/data"
	# shellcheck disable=SC2086 # Two or four words.
	COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image-old.tar" \
		-C "$work/v015-image" usr data
	docker_import_old() { exec docker import "$work/image-old.tar" "$image_old_tmp" >"$work/import-old.log" 2>&1; }
	if ! run docker_import_old; then
		cat "$work/import-old.log" >&2
		echo "multitenancy: failed to import v0.15.0 fallback image" >&2
		exit 1
	fi
	old_image="$image_old_tmp"
	built_old_tmp=1
fi

docker network create "$net" >/dev/null

wait_ready() {
	cname=$1
	i=0
	while [ "$i" -lt 160 ]; do
		if docker exec "$cname" /usr/local/bin/udns-server healthcheck >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
		i=$((i + 1))
	done
	docker logs "$cname" 2>&1 | tail -n 40 >&2
	echo "multitenancy: $cname did not become ready" >&2
	return 1
}

export_docker_logs() {
	cname=$1
	label=$2
	docker logs "$cname" >"$work/docker-logs/$label.log" 2>&1
}

export_master_key() {
	cname=$1
	label=$2
	dst="$work/master-keys/$label.key"
	(umask 077 && docker cp "$cname:/data/master.key" "$dst")
	chmod 0600 "$dst"
	if [ ! -s "$dst" ]; then
		echo "multitenancy: exported master.key for $label is empty" >&2
		exit 1
	fi
}

check_container_healthy() {
	cname=$1
	label=$2
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$cname")
	if [ "$state" != "true false" ]; then
		docker logs "$cname" 2>&1 | tail -n 30 >&2
		echo "multitenancy: $label state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$cname" /multitenancy proc-mem -label "$label" -max-mib 256
}

# Generate ephemeral test secrets (never written to repo or logged).
mt_boot_pass="MTBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
mt_perm_pass="MTPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_boot_pass="RollBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_perm_pass="RollPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

# ==============================================================================
# Part 1: Full Multi-tenant Matrix (HTTP API + MCP) on real v0.16.0 container
# ==============================================================================
echo "multitenancy: === Part 1: Full multi-tenant matrix (HTTP API + MCP on v0.16.0) ==="
docker volume create "$name-mt" >/dev/null
docker run -d --pull never --name "$name-mt" --network "$net" --network-alias mt \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mt:/data" -v "$work/cert:/cert:ro" \
	-p 127.0.0.1::2443/tcp \
	-e UDNS_SERVER_NAME=mt.multitenancy.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_DOT_LISTEN= \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$mt_boot_pass" \
	--entrypoint /usr/local/bin/udns-server "$image_new" serve >/dev/null

wait_ready "$name-mt"
mt_https=$(docker port "$name-mt" 2443/tcp | head -n 1)

run "$work/mt-host" matrix \
	-url "https://$mt_https" \
	-ca "$work/cert/ca.crt" \
	-boot-pass "$mt_boot_pass" \
	-perm-pass "$mt_perm_pass"

check_container_healthy "$name-mt" "mt-v0.16.0"
export_docker_logs "$name-mt" "mt"
export_master_key "$name-mt" "mt"

# ==============================================================================
# Part 2: Real P2P Rolling Upgrade v0.15.0 <-> v0.16.0 (D-0034, D-0070)
# ==============================================================================
echo "multitenancy: === Part 2: Real P2P Rolling Upgrade v0.15.0 <-> v0.16.0 (fail-closed) ==="
docker volume create "$name-nsnew" >/dev/null
docker volume create "$name-nsold" >/dev/null

docker run -d --pull never --name "$name-nsnew" --network "$net" --network-alias ns-new \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-nsnew:/data" -v "$work/cert:/cert:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=ns-new.roll.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_DOT_LISTEN= \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=ns-new:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$roll_boot_pass" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	--entrypoint /usr/local/bin/udns-server "$image_new" serve >/dev/null

wait_ready "$name-nsnew"

start_nsold() {
	img=$1
	docker run -d --pull never --name "$name-nsold" --network "$net" --network-alias ns-old \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-nsold:/data" -v "$work/cert:/cert:ro" \
		-v "$work/image/multitenancy:/multitenancy:ro" \
		-p 127.0.0.1::2053/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
		-e UDNS_SERVER_NAME=ns-old.roll.test \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_DOT_LISTEN= \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
		-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e UDNS_SYNC_ADVERTISE=ns-old:2054 \
		-e UDNS_SYNC_PEERS=ns-new:2054 \
		-e UDNS_SYNC_NEW_GROUP=false \
		-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$roll_boot_pass" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		--entrypoint /usr/local/bin/udns-server "$img" serve >/dev/null
}

start_nsold "$old_image"
wait_ready "$name-nsold"

nsnew_https=$(docker port "$name-nsnew" 2443/tcp | head -n 1)
nsnew_dns=$(docker port "$name-nsnew" 2053/udp | head -n 1)
nsnew_met=$(docker port "$name-nsnew" 2055/tcp | head -n 1)
nsold_https=$(docker port "$name-nsold" 2443/tcp | head -n 1)
nsold_dns=$(docker port "$name-nsold" 2053/udp | head -n 1)
nsold_met=$(docker port "$name-nsold" 2055/tcp | head -n 1)

run "$work/mt-host" rolling-before \
	-new-url "https://$nsnew_https" \
	-old-url "https://$nsold_https" \
	-old-dns "$nsold_dns" \
	-new-metrics "http://$nsnew_met" \
	-old-metrics "http://$nsold_met" \
	-ca "$work/cert/ca.crt" \
	-boot-pass "$roll_boot_pass" \
	-perm-pass "$roll_perm_pass" \
	-state "$work/rolling-state.json"

check_container_healthy "$name-nsold" "ns-old-v0.15.0"
export_docker_logs "$name-nsold" "ns-old-v0.15.0"
export_master_key "$name-nsold" "ns-old"

echo "multitenancy: upgrading ns-old in place from v0.15.0 to v0.16.0 on the SAME data volume ($name-nsold)"
docker stop -t 10 "$name-nsold" >/dev/null
exit_code=$(docker inspect --format '{{.State.ExitCode}}' "$name-nsold")
if [ "$exit_code" != "0" ]; then
	docker logs "$name-nsold" 2>&1 | tail -n 30 >&2
	echo "multitenancy: ns-old v0.15.0 exited with code $exit_code (want 0)" >&2
	exit 1
fi
docker rm "$name-nsold" >/dev/null

start_nsold "$image_new"
wait_ready "$name-nsold"

nsold_https_up=$(docker port "$name-nsold" 2443/tcp | head -n 1)
nsold_dns_up=$(docker port "$name-nsold" 2053/udp | head -n 1)
nsold_met_up=$(docker port "$name-nsold" 2055/tcp | head -n 1)

run "$work/mt-host" rolling-after \
	-new-url "https://$nsnew_https" \
	-old-url "https://$nsold_https_up" \
	-new-dns "$nsnew_dns" \
	-old-dns "$nsold_dns_up" \
	-new-metrics "http://$nsnew_met" \
	-old-metrics "http://$nsold_met_up" \
	-ca "$work/cert/ca.crt" \
	-perm-pass "$roll_perm_pass" \
	-state "$work/rolling-state.json"

check_container_healthy "$name-nsnew" "ns-new-v0.16.0"
check_container_healthy "$name-nsold" "ns-old-v0.16.0"
export_docker_logs "$name-nsnew" "ns-new"
export_docker_logs "$name-nsold" "ns-old-v0.16.0"
export_master_key "$name-nsnew" "ns-new"

MT_SECRET_MT_BOOT="$mt_boot_pass" \
	MT_SECRET_MT_PERM="$mt_perm_pass" \
	MT_SECRET_ROLL_BOOT="$roll_boot_pass" \
	MT_SECRET_ROLL_PERM="$roll_perm_pass" \
	MT_SECRET_SYNC="$sync_secret" \
	"$work/mt-host" scan-secrets \
	-dir "$work/docker-logs" \
	-secret-file "master_key_mt=$work/master-keys/mt.key" \
	-secret-file "master_key_nsnew=$work/master-keys/ns-new.key" \
	-secret-file "master_key_nsold=$work/master-keys/ns-old.key"

echo "multitenancy: passed"
