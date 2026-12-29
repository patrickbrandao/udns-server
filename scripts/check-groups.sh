#!/bin/sh
# Step [groups] of `make check-full` (specs/021, D-0069; task 115):
# proves all Phase F18 (Reusable Record Groups) acceptance criteria end-to-end against a real
# 3-node synchronized P2P cluster of udns-server containers (1 CPU / 256 MB each, read-only,
# non-root) and pinned Debian Trixie independent DNSSEC validators (BIND delv + NLnet Labs unbound):
#   1. Group `std-site-01` (www A, @ MX relative, blog CNAME absolute, @ TXT with {{zone}},
#      _dmarc TXT with {{zone}}, literal \{{zone}}, and {{zone_fqdn}}) attached to 200 zones
#      (20 DNSSEC-signed across NSEC3 & NSEC + 180 unsigned) across 3 P2P nodes;
#   2. Single-batch edit of `www A` (198.51.100.10 -> 198.51.100.20) on ns1 propagates to all
#      200 zones across all 3 P2P nodes with SOA serial advancement and independent delv + unbound
#      DNSSEC validation using real DS trust anchors;
#   3. Precedence (zone > g1 > g2 > template), explicit override & restore, reordering [g1, g2] ->
#      [g2, g1], merge:true summation + deduplication, and override_groups:true replacement;
#   4. Cross-zone CNAME conflict (tenant-b explicit promo A vs shared group promo CNAME) warns
#      only on tenant-b without blocking group edits and without leaking tenant-b to tenant-a
#      in GET /record-groups/{group}/zones or dry_run (D-0067), plus 409 group_in_use protection;
#   5. Detach with materialize:true on a DNSSEC-signed zone causes 0 failed/NXDOMAIN DNS probes
#      across the entire detach window, materializes all 5 RRsets, isolates the detached zone from
#      subsequent group edits (198.51.100.30), and passes independent delv + unbound validation;
#   6. cgroup memory.peak <= 256 MiB on all 3 P2P nodes and 0 leaked secrets in all container logs.
#
# Usage: scripts/check-groups.sh <output dir>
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
	echo "groups: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/groups.XXXXXX")
id=${work##*/groups.}
name=udns-server-groups-$id
net=$name-net
image=udns-server-groups:$id
val_image=udns-server-groups-val:$id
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
	[ "$left" -eq 0 ] || echo "groups: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/cert" "$work/out" "$work/docker-logs" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/groups" ./test/groups
go build -o "$work/groups-host" ./test/groups
chmod 0755 "$work" "$work/image/udns-server" "$work/image/groups" "$work/groups-host"
chmod 0777 "$work/out"
chmod 0700 "$work/image/data" "$work/docker-logs" "$work/master-keys"

"$work/groups-host" cert -dir "$work/cert" -hosts "ns1,ns2,ns3,127.0.0.1,localhost"
chmod 0644 "$work/cert/cert.pem" "$work/cert/key.pem"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server groups data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "groups: failed to import scratch image" >&2
	exit 1
fi

echo "groups: building pinned Debian Trixie validator image (delv + unbound)"
docker_build_val() { exec docker build --progress plain --load -t "$val_image" - <test/groups/Dockerfile >"$work/val-build.log" 2>&1; }
if ! run docker_build_val; then
	cat "$work/val-build.log" >&2
	echo "groups: failed to build test/groups/Dockerfile" >&2
	exit 1
fi

docker network create "$net" >/dev/null

wait_ready() {
	cname=$1
	i=0
	while [ "$i" -lt 200 ]; do
		if docker exec "$cname" /udns-server healthcheck >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
		i=$((i + 1))
	done
	docker logs "$cname" 2>&1 | tail -n 40 >&2
	echo "groups: $cname did not become ready" >&2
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
		echo "groups: exported master.key for $label is empty" >&2
		exit 1
	fi
}

# ==============================================================================
# Start 3-node synchronized P2P cluster (1 CPU / 256 MB each, read-only, non-root)
# ==============================================================================
boot_pass="GroupsBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
perm_pass="GroupsPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

start_node() {
	idx=$1
	node="ns$idx"
	new_group="false"
	peers="ns1:2054"
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	fi
	docker volume create "$name-$node" >/dev/null
	docker run -d --pull never --name "$name-$node" --network "$net" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" \
		-e "UDNS_SERVER_NAME=$node.groups.test" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
		-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e "UDNS_SYNC_ADVERTISE=$node:2054" \
		-e "UDNS_SYNC_PEERS=$peers" \
		-e "UDNS_SYNC_NEW_GROUP=$new_group" \
		-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$boot_pass" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve >/dev/null
}

echo "groups: starting 3-node P2P cluster (ns1, ns2, ns3)"
start_node 1
wait_ready "$name-ns1"
start_node 2
start_node 3
wait_ready "$name-ns2"
wait_ready "$name-ns3"

# Start independent validator & test driver container (BIND delv + NLnet Labs unbound).
docker run -d --pull never --name "$name-val" --network "$net" --ipc none \
	--user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/image/groups:/groups:ro" -v "$work/out:/out" \
	"$val_image" sleep 900 >/dev/null

nodes="ns1:2053,ns2:2053,ns3:2053"

echo "groups: === Scenario A: std-site-01 attached to 200 zones (20 DNSSEC) across 3 P2P nodes ==="
run docker exec "$name-val" /groups setup-scale \
	-url https://ns1:2443 -nodes "$nodes" \
	-boot-pass "$boot_pass" -perm-pass "$perm_pass" \
	-zones 200 -signed 20 \
	-anchors /out/anchors.json -serials /out/serials.json

run docker exec "$name-val" /groups validate-dnssec \
	-nodes "$nodes" -anchors /out/anchors.json -want-www 198.51.100.10

echo "groups: === Scenario A2: single-batch www A edit propagation to all 200 zones + DNSSEC re-signing ==="
run docker exec "$name-val" /groups propagate-edit \
	-url https://ns1:2443 -nodes "$nodes" \
	-perm-pass "$perm_pass" -zones 200 -signed 20 \
	-serials /out/serials.json -new-ip 198.51.100.20

run docker exec "$name-val" /groups validate-dnssec \
	-nodes "$nodes" -anchors /out/anchors.json -want-www 198.51.100.20

echo "groups: === Scenario B: Precedence, merge:true dedup, override_groups:true, reordering ==="
run docker exec "$name-val" /groups precedence \
	-url https://ns1:2443 -nodes "$nodes" -perm-pass "$perm_pass" -zones 200

echo "groups: === Scenario C: Cross-zone CNAME conflict without blocking or tenant leak (D-0067) ==="
run docker exec "$name-val" /groups cname-isolation \
	-url https://ns1:2443 -nodes "$nodes" -perm-pass "$perm_pass"

echo "groups: === Scenario D: Detach with materialize:true (zero downtime) + post-detach DNSSEC ==="
run docker exec "$name-val" /groups detach-materialize \
	-url https://ns1:2443 -nodes "$nodes" -perm-pass "$perm_pass" -zones 200 -signed 20

run docker exec "$name-val" /groups validate-dnssec \
	-nodes "$nodes" -anchors /out/anchors.json \
	-want-www 198.51.100.30 -detached z001.groups.test -detached-www 198.51.100.20

# Verify container health, 0 OOM, cgroup memory.peak <= 256 MiB, and 0 leaked secrets.
for node in ns1 ns2 ns3; do
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-$node")
	if [ "$state" != "true false" ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "groups: $node state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$name-$node" /groups proc-mem -label "$node" -max-mib 256
	export_docker_logs "$name-$node" "$node"
	export_master_key "$name-$node" "$node"
done

UDNS_ADMIN_PASSWORD="$boot_pass" \
	UDNS_SYNC_GROUP_SECRET="$sync_secret" \
	GROUPS_SECRET_BOOT="$boot_pass" \
	GROUPS_SECRET_PERM="$perm_pass" \
	GROUPS_SECRET_SYNC="$sync_secret" \
	"$work/groups-host" scan-secrets \
	-dir "$work/docker-logs" \
	-secret-file "master_key_ns1=$work/master-keys/ns1.key" \
	-secret-file "master_key_ns2=$work/master-keys/ns2.key" \
	-secret-file "master_key_ns3=$work/master-keys/ns3.key"

echo "groups: passed"
