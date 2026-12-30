#!/bin/sh
# Step [generate] of `make check-full` (specs/023, D-0072; task 140):
# proves all Phase F21 (Dynamic $GENERATE & On-the-fly RFC 4470 DNSSEC) acceptance criteria
# end-to-end against real read-only, non-root udns-server Docker containers (1 CPU / 256 MB each)
# and pinned Debian Trixie independent BIND 9.20 (`named-checkzone`, `dnssec-verify`, `delv`) +
# NLnet Labs `unbound` (1.26.2):
#   1. Real BIND 9 `named-checkzone -D` parity across ${offset,width,base} (d, o, x, X, n, N),
#      positive/negative offsets, step, $$ literal escapes, and optional TTL/class on ns1+ns2;
#   2. Bidirectional linked_pair (1 rule, 0 materialized RRsets) + explicit PTR override zero-dup
#      + suppress_paired_override NXDOMAIN + auto-restore + sync_ptr:true + rrtype coexistence;
#   3. IPv6 /64 CIDR linked in O(1) (2001:db8:abcd:1::/64) <= 256 MiB RAM + RNF-01 benchmark
#      (>= 10,000 QPS, >= 99% <= 5 ms) for both unsigned and warm-LRU DNSSEC DO=1;
#   4. Independent RFC 4470 DNSSEC validation with unbound (AD=1) AND delv (+vtrace) on ns1+ns2:
#      IPv4/IPv6 /64 $GENERATE positives, explicit overrides, wildcards (*), RFC 8020 ENT (incl.
#      IPv6 intermediate nibbles), NODATA, NXDOMAIN, Auto-PTR + DNSSEC, Ed25519 (alg 15),
#      CSK rollover (13->13 validating both old & new DS), and Algorithm Rollover (13->15 Step 1);
#   5. Water-torture load test against dedicated rate-limited server (dynamic_sign_rate=200,
#      dynamic_sign_rate_per_net=20): udns_dnssec_dynamic_limited_total fires (SERVFAIL + EDE Other)
#      while pre-signed and LRU-cached answers stay 100% NOERROR + RRSIG;
#   6. BIND import/export (dynamic + expand <= 4096), outbound AXFR expand_in_xfr (unsigned &
#      DNSSEC-signed omitting overrides + BIND dnssec-verify), real v0.17.0 (v3) <-> v0.18.0 (v4)
#      P2P rolling upgrade (anti-HOL + volume upgrade convergence), cgroup memory.peak <= 256 MiB,
#      and mandatory zero-leak log scan across all containers and logs.
#
# Usage: scripts/check-generate.sh <output dir>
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
	echo "generate: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/generate.XXXXXX")
id=${work##*/generate.}
name=udns-server-gen-$id
net=$name-net
image=udns-server-gen:$id
val_image=udns-server-gen-val:$id
image_old_tmp=udns-server-gen-v017:$id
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
	for img in "$image" "$val_image"; do
		if [ -n "$(docker image ls -q "$img")" ]; then
			docker image rm "$img" >/dev/null 2>&1 || left=1
		fi
	done
	if [ "$built_old_tmp" -eq 1 ] && [ -n "$(docker image ls -q "$image_old_tmp")" ]; then
		docker image rm "$image_old_tmp" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "generate: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/usr/local/bin" "$work/image/data" "$work/pki" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/usr/local/bin/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/generate" ./test/generate
go build -o "$work/gen-host" ./test/generate
chmod 0755 "$work" "$work/image/usr/local/bin/udns-server" "$work/image/generate" "$work/gen-host"
chmod 0700 "$work/image/data" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

"$work/gen-host" cert -dir "$work/pki" -hosts "ns1,ns2,wt,roll-new,roll-old,localhost,127.0.0.1"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" usr generate data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "generate: failed to import scratch image" >&2
	exit 1
fi

echo "generate: building pinned Debian Trixie BIND/Unbound validator image (named-checkzone + dnssec-verify + delv + unbound)"
docker_build_val() { exec docker build --progress plain --load -t "$val_image" - <test/generate/Dockerfile >"$work/val-build.log" 2>&1; }
if ! run docker_build_val; then
	cat "$work/val-build.log" >&2
	echo "generate: failed to build test/generate/Dockerfile" >&2
	exit 1
fi

# Resolve v0.17.0 image for real P2P v3 <-> v4 rolling upgrade: prefer local release image
# tmsoftbrasil/udns-server:0.17.0, with a 100% offline reproducible fallback from git tag v0.17.0.
old_ref="tmsoftbrasil/udns-server:0.17.0"
old_arch=$(docker image inspect --format '{{.Architecture}}' "$old_ref" 2>/dev/null || true)
if [ "$old_arch" = "$arch" ]; then
	old_image="$old_ref"
	echo "generate: using local release image $old_image ($old_arch) for v0.17.0 (v3) rolling-upgrade peer"
else
	echo "generate: local image $old_ref ($old_arch != $arch) unavailable; building offline fallback from git tag v0.17.0"
	mkdir -p "$work/v017-src" "$work/v017-image/usr/local/bin" "$work/v017-image/data"
	git archive v0.17.0 | tar -xf - -C "$work/v017-src"
	(cd "$work/v017-src" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/v017-image/usr/local/bin/udns-server" ./cmd/udns-server)
	chmod 0755 "$work/v017-image/usr/local/bin/udns-server"
	chmod 0700 "$work/v017-image/data"
	# shellcheck disable=SC2086 # Two or four words.
	COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image-old.tar" \
		-C "$work/v017-image" usr data
	docker_import_old() { exec docker import "$work/image-old.tar" "$image_old_tmp" >"$work/import-old.log" 2>&1; }
	if ! run docker_import_old; then
		cat "$work/import-old.log" >&2
		echo "generate: failed to import v0.17.0 fallback image" >&2
		exit 1
	fi
	old_image="$image_old_tmp"
	built_old_tmp=1
fi

docker network create "$net" >/dev/null
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")

for v in ns1 ns2 wt rollnew rollold val-out val-logs; do
	docker volume create "$name-$v" >/dev/null
done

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
	echo "generate: $cname did not become ready" >&2
	return 1
}

export_master_key() {
	cname=$1
	label=$2
	dst="$work/master-keys/$label.key"
	(umask 077 && docker cp "$cname:/data/master.key" "$dst")
	chmod 0600 "$dst"
	if [ ! -s "$dst" ]; then
		echo "generate: exported master.key for $label is empty" >&2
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

check_container_healthy() {
	cname=$1
	label=$2
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$cname")
	if [ "$state" != "true false" ]; then
		docker logs "$cname" 2>&1 | tail -n 30 >&2
		echo "generate: $label state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$cname" /generate proc-mem -label "$label" -max-mib 256
}

# Generate ephemeral runtime passwords & group secrets (never versioned or logged).
boot_pass="GenBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
perm_pass="GenPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
wt_boot_pass="WtBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
wt_perm_pass="WtPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_boot_pass="RollGenBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_perm_pass="RollGenPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
roll_sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

# ==============================================================================
# Start 2-node synchronized P2P cluster (ns1, ns2 — 1 CPU / 256 MB each)
# ==============================================================================
echo "generate: starting 2-node P2P cluster (ns1, ns2)"
docker run -d --pull never --name "$name-ns1" --network "$net" --network-alias ns1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns1:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=ns1.generate.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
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
	-e UDNS_TRANSFER_MAX_XFR_EXPAND=4096 \
	"$image" /usr/local/bin/udns-server serve >/dev/null

wait_ready "$name-ns1"

docker run -d --pull never --name "$name-ns2" --network "$net" --network-alias ns2 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns2:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=ns2.generate.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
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
	-e UDNS_TRANSFER_MAX_XFR_EXPAND=4096 \
	"$image" /usr/local/bin/udns-server serve >/dev/null

wait_ready "$name-ns2"

# Start pinned BIND/Unbound validator container (65534:65534, read-only, managed volumes).
docker run -d --pull never --name "$name-val" --network "$net" --ipc none \
	--user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/image/generate:/generate:ro" \
	-v "$work/pki:/pki:ro" \
	-v "$name-val-out:/out" \
	-v "$name-val-logs:/logs-export" \
	"$val_image" sleep 900 >/dev/null

# ==============================================================================
# Scenarios 1, 2, 3a (BIND parity, linked_pair + overrides + sync_ptr, IPv6 /64 setup)
# ==============================================================================
run docker exec "$name-val" /generate run-main \
	-ns1-url https://ns1:2443 \
	-ns2-url https://ns2:2443 \
	-ns1-dns ns1:2053 \
	-ns2-dns ns2:2053 \
	-ca /pki/ca.crt \
	-boot-pass "$boot_pass" \
	-perm-pass "$perm_pass" \
	-state-out /out/state.json

# ==============================================================================
# Scenario 3b: IPv6 /64 O(1) RNF-01 benchmark (>= 10,000 QPS, >= 99% <= 5 ms)
# Runs in a dedicated driver container sharing ns1's loopback namespace so client
# load generation never consumes ns1's 1 CPU / 256 MB cgroup quota.
# ==============================================================================
run docker run --rm --pull never --name "$name-bench-u" --network "container:$name-ns1" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	"$image" /generate bench-v6 -dns 127.0.0.1:2053 -metrics http://127.0.0.1:2055 \
	-target-qps 11500 -min-qps 10000 -workers 24 -warmup 2s -duration 6s

# Sign IPv6 /64 zones and benchmark warm-LRU DNSSEC DO=1 >= 10,000 QPS as well!
run docker exec "$name-val" /generate sign-v6 \
	-ns1-url https://ns1:2443 \
	-ns2-url https://ns2:2443 \
	-ns1-dns ns1:2053 \
	-ns2-dns ns2:2053 \
	-ca /pki/ca.crt \
	-state /out/state.json

run docker run --rm --pull never --name "$name-bench-s" --network "container:$name-ns1" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	"$image" /generate bench-v6 -dns 127.0.0.1:2053 -metrics http://127.0.0.1:2055 \
	-signed -target-qps 11500 -min-qps 10000 -workers 24 -warmup 2s -duration 6s

# Enable timed query-log & debug switches AFTER the 10k QPS benchmark so Scenarios 4 & 6
# exercise file logging for the mandatory zero-leak scan!
for node in ns1 ns2; do
	docker exec "$name-$node" /usr/local/bin/udns-server query-log on --hours 1 --json >/dev/null
	docker exec "$name-$node" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null
done

# ==============================================================================
# Scenarios 4 & 6a: RFC 4470 DNSSEC validation (unbound + delv, CSK + Alg Rollover,
# Auto-PTR + DNSSEC, IPv6 /64) + BIND Import/Export + expand_in_xfr AXFR + dnssec-verify
# ==============================================================================
run docker exec "$name-val" /generate run-dnssec-xfr \
	-ns1-url https://ns1:2443 \
	-ns2-url https://ns2:2443 \
	-ns1-dns ns1:2053 \
	-ns2-dns ns2:2053 \
	-ca /pki/ca.crt \
	-state /out/state.json \
	-log-dir /logs-export \
	-subnet "$subnet"

# ==============================================================================
# Scenario 5: Water-torture load test against dedicated rate-limited server (wt)
# ==============================================================================
echo "generate: starting water-torture target container (wt: dynamic_sign_rate=200, per_net=20)"
docker run -d --pull never --name "$name-wt" --network "$net" --network-alias wt \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-wt:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=wt.generate.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$wt_boot_pass" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	-e UDNS_DNSSEC_DYNAMIC_SIGN_RATE=200 \
	-e UDNS_DNSSEC_DYNAMIC_SIGN_RATE_PER_NET=20 \
	-e UDNS_DNSSEC_DYNAMIC_CACHE_SIZE=4096 \
	"$image" /usr/local/bin/udns-server serve >/dev/null

wait_ready "$name-wt"
docker exec "$name-wt" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null

run docker exec "$name-val" /generate run-water-torture \
	-url https://wt:2443 \
	-dns wt:2053 \
	-metrics http://wt:2055 \
	-ca /pki/ca.crt \
	-boot-pass "$wt_boot_pass" \
	-perm-pass "$wt_perm_pass" \
	-log-dir /logs-export

# ==============================================================================
# Scenario 6b/6c: Real P2P Rolling Upgrade v0.17.0 (v3) <-> v0.18.0 (v4)
# ==============================================================================
echo "generate: starting real P2P rolling-upgrade pair (roll-new=v0.18.0 v4, roll-old=v0.17.0 v3)"
docker run -d --pull never --name "$name-rollnew" --network "$net" --network-alias roll-new \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-rollnew:/data" -v "$work/pki:/pki:ro" \
	-e UDNS_SERVER_NAME=roll-new.generate.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=roll-new:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$roll_sync_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$roll_boot_pass" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /usr/local/bin/udns-server serve >/dev/null

wait_ready "$name-rollnew"

start_rollold() {
	img=$1
	docker run -d --pull never --name "$name-rollold" --network "$net" --network-alias roll-old \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-rollold:/data" -v "$work/pki:/pki:ro" \
		-v "$work/image/generate:/generate:ro" \
		-e UDNS_SERVER_NAME=roll-old.generate.test \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
		-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
		-e UDNS_LOG_SERVICE=stdout,file \
		-e UDNS_LOG_FILE_DIR=/data/logs \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e UDNS_SYNC_ADVERTISE=roll-old:2054 \
		-e UDNS_SYNC_PEERS=roll-new:2054 \
		-e UDNS_SYNC_NEW_GROUP=false \
		-e "UDNS_SYNC_GROUP_SECRET=$roll_sync_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$roll_boot_pass" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		--entrypoint /usr/local/bin/udns-server "$img" serve >/dev/null
}

start_rollold "$old_image"
wait_ready "$name-rollold"

run docker exec "$name-val" /generate rolling-before \
	-new-url https://roll-new:2443 \
	-old-url https://roll-old:2443 \
	-new-dns roll-new:2053 \
	-old-dns roll-old:2053 \
	-new-metrics http://roll-new:2055 \
	-old-metrics http://roll-old:2055 \
	-ca /pki/ca.crt \
	-boot-pass "$roll_boot_pass" \
	-perm-pass "$roll_perm_pass" \
	-state /out/roll-state.json

check_container_healthy "$name-rollold" "roll-old-v0.17.0"
collect_node_logs "$name-rollold" "roll-old-v0.17.0"
export_master_key "$name-rollold" "roll-old"

echo "generate: upgrading roll-old in place from v0.17.0 to v0.18.0 on the SAME data volume ($name-rollold)"
docker stop -t 10 "$name-rollold" >/dev/null
stop_rc=$(docker inspect --format '{{.State.ExitCode}}' "$name-rollold")
if [ "$stop_rc" != "0" ]; then
	docker logs "$name-rollold" 2>&1 | tail -n 30 >&2
	echo "generate: roll-old v0.17.0 exited with code $stop_rc on stop (want 0)" >&2
	exit 1
fi
docker rm "$name-rollold" >/dev/null

start_rollold "$image"
wait_ready "$name-rollold"

run docker exec "$name-val" /generate rolling-after \
	-new-url https://roll-new:2443 \
	-old-url https://roll-old:2443 \
	-new-dns roll-new:2053 \
	-old-dns roll-old:2053 \
	-new-metrics http://roll-new:2055 \
	-old-metrics http://roll-old:2055 \
	-ca /pki/ca.crt \
	-state /out/roll-state.json \
	-log-dir /logs-export

# ==============================================================================
# Container health, cgroup memory.peak <= 256 MiB, and mandatory ZERO-LEAK scan
# ==============================================================================
for node in ns1 ns2 wt rollnew rollold; do
	check_container_healthy "$name-$node" "$node"
	collect_node_logs "$name-$node" "$node"
	export_master_key "$name-$node" "$node"
done

(umask 077 && docker cp "$name-val:/out/state.json" "$work/out/state.json" >/dev/null)
(umask 077 && docker cp "$name-val:/out/roll-state.json" "$work/out/roll-state.json" >/dev/null)
(umask 077 && docker cp "$name-val:/logs-export/." "$work/logs-export/" >/dev/null)
chmod 0600 "$work/out/state.json" "$work/out/roll-state.json"
chmod -R u+rwX,go= "$work/logs-export"

GEN_SECRET_BOOT="$boot_pass" \
	GEN_SECRET_PERM="$perm_pass" \
	GEN_SECRET_WT_BOOT="$wt_boot_pass" \
	GEN_SECRET_WT_PERM="$wt_perm_pass" \
	GEN_SECRET_ROLL_BOOT="$roll_boot_pass" \
	GEN_SECRET_ROLL_PERM="$roll_perm_pass" \
	GEN_SECRET_SYNC="$sync_secret" \
	GEN_SECRET_ROLL_SYNC="$roll_sync_secret" \
	"$work/gen-host" scan-secrets \
	-state "$work/out/state.json" \
	-state "$work/out/roll-state.json" \
	-dir "$work/logs-all" \
	-dir "$work/logs-export" \
	-secret-file "initial_server_key=$work/pki/server.key" \
	-secret-file "master_key_ns1=$work/master-keys/ns1.key" \
	-secret-file "master_key_ns2=$work/master-keys/ns2.key" \
	-secret-file "master_key_wt=$work/master-keys/wt.key" \
	-secret-file "master_key_rollnew=$work/master-keys/rollnew.key" \
	-secret-file "master_key_rollold=$work/master-keys/rollold.key"

echo "generate: passed"
