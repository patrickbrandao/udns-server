#!/bin/sh
# Step [navigation] of `make check-full` (specs/024, D-0073; task 149):
# proves all Phase F22 (Advanced Navigation: All-mode listing, configurable pagination,
# lazy Domain Tree /tree*, global RE2 search /search/records <= 150 ms p99, multi-tenant
# isolation & zero-leak) acceptance criteria end-to-end against real read-only, non-root
# udns-server Docker containers (1 CPU / 256 MB each):
#   1. 505 primary zones / 50,000+ records (+ hosted subzone api.z000.example.com, TLDs
#      .com/.net/.org/.in-addr.arpa/.navtest, group std-site-01, named views internal/eu,
#      $GENERATE range + linked_pair with explicit override, disabled zone & records):
#      - GET /api/v1/zones?per_page=all&fields=compact returning all 505 zones in 1 call;
#      - Numbered pagination (25/50/100/250/500/1000/all) across /zones, /rrsets,
#        /record-groups, /record-groups/{group}/rrsets, 400 on page+cursor, cursor compat;
#      - 2nd lightweight container with UDNS_API_MAX_ALL_ITEMS=50 proving truncated=true
#        and real total_count across zones, rrsets, and group rrsets;
#   2. Lazy Domain Tree: /api/v1/tree (0 empty TLDs, hosted subzone nesting, include_disabled),
#      /api/v1/tree/zone/{zone} (>50-sibling cursor pagination, k8s->prod->app lazy expansion,
#      direct vs std-site-01 inherited vs views vs $GENERATE), /api/v1/tree/group/{group};
#   3. Global Search /api/v1/search/records + RNF-02 Benchmark:
#      - auto/exact/substring/wildcard/regex (RE2 + (?-i) + linear ReDoS (a+)+$ + 422
#        invalid_regex with zero input reflection), scope name/value/both, filters
#        type/zone/view/source/include_disabled, groups + $GENERATE zero-dup override;
#      - Benchmark over 505 zones / 50,000+ records in 1 CPU / 256 MB proving p99 <= 150 ms
#        and cgroup memory.peak <= 256 MiB;
#   4. Multi-tenant isolation (Tenant B explicit view @default==none, record_rules, private
#      group hidden, D-0067 linked_zones/merged_from/paired-* generate_rule_id, acme_only 403,
#      zero-oracle 200 total_count:0) + mandatory zero-leak log scan across ALL containers/logs.
#
# Usage: scripts/check-navigation.sh <output dir>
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
	echo "navigation: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/navigation.XXXXXX")
id=${work##*/navigation.}
name=udns-server-nav-$id
net=$name-net
image=udns-server-nav:$id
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
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "navigation: could not remove all Docker resources for $name" >&2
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

host_os=$(uname -srm)
docker_info=$(docker info --format '{{.OSType}}/{{.Architecture}} CPUs={{.NCPU}}')
go_ver=$(go version)
echo "navigation: machine: host='$host_os' docker='$docker_info' go='$go_ver' utc='$(date -u +%Y-%m-%dT%H:%M:%SZ)'"

arch=$(docker version --format '{{.Server.Arch}}')
mkdir -p "$work/image/usr/local/bin" "$work/image/data" "$work/pki" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/usr/local/bin/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/navigation" ./test/navigation
go build -o "$work/nav-host" ./test/navigation
chmod 0755 "$work" "$work/image/usr/local/bin/udns-server" "$work/image/navigation" "$work/nav-host"
chmod 0700 "$work/image/data" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

"$work/nav-host" cert -dir "$work/pki" -hosts "nav-main,nav-cap50,localhost,127.0.0.1"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" usr navigation data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "navigation: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
for v in main cap50; do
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
	echo "navigation: $cname did not become ready" >&2
	return 1
}

export_master_key() {
	cname=$1
	label=$2
	dst="$work/master-keys/$label.key"
	(umask 077 && docker cp "$cname:/data/master.key" "$dst")
	chmod 0600 "$dst"
	if [ ! -s "$dst" ]; then
		echo "navigation: exported master.key for $label is empty" >&2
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
		echo "navigation: $label state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$cname" /navigation proc-mem -label "$label" -max-mib 256
}

# Generate ephemeral runtime passwords (never versioned or logged).
main_boot_pass="NavMainBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
main_perm_pass="NavMainPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
cap50_boot_pass="NavCapBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
cap50_perm_pass="NavCapPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"

# ==============================================================================
# Offline seed named volumes inside hardened ephemeral containers
# ==============================================================================
echo "navigation: seeding main (505 primary zones / 50,000+ records) and cap50 (65 zones) volumes"
run docker run --rm --pull never --name "$name-seed-main" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-main:/data" "$image" /navigation seed -dir /data -mode main

run docker run --rm --pull never --name "$name-seed-cap50" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-cap50:/data" "$image" /navigation seed -dir /data -mode cap50

# ==============================================================================
# Start hardened 1 CPU / 256 MiB containers:
#   - nav-main:  505 zones / 50,000+ records (default api.max_all_items=10000)
#   - nav-cap50: 65 zones with UDNS_API_MAX_ALL_ITEMS=50
# ==============================================================================
echo "navigation: starting nav-main (505 zones / 50k+ records, 1 CPU / 256 MiB) and nav-cap50 (max_all_items=50)"
docker run -d --pull never --name "$name-main" --network "$net" --network-alias nav-main \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-main:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2443/tcp \
	-e UDNS_SERVER_NAME=nav-main.navigation.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$main_boot_pass" \
	"$image" /usr/local/bin/udns-server serve >/dev/null

docker run -d --pull never --name "$name-cap50" --network "$net" --network-alias nav-cap50 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-cap50:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2443/tcp \
	-e UDNS_SERVER_NAME=nav-cap50.navigation.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_API_MAX_ALL_ITEMS=50 \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$cap50_boot_pass" \
	"$image" /usr/local/bin/udns-server serve >/dev/null

wait_ready "$name-main"
wait_ready "$name-cap50"

main_https=$(docker port "$name-main" 2443/tcp | head -n 1)
cap50_https=$(docker port "$name-cap50" 2443/tcp | head -n 1)

# ==============================================================================
# Scenarios 1, 2, 3a (functional) & 3b (RNF-02 benchmark <= 150 ms p99)
# ==============================================================================
run "$work/nav-host" run-core \
	-main-url "https://$main_https" \
	-cap50-url "https://$cap50_https" \
	-ca "$work/pki/ca.crt" \
	-main-boot-pass "$main_boot_pass" \
	-main-perm-pass "$main_perm_pass" \
	-cap50-boot-pass "$cap50_boot_pass" \
	-cap50-perm-pass "$cap50_perm_pass" \
	-state-out "$work/out/state.json"

# Enable timed debug file logging AFTER the RNF-02 benchmark so Scenario 4 multi-tenant
# logins, tokens, and queries exercise full debug logging for the zero-leak log scan!
for node in main cap50; do
	docker exec "$name-$node" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null
done

# ==============================================================================
# Scenario 4: Multi-tenant isolation, views_mode="explicit", record_rules,
# D-0067, acme_only 403, zero-oracle & audit/access export
# ==============================================================================
run "$work/nav-host" run-isolation \
	-main-url "https://$main_https" \
	-cap50-url "https://$cap50_https" \
	-ca "$work/pki/ca.crt" \
	-state "$work/out/state.json" \
	-log-dir "$work/logs-export"

# ==============================================================================
# Container health, cgroup memory.peak <= 256 MiB & mandatory ZERO-LEAK scan
# ==============================================================================
for node in main cap50; do
	check_container_healthy "$name-$node" "$node"
	collect_node_logs "$name-$node" "$node"
	export_master_key "$name-$node" "$node"
done

NAV_SECRET_MAIN_BOOT="$main_boot_pass" \
	NAV_SECRET_MAIN_PERM="$main_perm_pass" \
	NAV_SECRET_CAP50_BOOT="$cap50_boot_pass" \
	NAV_SECRET_CAP50_PERM="$cap50_perm_pass" \
	"$work/nav-host" scan-secrets \
	-state "$work/out/state.json" \
	-dir "$work/logs-all" \
	-dir "$work/logs-export" \
	-secret-file "initial_server_key=$work/pki/server.key" \
	-secret-file "master_key_main=$work/master-keys/main.key" \
	-secret-file "master_key_cap50=$work/master-keys/cap50.key"

echo "navigation: passed"
