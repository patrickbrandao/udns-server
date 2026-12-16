#!/bin/sh
# Step [load] of `make check-full` (specs/000 RNF-01..03, specs/003, specs/009 RNF-01; task 131):
# runs the real udns-server binary in CPU- and memory-limited Docker containers with DNSSEC-signed
# zones and measures:
#   1. 500 signed zones / 50,000 signed records in 1 CPU / 1 GB:
#      - 10,000+ DNS queries/s (DO=1), 99% server processing <= 5 ms
#      - 10,000+ DNS queries/s (DO=1) + concurrent API reads (<= 100 ms), writes (<= 300 ms) and logins
#   2. 500 signed zones / 50,000 signed records in 1 CPU / 256 MB (specs/003):
#      - 10,000+ DNS queries/s (DO=1) + concurrent API reads, writes and logins
#   3. 1 single signed zone with 49,000 sets (DNSSEC) in 1 CPU / 256 MB (task 124):
#      - DNS queries (DO=1) + concurrent API reads, writes and logins
#
# Records machine characteristics and compares against an in-run machine reference measured during
# each scenario so external slowness does not cause false positives while a 2x regression fails.
#
# Usage: scripts/check-load.sh <output dir>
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
	echo "load: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/load.XXXXXX")
id=${work##*/load.}
name=udns-server-load-$id
image=udns-server-load:$id
child=

clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	for c in "$name-driver" "$name-server" "$name-seed"; do
		if [ -n "$(docker ps -aq --filter "name=^$c\$")" ]; then
			docker rm -f -v "$c" >/dev/null 2>&1 || left=1
		fi
	done
	for v in "$name-500-1g" "$name-500-256m" "$name-49k-256m"; do
		if [ -n "$(docker volume ls -q --filter "name=^$v\$")" ]; then
			docker volume rm "$v" >/dev/null 2>&1 || left=1
		fi
	done
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "load: could not remove all Docker resources for $name" >&2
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

# Print machine and Docker environment for the record (specs/000, task 131).
host_os=$(uname -srm)
host_cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || awk -F: '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null || echo "unknown")
docker_info=$(docker info --format '{{.OSType}}/{{.Architecture}} CPUs={{.NCPU}} Mem={{.MemTotal}}')
go_ver=$(go version)
echo "load: machine: host='$host_os' cpu='$host_cpu' docker='$docker_info' go='$go_ver' utc='$(date -u +%Y-%m-%dT%H:%M:%SZ)'"

arch=$(docker version --format '{{.Server.Arch}}')
mkdir -p "$work/image/data"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/load" ./test/load
chmod 0755 "$work" "$work/image/udns-server" "$work/image/load"
chmod 0700 "$work/image/data"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server load data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "load: failed to import scratch image" >&2
	exit 1
fi

admin_pass="load-bench-secret-pass-2026"
login_pass="load-client-secret-pass-2026"

# seed_volume <volume> <mode>
seed_volume() {
	vol=$1
	mode=$2
	docker volume create "$vol" >/dev/null
	run docker run --rm --pull never --name "$name-seed" --network none --ipc none \
		--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
		--memory 1g --memory-swap 1g --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$vol:/data" "$image" /load seed -dir /data -mode "$mode" \
		-admin-pass "$admin_pass" -login-pass "$login_pass"
}

# start_server <volume> <memory limit, e.g. 1g or 256m>
start_server() {
	vol=$1
	mem=$2
	docker run -d --pull never --name "$name-server" --network none --ipc none \
		--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory "$mem" --memory-swap "$mem" --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$vol:/data" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=127.0.0.1:2053 \
		-e UDNS_HTTP_LISTEN=127.0.0.1:2080 \
		-e UDNS_HTTPS_LISTEN= \
		-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
		-e UDNS_SYNC_LISTEN= \
		-e UDNS_SYNC_NEW_GROUP=true \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve >/dev/null
}

# stop_and_check_server <label>
stop_and_check_server() {
	label=$1
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-server")
	docker exec "$name-server" /load proc-mem -label "$label" || true
	if [ "$state" != "true false" ]; then
		docker logs "$name-server" 2>&1 | tail -n 30 >&2
		echo "load [$label]: server state is '$state' (want 'true false')" >&2
		return 1
	fi
	docker rm -f "$name-server" >/dev/null
}

# run_driver <args...>
run_driver() {
	run docker run --rm --pull never --name "$name-driver" --network "container:$name-server" --ipc none \
		--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
		--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
		"$image" /load run "$@"
}

# --- Scenario 1: 500 signed zones / 50,000 signed records in 1 CPU / 1 GB (specs/000 RNF-02, RNF-03) ---
seed_volume "$name-500-1g" zones500
start_server "$name-500-1g" 1g
run_driver -name zones500-1g-dns -mode zones500 -profile 1g -with-api=false \
	-qps 10800 -min-qps 10000 -workers 24 -duration 10s -warmup 2s \
	-max-dns-ratio 0.38
run_driver -name zones500-1g-mixed -mode zones500 -profile 1g -with-api=true \
	-admin-pass "$admin_pass" -login-pass "$login_pass" \
	-qps 10800 -min-qps 10000 -workers 24 -duration 10s -warmup 2s \
	-max-dns-ratio 0.38 -max-read-ratio 65 -max-write-ratio 175
stop_and_check_server zones500-1g

# --- Scenario 2: 500 signed zones / 50,000 signed records in 1 CPU / 256 MB (specs/003) ---
seed_volume "$name-500-256m" zones500
start_server "$name-500-256m" 256m
run_driver -name zones500-256m-mixed -mode zones500 -profile 256m -with-api=true \
	-admin-pass "$admin_pass" -login-pass "$login_pass" \
	-qps 10800 -min-qps 10000 -workers 24 -duration 10s -warmup 2s \
	-max-dns-ratio 0.40 -max-read-ratio 70 -max-write-ratio 185
stop_and_check_server zones500-256m

# --- Scenario 3: 1 signed zone with 49,000 sets (DNSSEC) in 1 CPU / 256 MB (task 124) ---
seed_volume "$name-49k-256m" zone49k
start_server "$name-49k-256m" 256m
run_driver -name zone49k-256m-mixed -mode zone49k -profile 256m -with-api=true \
	-admin-pass "$admin_pass" -login-pass "$login_pass" \
	-qps 10800 -min-qps 10000 -workers 24 -duration 10s -warmup 2s \
	-max-dns-ratio 0.38 -max-read-ratio 85 -max-write-ratio 700
stop_and_check_server zone49k-256m

echo "load: passed"
