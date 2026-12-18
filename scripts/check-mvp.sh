#!/bin/sh
# Step [mvp] of `make check-full` (specs/PLAN.md F5, D-0007, specs/003 RF-05, P-08; task 191):
# proves the Phase F5 MVP exit criteria end-to-end against real udns-server Docker containers:
#   1. Full MVP scale (D-0007, specs/PLAN.md):
#      - 5 real udns-server containers synchronized in full mesh (non-root, read-only, specs/003 limits)
#      - 500 DNSSEC-signed zones / 50,000 records seeded on ns1 and replicated to all 5 nodes
#      - >= 10,000 DNS queries/s (DO=1) per server on all 5 servers with >= 99% server processing <= 5 ms,
#        0 SERVFAIL, 0 errors, 0 missing RRSIG, plus a simultaneous 5-node window with concurrent API
#        reads (p99 <= 100 ms), API writes (p99 <= 300 ms) and 4-peer propagation <= 1 s in >= 99%
#      - Full-scale node crash (docker kill ns5) while DNS + API edits continue on ns1..ns4, followed
#        by restart and exact convergence of all 500 zones and new mutations across all 5 nodes
#   2. Rolling upgrade without lost DNS queries (specs/003:163):
#      - 3 synchronized servers with DNSSEC-signed zone + continuous DNS failover client + periodic edits
#      - Clean SIGTERM stop + restart one server at a time waiting for /readyz == 200 and synchronized
#      - 0 failed/lost DNS queries across the entire rolling window and exact final convergence
#   3. Defensive HTTP security and page-vs-API/MCP separation (P-08 — tasks 122 & 129):
#      - Direct HTTP/HTTPS + real reverse proxy on Docker network
#      - Unusual normalized/encoded /api and /mcp paths: 0 HTML leaks, 0 auth/rate-limit bypasses
#      - 64-conn per-IP limit (excess refused without affecting 2nd IP), >32 KiB session body 413,
#        slow-drip connection closed within ReadHeaderTimeout, and static / + API burst under DNS load
#        within 256 MiB
#      - Forged X-Forwarded-Proto, spoofed/multiple X-Forwarded-For, and plain-HTTP credentials refused
#
# Usage: scripts/check-mvp.sh <output dir>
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
	echo "mvp: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/mvp.XXXXXX")
id=${work##*/mvp.}
name=udns-server-mvp-$id
net=$name-net
image=udns-server-mvp:$id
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
	[ "$left" -eq 0 ] || echo "mvp: could not remove all Docker resources for $name" >&2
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
host_cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || awk -F: '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null || echo "unknown")
docker_info=$(docker info --format '{{.OSType}}/{{.Architecture}} CPUs={{.NCPU}} Mem={{.MemTotal}}')
go_ver=$(go version)
echo "mvp: machine: host='$host_os' cpu='$host_cpu' docker='$docker_info' go='$go_ver' utc='$(date -u +%Y-%m-%dT%H:%M:%SZ)'"

arch=$(docker version --format '{{.Server.Arch}}')
mkdir -p "$work/image/data" "$work/cert" "$work/cfg" "$work/out" "$work/ready" "$work/logs-scale" "$work/logs-ru" "$work/logs-sec"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/mvp" ./test/mvp
go build -o "$work/mvp-host" ./test/mvp
chmod 0755 "$work" "$work/cfg" "$work/image/udns-server" "$work/image/mvp" "$work/mvp-host"
chmod 0777 "$work/out" "$work/ready"
chmod 0700 "$work/image/data"

"$work/mvp-host" cert -dir "$work/cert" -hosts "ns1,ns2,ns3,ns4,ns5,ru1,ru2,ru3,sec-srv,sec-proxy,127.0.0.1,localhost"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server mvp data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "mvp: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null

wait_ready() {
	cname=$1
	i=0
	while [ "$i" -lt 240 ]; do
		if docker exec "$cname" /udns-server healthcheck >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
		i=$((i + 1))
	done
	docker logs "$cname" 2>&1 | tail -n 40 >&2
	echo "mvp: $cname did not become ready" >&2
	return 1
}

check_container_alive() {
	cname=$1
	label=$2
	max_mib=$3
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$cname")
	if [ "$state" != "true false" ]; then
		docker logs "$cname" 2>&1 | tail -n 40 >&2
		echo "mvp [$label]: container $cname state='$state' (want 'true false')" >&2
		return 1
	fi
	if [ -n "$max_mib" ]; then
		docker exec "$cname" /mvp proc-mem -label "$label" -max-mib "$max_mib"
	else
		docker exec "$cname" /mvp proc-mem -label "$label" || true
	fi
}

# ==============================================================================
# SCENARIO 1: Full MVP scale (5 nodes x 500 signed zones x 50k records x 10k QPS)
# ==============================================================================
echo "mvp: === Scenario 1: Full MVP scale (5 nodes x 500 zones x 50,000 records) ==="

scale_pass="MvpScale-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
scale_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
scale_backup_key=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
scale_mem=256m

for idx in 1 2 3 4 5; do
	docker volume create "$name-ns$idx" >/dev/null
done

# Seed ns1 offline with 500 DNSSEC-signed zones and 50,000 records.
run docker run --rm --pull never --name "$name-seed" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 1g --memory-swap 1g --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns1:/data" "$image" /mvp seed -dir /data -zones 500 -hosts 97 -admin-pass "$scale_pass"

start_scale_node() {
	idx=$1
	node="ns$idx"
	new_group="false"
	peers="ns1:2054"
	set -- \
		-e "UDNS_SERVER_NAME=$node.mvp.example" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
		-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e "UDNS_SYNC_ADVERTISE=$node:2054" \
		-e "UDNS_SYNC_GROUP_SECRET=$scale_secret" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
		set -- "$@" -e "UDNS_BACKUP_KEY=$scale_backup_key" -e UDNS_BACKUP_LOCAL_KEEP=7
	fi
	docker run -d --pull never --name "$name-$node" --network "$net" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory "$scale_mem" --memory-swap "$scale_mem" --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" \
		"$@" \
		-e "UDNS_SYNC_PEERS=$peers" \
		-e "UDNS_SYNC_NEW_GROUP=$new_group" \
		"$image" /udns-server serve >/dev/null
}

start_scale_node 1
wait_ready "$name-ns1"
for idx in 2 3 4 5; do
	start_scale_node "$idx"
done

cat >"$work/cfg/scale.json" <<EOF
{
  "nodes": [
    {"name":"ns1","dns_addr":"ns1:2053","https_url":"https://ns1:2443","metrics_url":"http://ns1:2055"},
    {"name":"ns2","dns_addr":"ns2:2053","https_url":"https://ns2:2443","metrics_url":"http://ns2:2055"},
    {"name":"ns3","dns_addr":"ns3:2053","https_url":"https://ns3:2443","metrics_url":"http://ns3:2055"},
    {"name":"ns4","dns_addr":"ns4:2053","https_url":"https://ns4:2443","metrics_url":"http://ns4:2055"},
    {"name":"ns5","dns_addr":"ns5:2053","https_url":"https://ns5:2443","metrics_url":"http://ns5:2055"}
  ],
  "admin_user": "admin",
  "admin_pass": "$scale_pass",
  "expected_zones": 500,
  "hosts_per_zone": 97,
  "per_node_target_qps": 11000,
  "min_node_qps": 10000,
  "per_node_seconds": 8,
  "simul_seconds": 12,
  "simul_target_qps": 2500,
  "workers": 24,
  "prop_edits": 20
}
EOF
chmod 0644 "$work/cfg/scale.json"

# 1a-1c: Verify 5-node sync + per-node >=10k QPS + simultaneous 5-node load + API + 4-peer propagation <= 1s in 99%.
run docker run --rm --pull never --name "$name-scale-driver" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" -v "$work/out:/out" \
	"$image" /mvp scale-bench -config /cfg/scale.json -canaries-out /out/scale-canaries.json

# 1c-backup: Encrypted backup creation & verification on ns1 DURING >= 10,000 QPS DO=1 DNS load (specs/015:61).
echo "mvp: === Scenario 1c-backup: Encrypted backup on ns1 under >= 10,000 QPS (500 zones / 50k records, 1 CPU / 256 MB) ==="
docker run -d --pull never --name "$name-backup-load" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" -v "$work/ready:/ready" \
	"$image" /mvp backup-load -config /cfg/scale.json -node ns1 \
	-ready-file /ready/backup-load -done-file /ready/backup-done -min-duration 6s -max-duration 90s >/dev/null

i=0
while [ "$i" -lt 120 ]; do
	if [ -f "$work/ready/backup-load" ]; then
		break
	fi
	state=$(docker inspect --format '{{.State.Running}}' "$name-backup-load" 2>/dev/null || echo false)
	if [ "$state" != "true" ]; then
		docker logs "$name-backup-load" >&2 || true
		echo "mvp [scale-backup]: backup-load exited before becoming ready" >&2
		exit 1
	fi
	sleep 0.1
	i=$((i + 1))
done
if [ ! -f "$work/ready/backup-load" ]; then
	docker logs "$name-backup-load" >&2 || true
	echo "mvp [scale-backup]: timed out waiting for backup-load ready marker" >&2
	exit 1
fi

bkp_t0=$(date +%s)
bkp_rc=0
docker exec "$name-ns1" /udns-server backup create --json >"$work/out/backup-create.json" || bkp_rc=$?
bkp_t1=$(date +%s)
printf 'done\n' >"$work/ready/backup-done"

bkp_load_rc=$(docker wait "$name-backup-load")
docker logs "$name-backup-load"
docker rm -f -v "$name-backup-load" >/dev/null

if [ "$bkp_rc" -ne 0 ]; then
	cat "$work/out/backup-create.json" >&2 || true
	echo "mvp [scale-backup]: udns-server backup create failed (rc=$bkp_rc)" >&2
	exit 1
fi
if [ "$bkp_load_rc" -ne 0 ]; then
	echo "mvp [scale-backup]: DNS load SLA violated during concurrent backup (rc=$bkp_load_rc)" >&2
	exit 1
fi

bkp_info=$("$work/mvp-host" check-backup -kind create -file "$work/out/backup-create.json")
bkp_path=${bkp_info%% *}
bkp_bytes=${bkp_info#* }
echo "mvp [scale-backup create]: created $bkp_path (${bkp_bytes} bytes) in $((bkp_t1 - bkp_t0))s during >= 10,000 QPS DNS load"

docker exec "$name-ns1" /udns-server backup verify --json "$bkp_path" >"$work/out/backup-verify.json"
"$work/mvp-host" check-backup -kind verify -file "$work/out/backup-verify.json" -min-zones 500 -min-rrsets 49500
check_container_alive "$name-ns1" "scale-backup-ns1" 256

# 1d: Crash 1 of 5 nodes (ns5), keep serving DNS + committing API mutations on ns1..ns4, restart ns5 and prove convergence.
docker kill "$name-ns5" >/dev/null
run docker run --rm --pull never --name "$name-scale-outage" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" -v "$work/out:/out" \
	"$image" /mvp scale-outage -config /cfg/scale.json -down ns5 -out-edits /out/outage-edits.json

docker start "$name-ns5" >/dev/null
run docker run --rm --pull never --name "$name-scale-conv" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" -v "$work/out:/out:ro" \
	"$image" /mvp scale-converge -config /cfg/scale.json -edits /out/outage-edits.json

for idx in 1 2 3 4 5; do
	check_container_alive "$name-ns$idx" "scale-ns$idx" 256
	docker logs "$name-ns$idx" >"$work/logs-scale/ns$idx.log" 2>&1
done
cp "$work/out/backup-create.json" "$work/logs-scale/backup-create.json"
cp "$work/out/backup-verify.json" "$work/logs-scale/backup-verify.json"
cat >"$work/out/scale-secrets.json" <<EOF
{
  "scale_admin_pass": "$scale_pass",
  "scale_group_secret": "$scale_secret",
  "scale_backup_key": "$scale_backup_key"
}
EOF
chmod 0644 "$work/out/scale-secrets.json" "$work/out/scale-canaries.json"
run docker run --rm --pull never --name "$name-scale-scan" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/logs-scale:/logs:ro" -v "$name-ns1:/data:ro" -v "$work/out:/out:ro" \
	"$image" /mvp scan-secrets -logs-dir /logs -data-dir /data \
	-secrets /out/scale-secrets.json,/out/scale-canaries.json \
	-backup-key "$scale_backup_key" -min-non-empty 5
for idx in 1 2 3 4 5; do
	docker rm -f -v "$name-ns$idx" >/dev/null
done

# ==============================================================================
# SCENARIO 2: Rolling upgrade of 3 servers without lost DNS queries (specs/003)
# ==============================================================================
echo "mvp: === Scenario 2: Rolling upgrade (3 nodes, 0 lost DNS queries) ==="

ru_boot_pass="MvpRollBoot-$(od -An -N 10 -tx1 /dev/urandom | tr -d ' \n')"
ru_perm_pass="MvpRollPerm-$(od -An -N 10 -tx1 /dev/urandom | tr -d ' \n')"
ru_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

for idx in 1 2 3; do
	docker volume create "$name-ru$idx" >/dev/null
done

start_rolling_node() {
	idx=$1
	node="ru$idx"
	new_group="false"
	peers="ru1:2054"
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	fi
	docker run -d --pull never --name "$name-$node" --network "$net" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" \
		-e "UDNS_SERVER_NAME=$node.mvp.test" \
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
		-e "UDNS_SYNC_GROUP_SECRET=$ru_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$ru_boot_pass" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve >/dev/null
}

start_rolling_node 1
wait_ready "$name-ru1"
start_rolling_node 2
start_rolling_node 3
wait_ready "$name-ru2"
wait_ready "$name-ru3"

cat >"$work/cfg/rolling.json" <<EOF
{
  "nodes": [
    {"name":"ru1","dns_addr":"ru1:2053","https_url":"https://ru1:2443","metrics_url":"http://ru1:2055"},
    {"name":"ru2","dns_addr":"ru2:2053","https_url":"https://ru2:2443","metrics_url":"http://ru2:2055"},
    {"name":"ru3","dns_addr":"ru3:2053","https_url":"https://ru3:2443","metrics_url":"http://ru3:2055"}
  ],
  "admin_user": "admin",
  "admin_pass": "$ru_perm_pass"
}
EOF
chmod 0644 "$work/cfg/rolling.json"

run docker run --rm --pull never --name "$name-ru-setup" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" \
	"$image" /mvp rolling-setup -config /cfg/rolling.json -bootstrap-pass "$ru_boot_pass"

# Start continuous DNS failover client + periodic API editor in background and wait for ready marker.
docker run -d --pull never --name "$name-ru-client" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$work/cfg:/cfg:ro" -v "$work/ready:/ready" \
	"$image" /mvp rolling-client -config /cfg/rolling.json -ready-file /ready/rolling-client >/dev/null

i=0
while [ "$i" -lt 120 ]; do
	if [ -f "$work/ready/rolling-client" ]; then
		break
	fi
	state=$(docker inspect --format '{{.State.Running}}' "$name-ru-client" 2>/dev/null || echo false)
	if [ "$state" != "true" ]; then
		docker logs "$name-ru-client" >&2 || true
		echo "mvp [rolling]: rolling-client exited before becoming ready" >&2
		exit 1
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ ! -f "$work/ready/rolling-client" ]; then
	docker logs "$name-ru-client" >&2 || true
	echo "mvp [rolling]: timed out waiting for rolling-client ready marker" >&2
	exit 1
fi
for node in ru1 ru2 ru3; do
	t0=$(date +%s)
	docker stop --time 15 "$name-$node" >/dev/null
	t1=$(date +%s)
	exit_code=$(docker inspect --format '{{.State.ExitCode}}' "$name-$node")
	elapsed=$((t1 - t0))
	if [ "$exit_code" -ne 0 ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "mvp [rolling $node]: clean SIGTERM stop exited with code $exit_code (want 0)" >&2
		exit 1
	fi
	if [ "$elapsed" -gt 10 ]; then
		echo "mvp [rolling $node]: SIGTERM stop took ${elapsed}s (> 10s)" >&2
		exit 1
	fi
	echo "mvp [rolling $node]: stopped cleanly (SIGTERM exit=0 in ${elapsed}s)"
	sleep 1
	docker start "$name-$node" >/dev/null
	run docker run --rm --pull never --name "$name-ru-wait" --network "$net" --ipc none \
		--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
		--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$work/cfg:/cfg:ro" \
		"$image" /mvp rolling-wait -config /cfg/rolling.json -node "$node"
done

# Signal rolling-client to finish and verify 0 failed DNS queries + exact convergence.
docker kill -s SIGTERM "$name-ru-client" >/dev/null
ru_rc=$(docker wait "$name-ru-client")
docker logs "$name-ru-client"
if [ "$ru_rc" -ne 0 ]; then
	echo "mvp [rolling]: rolling-client failed with exit code $ru_rc" >&2
	exit 1
fi

for idx in 1 2 3; do
	check_container_alive "$name-ru$idx" "rolling-ru$idx" 256
	docker logs "$name-ru$idx" >"$work/logs-ru/ru$idx.log" 2>&1
done
cat >"$work/out/ru-secrets.json" <<EOF
{
  "ru_boot_pass": "$ru_boot_pass",
  "ru_perm_pass": "$ru_perm_pass",
  "ru_group_secret": "$ru_secret"
}
EOF
chmod 0644 "$work/out/ru-secrets.json"
run docker run --rm --pull never --name "$name-ru-scan" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/logs-ru:/logs:ro" -v "$name-ru1:/data:ro" -v "$work/out:/out:ro" \
	"$image" /mvp scan-secrets -logs-dir /logs -data-dir /data \
	-secrets /out/ru-secrets.json -min-non-empty 3
docker rm -f -v "$name-ru-client" "$name-ru1" "$name-ru2" "$name-ru3" >/dev/null

# ==============================================================================
# SCENARIO 3: Defensive HTTP security & page-vs-API/MCP separation (P-08)
# ==============================================================================
echo "mvp: === Scenario 3: Defensive HTTP security & page-vs-API separation (P-08) ==="

sec_boot_pass="MvpSecBoot-$(od -An -N 10 -tx1 /dev/urandom | tr -d ' \n')"
sec_perm_pass="MvpSecPerm-$(od -An -N 10 -tx1 /dev/urandom | tr -d ' \n')"
docker volume create "$name-sec" >/dev/null

# Start real HTTP/HTTPS reverse proxy first so its IP is pinned in UDNS_TRUSTED_PROXIES.
docker run -d --pull never --name "$name-sec-proxy" --network "$net" --network-alias sec-proxy \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	"$image" /mvp proxy -https :8443 -http :8080 -upstream http://sec-srv:2080 >/dev/null

sec_proxy_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-sec-proxy")
if [ -z "$sec_proxy_ip" ]; then
	echo "mvp: could not determine sec-proxy IP" >&2
	exit 1
fi

docker run -d --pull never --name "$name-sec-srv" --network "$net" --network-alias sec-srv \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-sec:/data" -v "$work/cert:/cert:ro" \
	-p 127.0.0.1::2080/tcp -p 127.0.0.1::2443/tcp \
	-e UDNS_SERVER_NAME=sec-srv.mvp.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN=:2080 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$sec_boot_pass" \
	-e "UDNS_TRUSTED_PROXIES=$sec_proxy_ip/32" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-sec-srv"

pub_http=$(docker port "$name-sec-srv" 2080/tcp | head -n 1)
pub_https=$(docker port "$name-sec-srv" 2443/tcp | head -n 1)
if [ -z "$pub_http" ] || [ -z "$pub_https" ]; then
	echo "mvp: could not read published HTTP/HTTPS ports of $name-sec-srv" >&2
	exit 1
fi

# 3a: Published Docker HTTP port checks from host (also rotates bootstrap password to permanent).
run "$work/mvp-host" check-published \
	-http "http://$pub_http" -https "https://$pub_https" \
	-user admin -bootstrap-pass "$sec_boot_pass" -pass "$sec_perm_pass"

# 3b: Client IP A holds 64 connections and proves excess (#65..#70) are refused.
docker run -d --pull never --name "$name-sec-holder" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/ready:/ready" \
	"$image" /mvp hold-conns -addr sec-srv:2080 -hold 64 -probe 6 -ready-file /ready/held >/dev/null

i=0
while [ "$i" -lt 80 ]; do
	if [ -f "$work/ready/held" ]; then
		break
	fi
	state=$(docker inspect --format '{{.State.Running}}' "$name-sec-holder" 2>/dev/null || echo false)
	if [ "$state" != "true" ]; then
		docker logs "$name-sec-holder" >&2 || true
		echo "mvp [security]: hold-conns exited before holding 64 connections" >&2
		exit 1
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ ! -f "$work/ready/held" ]; then
	docker logs "$name-sec-holder" >&2 || true
	echo "mvp [security]: timed out waiting for hold-conns ready marker" >&2
	exit 1
fi

# 3c: Client IP B (distinct IP on $net) runs the complete security suite while IP A is saturated.
run docker run --rm --pull never --name "$name-sec-client" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	"$image" /mvp security \
	-direct-http http://sec-srv:2080 \
	-direct-https https://sec-srv:2443 \
	-proxy-http http://sec-proxy:8080 \
	-proxy-https https://sec-proxy:8443 \
	-dns sec-srv:2053 \
	-metrics http://sec-srv:2055 \
	-user admin -pass "$sec_perm_pass" \
	-check-held=true

# Cleanly stop Client IP A holder and verify it exited cleanly.
docker kill -s SIGTERM "$name-sec-holder" >/dev/null 2>&1 || true
holder_rc=$(docker wait "$name-sec-holder")
docker logs "$name-sec-holder"
if [ "$holder_rc" -ne 0 ]; then
	echo "mvp [security]: hold-conns exited with $holder_rc" >&2
	exit 1
fi

# Verify sec-srv stayed alive, un-OOMKilled, and within 256 MiB memory peak.
check_container_alive "$name-sec-srv" "security-server" 256
docker logs "$name-sec-srv" >"$work/logs-sec/sec-srv.log" 2>&1
cat >"$work/out/sec-secrets.json" <<EOF
{
  "sec_boot_pass": "$sec_boot_pass",
  "sec_perm_pass": "$sec_perm_pass"
}
EOF
chmod 0644 "$work/out/sec-secrets.json"
run docker run --rm --pull never --name "$name-sec-scan" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/logs-sec:/logs:ro" -v "$name-sec:/data:ro" -v "$work/out:/out:ro" \
	"$image" /mvp scan-secrets -logs-dir /logs -data-dir /data \
	-secrets /out/sec-secrets.json -min-non-empty 1

echo "mvp: passed"
