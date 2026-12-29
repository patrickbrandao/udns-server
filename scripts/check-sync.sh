#!/bin/sh
# Step [sync] of `make check-full` (specs/008, D-0005, D-0012; task 165):
# runs real udns-server containers on an isolated Docker bridge network behind a programmable
# TCP latency/partition proxy, proving:
#   1. Propagation SLA: 5 real servers with 100 ms simulated one-way latency (200 ms RTT),
#      edits on all 5 -> >= 99% visible on all other peers in <= 1 s (p50/p95/p99/max);
#   2. Chaos & convergence: network partitions, random SIGKILL crashes + restarts, DNSSEC,
#      conflicts (LWW + CNAME vs A), and full snapshot recovery (ns6) -> exact convergence;
#   3. Slow/stalled peer isolation: stalled TCP peer dropped without delaying local writes;
#   4. Zero-downtime secret rotation via SIGHUP across 3 real servers (disconnect <= 5 s);
#   5. Protocol version compatibility: bidirectional previous <-> current minor version and incompatible refusal;
#   6. Channel security proofs (D-0012): TLS < 1.3, pre-auth message, wrong secret, cross-session
#      HMAC replay, role reflection, active MITM with own cert, removed server, >4 MiB & malformed frames.
#
# Usage: scripts/check-sync.sh <output dir>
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
	echo "sync: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/sync.XXXXXX")
id=${work##*/sync.}
name=udns-server-sync-$id
net=$name-net
image=udns-server-sync:$id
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
	[ "$left" -eq 0 ] || echo "sync: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/cert" "$work/cfg/rot1" "$work/cfg/rot2" "$work/cfg/rot3"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/sync" ./test/sync
go build -o "$work/sync-host" ./test/sync
chmod 0755 "$work" "$work/image/udns-server" "$work/image/sync" "$work/sync-host"
chmod 0700 "$work/image/data"

"$work/sync-host" cert -dir "$work/cert" -hosts "ns1,ns2,ns3,ns4,ns5,ns6,rot1,rot2,rot3,127.0.0.1,localhost"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server sync data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "sync: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
for v in ns1 ns2 ns3 ns4 ns5 ns6 rot1 rot2 rot3; do
	docker volume create "$name-$v" >/dev/null
done

# Generate ephemeral test secrets (never written to repo or logged).
password="SyncE2E-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
group_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
rot_secret_1=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
rot_secret_2=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

# Start the TCP chaos/latency proxy first.
docker run -d --pull never --name "$name-proxy" --network "$net" --network-alias proxy \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 2 --memory 256m --memory-swap 256m --pids-limit 512 --ulimit nofile=4096:8192 \
	-p 127.0.0.1::8090/tcp \
	"$image" /sync proxy -control :8090 \
	-routes "ns1:3001=ns1:2054,ns2:3002=ns2:2054,ns3:3003=ns3:2054,ns4:3004=ns4:2054,ns5:3005=ns5:2054" >/dev/null

proxy_ctrl_port=$(docker port "$name-proxy" 8090/tcp | head -n 1)
if [ -z "$proxy_ctrl_port" ]; then
	echo "sync: could not read published control port of $name-proxy" >&2
	exit 1
fi

wait_ready() {
	cname=$1
	met_p=$(docker port "$cname" 2055/tcp | head -n 1)
	i=0
	while [ "$i" -lt 120 ]; do
		if [ -n "$met_p" ] && curl -sf "http://$met_p/readyz" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.25
		i=$((i + 1))
	done
	docker logs "$cname" 2>&1 | tail -n 30 >&2
	echo "sync: $cname did not become ready" >&2
	return 1
}

start_mesh_node() {
	idx=$1
	node="ns$idx"
	adv="proxy:300$idx"
	new_group="false"
	peers="proxy:3001"
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	fi
	docker run -d --pull never --name "$name-$node" --network "$net" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" \
		-p 127.0.0.1::2053/udp -p 127.0.0.1::2054/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
		-e "UDNS_SERVER_NAME=$node.sync.test" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
		-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e "UDNS_SYNC_ADVERTISE=$adv" \
		-e "UDNS_SYNC_PEERS=$peers" \
		-e "UDNS_SYNC_NEW_GROUP=$new_group" \
		-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$password" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve >/dev/null
}

# Start ns1 first so it initializes the group, then ns2..ns5.
start_mesh_node 1
wait_ready "$name-ns1"
for idx in 2 3 4 5; do
	start_mesh_node "$idx"
done
for idx in 2 3 4 5; do
	wait_ready "$name-ns$idx"
done

# Register container IPs with the chaos proxy so it can enforce node-level partitions.
nodes_map=""
for idx in 1 2 3 4 5; do
	ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-ns$idx")
	[ -n "$nodes_map" ] && nodes_map="$nodes_map,"
	nodes_map="$nodes_map\"$ip\":\"ns$idx\""
done
curl -sf -X POST "http://$proxy_ctrl_port/control/nodes" \
	-H 'Content-Type: application/json' \
	-d "{\"nodes\":{$nodes_map}}" >/dev/null

# Start the 3 dedicated servers for zero-downtime SIGHUP secret rotation (secret comes from /cfg/config.yaml).
start_rot_node() {
	idx=$1
	node="rot$idx"
	cfg_dir="$work/cfg/$node"
	printf 'sync:\n  group_secret: "%s"\n' "$rot_secret_1" >"$cfg_dir/config.yaml"
	chmod 0644 "$cfg_dir/config.yaml"
	new_group="false"
	peers="rot1:2054"
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	elif [ "$idx" -eq 3 ]; then
		peers="rot1:2054,rot2:2054"
	fi
	docker run -d --pull never --name "$name-$node" --network "$net" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" -v "$cfg_dir:/cfg:ro" \
		-p 127.0.0.1::2053/udp -p 127.0.0.1::2054/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
		-e "UDNS_SERVER_NAME=$node.sync.test" \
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
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$password" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve -config /cfg/config.yaml >/dev/null
}

start_rot_node 1
wait_ready "$name-rot1"
start_rot_node 2
start_rot_node 3
wait_ready "$name-rot2"
wait_ready "$name-rot3"

node_json() {
	node=$1
	cfg_dir=$2
	cname="$name-$node"
	https_p=$(docker port "$cname" 2443/tcp | head -n 1)
	dns_p=$(docker port "$cname" 2053/udp | head -n 1)
	sync_p=$(docker port "$cname" 2054/tcp | head -n 1)
	met_p=$(docker port "$cname" 2055/tcp | head -n 1)
	printf '{"name":"%s","container":"%s","https_url":"https://%s","dns_addr":"%s","sync_addr":"%s","metrics_url":"http://%s","config_dir":"%s"}' \
		"$node" "$cname" "$https_p" "$dns_p" "$sync_p" "$met_p" "$cfg_dir"
}

cat >"$work/run.json" <<EOF
{
  "nodes": [
    $(node_json ns1 ""),
    $(node_json ns2 ""),
    $(node_json ns3 ""),
    $(node_json ns4 ""),
    $(node_json ns5 "")
  ],
  "rot_nodes": [
    $(node_json rot1 "$work/cfg/rot1"),
    $(node_json rot2 "$work/cfg/rot2"),
    $(node_json rot3 "$work/cfg/rot3")
  ],
  "ns6": {"name":"ns6","container":"$name-ns6"},
  "proxy_ctrl": "http://$proxy_ctrl_port",
  "admin_user": "admin",
  "admin_pass": "$password",
  "group_secret": "$group_secret",
  "rot_secret_1": "$rot_secret_1",
  "rot_secret_2": "$rot_secret_2",
  "network": "$net",
  "image": "$image",
  "cert_dir": "$work/cert",
  "ns6_volume": "$name-ns6"
}
EOF
chmod 0600 "$work/run.json"

run "$work/sync-host" run -config "$work/run.json"

# Verify every surviving server stayed running without OOMKill.
for node in ns1 ns2 ns3 ns4 ns5 rot1 rot2 rot3; do
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-$node")
	if [ "$state" != "true false" ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "sync: $name-$node state after run is '$state' (want 'true false')" >&2
		exit 1
	fi
done

echo "sync: passed"
