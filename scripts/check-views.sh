#!/bin/sh
# Step [views] of `make check-full` (specs/017; task 205):
# proves all Phase F6 (Views & GeoIP) acceptance criteria end-to-end against real udns-server Docker containers:
#   1. v0.1.0 database upgrade without data loss (schema 0006 -> current binary + views + restart)
#   2. 5 named views per zone (NSEC3 and NSEC) combining CIDR networks, MMDB countries, mixed conditions,
#      priority/name tie-breaking, inheritance, fallback, and query.log "view" field
#   3. Independent DNSSEC validation (BIND 9 delv + NLnet Labs unbound) of the default view and ALL 5
#      named views (positive, inherited, wildcard, NXDOMAIN, cross-view NXDOMAIN, NODATA) using the SAME
#      default-zone DS trust anchor
#   4. Live atomic MMDB reload (BR -> DE without restart), corrupt MMDB resilience, and no-GeoIP mode
#      (geoip.loaded=false, admin-only geoip_unavailable without path leak, udns-server status --json)
#   5. 3-node multi-master view synchronization with independent local MMDB databases
#   6. RNF-01 performance benchmark: 1 CPU / 256 MB container with 5 views/zone at >= 10,000 QPS (DO=1),
#      >= 99% <= 5 ms server processing, 0 errors, 0 OOM, cgroup memory.peak <= 256 MiB
#
# Usage: scripts/check-views.sh <output dir>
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
	echo "views: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/views.XXXXXX")
id=${work##*/views.}
name=udns-server-views-$id
net=$name-net
image=udns-server-views:$id
val_image=udns-server-views-val:$id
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
	[ "$left" -eq 0 ] || echo "views: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/cert" "$work/geoip" "$work/geoip-a" "$work/geoip-b" "$work/geoip-bench" "$work/out" "$work/docker-logs" "$work/main-data-logs" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/views" ./test/views
go build -o "$work/views-host" ./test/views
chmod 0755 "$work" "$work/image/udns-server" "$work/image/views" "$work/views-host"
chmod 0777 "$work/out" "$work/geoip" "$work/geoip-a" "$work/geoip-b" "$work/geoip-bench"
chmod 0700 "$work/image/data" "$work/docker-logs" "$work/main-data-logs" "$work/master-keys"

"$work/views-host" cert -dir "$work/cert" -hosts "upgrade,main,nogeo,sync1,sync2,sync3,bench,127.0.0.1,localhost"
chmod 0644 "$work/cert/cert.pem" "$work/cert/key.pem"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server views data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "views: failed to import scratch image" >&2
	exit 1
fi

echo "views: building pinned Debian Trixie validator image (delv + unbound)"
docker_build_val() { exec docker build --progress plain --load -t "$val_image" - <test/views/Dockerfile >"$work/val-build.log" 2>&1; }
if ! run docker_build_val; then
	cat "$work/val-build.log" >&2
	echo "views: failed to build test/views/Dockerfile" >&2
	exit 1
fi

# Pick a free /24 bridge subnet so client containers get deterministic source IPs for views & MMDB.
subnet=""
for oct in 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235; do
	if docker network create --subnet "10.$oct.42.0/24" "$net" >/dev/null 2>&1; then
		subnet="10.$oct.42"
		break
	fi
done
if [ -z "$subnet" ]; then
	echo "views: could not allocate a free Docker bridge subnet" >&2
	exit 1
fi
echo "views: allocated Docker network $net ($subnet.0/24)"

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
	echo "views: $cname did not become ready" >&2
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
		echo "views: exported master.key for $label is empty" >&2
		exit 1
	fi
}

# ==============================================================================
# SCENARIO 1: v0.1.0 SQLite DB upgrade without data loss (specs/017:42)
# ==============================================================================
echo "views: === Scenario 1: v0.1.0 database upgrade without data loss ==="
upg_admin_pass="ViewsUpgAdm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
upg_viewer_pass="ViewsUpgView-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
docker volume create "$name-upg" >/dev/null

run docker run --rm --pull never --name "$name-upg-seed" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
	--memory 256m --memory-swap 256m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$name-upg:/data" -v "$work/out:/out" \
	"$image" /views seed-v010 -dir /data -admin-pass "$upg_admin_pass" -viewer-pass "$upg_viewer_pass" -meta /out/v010-meta.json

docker run -d --pull never --name "$name-upgrade" --network "$net" --ip "$subnet.14" --network-alias upgrade \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-upg:/data" -v "$work/cert:/cert:ro" \
	-e UDNS_SERVER_NAME=upgrade.views.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-upgrade"

run docker run --rm --pull never --name "$name-upg-chk" --network "$net" --ip "$subnet.40" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/out:/out:ro" \
	"$image" /views check-upgrade -url https://upgrade:2443 -dns upgrade:2053 \
	-admin-pass "$upg_admin_pass" -viewer-pass "$upg_viewer_pass" \
	-meta /out/v010-meta.json -cidr "$subnet.40/32"

docker stop --time 15 "$name-upgrade" >/dev/null
docker start "$name-upgrade" >/dev/null
wait_ready "$name-upgrade"

run docker run --rm --pull never --name "$name-upg-after" --network "$net" --ip "$subnet.40" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/out:/out:ro" \
	"$image" /views check-upgrade-after -url https://upgrade:2443 -dns upgrade:2053 \
	-admin-pass "$upg_admin_pass" -viewer-pass "$upg_viewer_pass" \
	-meta /out/v010-meta.json -cidr "$subnet.40/32"

export_docker_logs "$name-upgrade" upgrade
export_master_key "$name-upgrade" upgrade
docker rm -f -v "$name-upgrade" >/dev/null

# ==============================================================================
# SCENARIO 2 & 3 & 4a: 5 views (NSEC3 + NSEC), delv & unbound DNSSEC, live MMDB reload
# ==============================================================================
echo "views: === Scenarios 2 & 3: 5 views/zone (NSEC3 & NSEC) + delv & unbound DNSSEC ==="
main_boot="ViewsMainBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
main_perm="ViewsMainPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"

c1_ip="$subnet.21"
c2_ip="$subnet.22"
c3_ip="$subnet.23"
c4_ip="$subnet.24"
c5_ip="$subnet.25"
c6_ip="$subnet.26"

"$work/views-host" mmdb -out "$work/geoip/geo.mmdb" -epoch 1700000100 \
	-spec "$c2_ip/32=BR,$c3_ip/32=DE,$c4_ip/32=JP"

docker volume create "$name-main" >/dev/null
docker run -d --pull never --name "$name-main" --network "$net" --ip "$subnet.10" --network-alias main \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-main:/data" -v "$work/cert:/cert:ro" -v "$work/geoip:/geoip:ro" \
	-e UDNS_SERVER_NAME=main.views.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_GEOIP_FILE=/geoip/geo.mmdb \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$main_boot" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-main"

run docker run --rm --pull never --name "$name-setup" --network "$net" --ip "$subnet.41" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/out:/out" \
	"$image" /views setup-views -url https://main:2443 -dns main:2053 \
	-boot-pass "$main_boot" -perm-pass "$main_perm" \
	-c1-ip "$c1_ip" -c3-ip "$c3_ip" -c4-ip "$c4_ip" -c5-ip "$c5_ip" \
	-anchors /out/anchors.json

# Start 6 real validator client containers (distinct Docker source IPs) with delv + unbound.
start_validator_client() {
	cname=$1
	cip=$2
	docker run -d --pull never --name "$name-$cname" --network "$net" --ip "$cip" --ipc none \
		--user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
		--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
		-v "$work/image/views:/views:ro" -v "$work/out:/out:ro" \
		"$val_image" sleep 600 >/dev/null
}

start_validator_client c1 "$c1_ip"
start_validator_client c2 "$c2_ip"
start_validator_client c3 "$c3_ip"
start_validator_client c4 "$c4_ip"
start_validator_client c5 "$c5_ip"
start_validator_client c6 "$c6_ip"

# Validate default view and ALL 5 named views with both BIND delv and NLnet Labs unbound (NSEC3 & NSEC).
for pair in "c1:v1-net" "c2:v2-br" "c3:v3-mixed" "c4:v4-tie-alpha" "c5:v5-tie-beta" "c6:default"; do
	cname=${pair%%:*}
	vname=${pair#*:}
	run docker exec "$name-$cname" /views verify-view -dns "$subnet.10:2053" -view "$vname" -anchors /out/anchors.json
done

# Verify query.log recorded all 5 view names and default (null).
sleep 0.5
run docker exec -e "VIEWS_SECRET_MAIN_BOOT=$main_boot" -e "VIEWS_SECRET_MAIN_PERM=$main_perm" "$name-main" /views check-qlog -file /data/logs/query.log

# ==============================================================================
# SCENARIO 4: Live MMDB reload (BR -> DE), corrupt MMDB resilience, and no-GeoIP mode
# ==============================================================================
echo "views: === Scenario 4: Live MMDB reload, corrupt MMDB resilience, and no-GeoIP mode ==="
# Atomic MMDB swap changing c2_ip from BR to DE + SIGHUP (no server restart).
"$work/views-host" mmdb -out "$work/geoip/geo.mmdb" -epoch 1700000200 \
	-spec "$c2_ip/32=DE,$c3_ip/32=DE,$c4_ip/32=JP"
docker kill -s SIGHUP "$name-main" >/dev/null
run docker exec "$name-c2" /views check-query -dns "$subnet.10:2053" -qname "www.nsec3.views.test." -want "192.0.2.13" -timeout 10s
echo "views [reload]: c2 ($c2_ip) switched live from v2-br (192.0.2.12) to v3-mixed (192.0.2.13) without restart"

# Replace MMDB atomically with corrupt bytes + SIGHUP -> must preserve last valid DB (still v3-mixed).
printf 'not-a-valid-maxmind-database' >"$work/geoip/geo.mmdb.bad"
mv "$work/geoip/geo.mmdb.bad" "$work/geoip/geo.mmdb"
docker kill -s SIGHUP "$name-main" >/dev/null
sleep 0.5
run docker exec "$name-c2" /views check-query -dns "$subnet.10:2053" -qname "www.nsec3.views.test." -want "192.0.2.13" -timeout 5s
echo "views [reload]: corrupt MMDB rejected and last valid database preserved"

docker cp "$name-main:/data/logs/." "$work/main-data-logs/"
run docker exec -e "VIEWS_SECRET_MAIN_BOOT=$main_boot" -e "VIEWS_SECRET_MAIN_PERM=$main_perm" "$name-main" /views scan-secrets -dir /data/logs
export_docker_logs "$name-main" main
export_master_key "$name-main" main
docker rm -f -v "$name-main" >/dev/null

# Server with missing geoip.file -> boots normally, country view falls back to default,
# admin sees geoip_unavailable (no path leak), viewer does NOT, CLI status --json agrees.
nogeo_boot="ViewsNoGeoBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
nogeo_perm="ViewsNoGeoPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
nogeo_view="ViewsNoGeoView-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
missing_mmdb="/geoip/missing-db-secret-path.mmdb"
docker volume create "$name-nogeo" >/dev/null

docker run -d --pull never --name "$name-nogeo" --network "$net" --ip "$subnet.13" --network-alias nogeo \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-nogeo:/data" -v "$work/cert:/cert:ro" \
	-e UDNS_SERVER_NAME=nogeo.views.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e "UDNS_GEOIP_FILE=$missing_mmdb" \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$nogeo_boot" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-nogeo"

run docker exec "$name-c2" /views check-nogeo -url https://nogeo:2443 -dns "$subnet.13:2053" \
	-boot-pass "$nogeo_boot" -perm-pass "$nogeo_perm" -viewer-pass "$nogeo_view" \
	-missing-path "$missing_mmdb"

docker exec "$name-nogeo" /udns-server status --json >"$work/out/cli-status.json"
"$work/views-host" check-cli-status -file "$work/out/cli-status.json" -missing-path "$missing_mmdb"
export_docker_logs "$name-nogeo" nogeo
export_master_key "$name-nogeo" nogeo
docker rm -f -v "$name-nogeo" >/dev/null

# ==============================================================================
# SCENARIO 5: 3-node multi-master sync with independent local MMDBs (specs/017:28,37)
# ==============================================================================
echo "views: === Scenario 5: 3-node multi-master view sync with distinct local MMDBs ==="
sync_boot="ViewsSyncBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_perm="ViewsSyncPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

"$work/views-host" mmdb -out "$work/geoip-a/geo.mmdb" -epoch 1700000300 -spec "$c2_ip/32=BR"
"$work/views-host" mmdb -out "$work/geoip-b/geo.mmdb" -epoch 1700000301 -spec "$c2_ip/32=DE"

start_sync_node() {
	idx=$1
	node="sync$idx"
	ip="$subnet.3$idx"
	geo_dir="$work/geoip-a"
	new_group="false"
	peers="sync1:2054"
	if [ "$idx" -eq 2 ]; then
		geo_dir="$work/geoip-b"
	fi
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	fi
	docker volume create "$name-$node" >/dev/null
	docker run -d --pull never --name "$name-$node" --network "$net" --ip "$ip" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/cert:/cert:ro" -v "$geo_dir:/geoip:ro" \
		-e "UDNS_SERVER_NAME=$node.views.test" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:2053 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
		-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
		-e UDNS_GEOIP_FILE=/geoip/geo.mmdb \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e "UDNS_SYNC_ADVERTISE=$node:2054" \
		-e "UDNS_SYNC_PEERS=$peers" \
		-e "UDNS_SYNC_NEW_GROUP=$new_group" \
		-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$sync_boot" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /udns-server serve >/dev/null
}

start_sync_node 1
wait_ready "$name-sync1"
start_sync_node 2
start_sync_node 3
wait_ready "$name-sync2"
wait_ready "$name-sync3"

run docker exec "$name-c2" /views setup-sync \
	-ns1 https://sync1:2443 -ns2 https://sync2:2443 -ns3 https://sync3:2443 \
	-boot-pass "$sync_boot" -perm-pass "$sync_perm"

# Same source IP (c2) gets BR view on sync1 & sync3, and DE view on sync2!
run docker exec "$name-c2" /views check-query -dns "$subnet.31:2053" -qname "www.sync.views.test." -want "198.51.100.1" -timeout 10s
run docker exec "$name-c2" /views check-query -dns "$subnet.32:2053" -qname "www.sync.views.test." -want "198.51.100.2" -timeout 10s
run docker exec "$name-c2" /views check-query -dns "$subnet.33:2053" -qname "www.sync.views.test." -want "198.51.100.1" -timeout 10s
echo "views [sync]: same source IP ($c2_ip) got view-br on sync1/sync3 and view-de on sync2"

# Edit view-br and delete view-de on ns1 -> verify live convergence on ns2 & ns3.
run docker exec "$name-c2" /views mutate-sync \
	-ns1 https://sync1:2443 -ns2 https://sync2:2443 -ns3 https://sync3:2443 \
	-perm-pass "$sync_perm"
run docker exec "$name-c2" /views check-query -dns "$subnet.31:2053" -qname "www.sync.views.test." -want "198.51.100.111" -timeout 10s
run docker exec "$name-c2" /views check-query -dns "$subnet.32:2053" -qname "www.sync.views.test." -want "192.0.2.1" -timeout 10s
run docker exec "$name-c2" /views check-query -dns "$subnet.33:2053" -qname "www.sync.views.test." -want "198.51.100.111" -timeout 10s

for c in c1 c2 c3 c4 c5 c6 sync1 sync2 sync3; do
	export_docker_logs "$name-$c" "$c"
	case "$c" in
	sync*) export_master_key "$name-$c" "$c" ;;
	esac
	docker rm -f -v "$name-$c" >/dev/null
done

# ==============================================================================
# SCENARIO 6: RNF-01 benchmark with 5 views/zone in 1 CPU / 256 MB (specs/017:16)
# ==============================================================================
echo "views: === Scenario 6: RNF-01 benchmark (1 CPU / 256 MB, 5 views/zone, >= 10,000 QPS DO=1) ==="
bench_pass="ViewsBench-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
docker volume create "$name-bench" >/dev/null

run docker run --rm --pull never --name "$name-bench-seed" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-bench:/data" -v "$work/geoip-bench:/geoip" \
	"$image" /views seed-bench -dir /data -mmdb /geoip/bench.mmdb -admin-pass "$bench_pass" -zones 40 -hosts 20

docker run -d --pull never --name "$name-bench" --network none --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-bench:/data" -v "$work/geoip-bench:/geoip:ro" \
	-e UDNS_SERVER_NAME=bench.views.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=127.0.0.1:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN= \
	-e UDNS_GEOIP_FILE=/geoip/bench.mmdb \
	-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-bench"

run docker run --rm --pull never --name "$name-bench-driver" --network "container:$name-bench" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 512m --memory-swap 512m --pids-limit 256 --ulimit nofile=4096:8192 \
	"$image" /views bench -dns 127.0.0.1:2053 -metrics http://127.0.0.1:2055 \
	-zones 40 -target-qps 11200 -min-qps 10000 -workers 24 -warmup 2s -duration 8s

state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-bench")
if [ "$state" != "true false" ]; then
	docker logs "$name-bench" 2>&1 | tail -n 30 >&2
	echo "views [bench]: server state='$state' (want 'true false')" >&2
	exit 1
fi
docker exec "$name-bench" /views proc-mem -label "bench-5views" -max-mib 256
export_docker_logs "$name-bench" bench
export_master_key "$name-bench" bench

# ==============================================================================
# C-05: Secret-leak scan across /data/logs and docker logs of all containers
# ==============================================================================
UDNS_ADMIN_PASSWORD="$main_boot" \
	UDNS_SYNC_GROUP_SECRET="$sync_secret" \
	VIEWS_SECRET_UPG_ADMIN_PASS="$upg_admin_pass" \
	VIEWS_SECRET_UPG_VIEWER_PASS="$upg_viewer_pass" \
	VIEWS_SECRET_MAIN_BOOT="$main_boot" \
	VIEWS_SECRET_MAIN_PERM="$main_perm" \
	VIEWS_SECRET_NOGEO_BOOT="$nogeo_boot" \
	VIEWS_SECRET_NOGEO_PERM="$nogeo_perm" \
	VIEWS_SECRET_NOGEO_VIEW="$nogeo_view" \
	VIEWS_SECRET_SYNC_BOOT="$sync_boot" \
	VIEWS_SECRET_SYNC_PERM="$sync_perm" \
	VIEWS_SECRET_SYNC_SECRET="$sync_secret" \
	VIEWS_SECRET_BENCH_PASS="$bench_pass" \
	"$work/views-host" scan-secrets \
	-dir "$work/main-data-logs" \
	-dir "$work/docker-logs" \
	-meta "$work/out/v010-meta.json" \
	-secret-file "master_key_upgrade=$work/master-keys/upgrade.key" \
	-secret-file "master_key_main=$work/master-keys/main.key" \
	-secret-file "master_key_nogeo=$work/master-keys/nogeo.key" \
	-secret-file "master_key_sync1=$work/master-keys/sync1.key" \
	-secret-file "master_key_sync2=$work/master-keys/sync2.key" \
	-secret-file "master_key_sync3=$work/master-keys/sync3.key" \
	-secret-file "master_key_bench=$work/master-keys/bench.key"

echo "views: passed"
