#!/bin/sh
# Step [dot-doh] of `make check-full` (specs/018; task 205):
# proves all Phase F7 (DoT & DoH) acceptance criteria end-to-end against real udns-server Docker containers:
#   1. Two independent real clients (BIND 9 `dig` 9.20 and Knot `kdig` 3.4.6) querying the same signed
#      zone over UDP, TCP, DoT (RFC 7858), DoH POST and DoH GET (RFC 8484): identical signed answers,
#      REFUSED for unhosted zones, TLS 1.1 rejection on DoT and HTTPS/DoH, and HTTP 403 refusal on
#      plain HTTP /dns-query (direct and forged X-Forwarded-Proto)
#   2. DoH behind a trusted TLS reverse proxy (http.trusted_proxies) selecting CIDR and MMDB country
#      views via X-Forwarded-For for both `dig` and `kdig` (POST & GET), while forged X-Forwarded-For
#      is ignored on direct HTTPS connections
#   3. Live certificate rotation (cert.pem/key.pem swap + SIGHUP) WITHOUT dropping open persistent DoT
#      or keep-alive HTTPS/DoH connections, while new connections immediately see the new serial
#   4. Per-source rate limiting on DoT (isolated from UDP) and DoH (HTTP 429 + Retry-After), DoT
#      connection limit (50/source), query.log ("transport":"dot"/"doh" + "view"), and /metrics
#      (udns_dns_answers_total & udns_dns_answer_seconds for dot and doh)
#
# Usage: scripts/check-dotdoh.sh <output dir>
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
	echo "dot-doh: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/dotdoh.XXXXXX")
id=${work##*/dotdoh.}
name=udns-server-dotdoh-$id
net=$name-net
image=udns-server-dotdoh:$id
cli_image=udns-server-dotdoh-cli:$id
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
	for img in "$image" "$cli_image"; do
		if [ -n "$(docker image ls -q "$img")" ]; then
			docker image rm "$img" >/dev/null 2>&1 || left=1
		fi
	done
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "dot-doh: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/cert-src" "$work/cert-live" "$work/geoip" "$work/sync"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/dotdoh" ./test/dotdoh
go build -o "$work/dotdoh-host" ./test/dotdoh
chmod 0755 "$work" "$work/image/udns-server" "$work/image/dotdoh" "$work/dotdoh-host"
chmod 0777 "$work/sync" "$work/cert-live" "$work/geoip"
chmod 0700 "$work/image/data"

"$work/dotdoh-host" certs -dir "$work/cert-src" -hosts "dot.test,proxy.test,limit.test,127.0.0.1,localhost"
cp "$work/cert-src/ca.pem" "$work/cert-live/ca.pem"
cp "$work/cert-src/cert.pem" "$work/cert-live/cert.pem"
cp "$work/cert-src/key.pem" "$work/cert-live/key.pem"
chmod 0644 "$work/cert-live/ca.pem" "$work/cert-live/cert.pem" "$work/cert-live/key.pem" "$work/cert-src/ca.pem" "$work/cert-src/cert.pem" "$work/cert-src/key.pem"

"$work/dotdoh-host" mmdb -out "$work/geoip/geo.mmdb" -spec "203.0.113.0/24=BR"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server dotdoh data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "dot-doh: failed to import scratch image" >&2
	exit 1
fi

echo "dot-doh: building pinned Debian Trixie client image (BIND dig + Knot kdig)"
docker_build_cli() { exec docker build --progress plain --load -t "$cli_image" - <test/dotdoh/Dockerfile >"$work/cli-build.log" 2>&1; }
if ! run docker_build_cli; then
	cat "$work/cli-build.log" >&2
	echo "dot-doh: failed to build test/dotdoh/Dockerfile" >&2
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
	echo "dot-doh: $cname did not become ready" >&2
	return 1
}

# ==============================================================================
# Start trusted TLS reverse proxy first so its IP is pinned in UDNS_TRUSTED_PROXIES
# ==============================================================================
echo "dot-doh: === Scenarios 1 & 2: BIND dig + Knot kdig (DoT, DoH GET/POST, TLS 1.1, proxy views) ==="

docker run -d --pull never --name "$name-proxy" --network "$net" --network-alias proxy.test \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/cert-src:/cert:ro" \
	"$image" /dotdoh proxy \
	-cert /cert/cert.pem -key /cert/key.pem \
	-upstream http://dot.test:2080 \
	-routes ":8443=198.51.100.50,:8444=203.0.113.77,:8445=192.0.2.99" >/dev/null

proxy_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-proxy")
if [ -z "$proxy_ip" ]; then
	echo "dot-doh: could not determine proxy IP" >&2
	exit 1
fi

# Start main udns-server with DoT (:2853), DoH (/dns-query on :2443 + trusted proxy :2080), GeoIP MMDB, and query.log.
boot_pass="DotDohBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
perm_pass="DotDohPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
docker volume create "$name-srv" >/dev/null

docker run -d --pull never --name "$name-srv" --network "$net" --network-alias dot.test \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-srv:/data" -v "$work/cert-live:/cert:ro" -v "$work/geoip:/geoip:ro" \
	-e UDNS_SERVER_NAME=dot.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN=:2080 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_DOT_LISTEN=:2853 \
	-e UDNS_DOH_ENABLED=true \
	-e UDNS_GEOIP_FILE=/geoip/geo.mmdb \
	-e "UDNS_TRUSTED_PROXIES=$proxy_ip/32" \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$boot_pass" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-srv"

# Provision signed dotdoh.test zone + views + query-log.
run docker run --rm --pull never --name "$name-setup" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/cert-src:/cert:ro" \
	"$image" /dotdoh setup -url https://dot.test:2443 -dns dot.test:2053 -ca /cert/ca.pem \
	-boot-pass "$boot_pass" -perm-pass "$perm_pass"

# Run Scenarios 1 & 2 from the pinned Debian Trixie client container (BIND dig + Knot kdig).
run docker run --rm --pull never --name "$name-clients" --network "$net" --ipc none \
	--user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
	--memory 256m --memory-swap 256m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/image/dotdoh:/dotdoh:ro" -v "$work/cert-src:/cert:ro" \
	"$cli_image" /dotdoh check-clients \
	-server dot.test -dns-port 2053 -http-port 2080 -https-port 2443 -dot-port 2853 \
	-proxy proxy.test -proxy-net-port 8443 -proxy-geo-port 8444 -proxy-def-port 8445 \
	-ca /cert/ca.pem -server-tls-host dot.test -proxy-tls-host proxy.test

# ==============================================================================
# SCENARIO 3: Live certificate rotation without dropping active DoT & HTTPS/DoH connections
# ==============================================================================
echo "dot-doh: === Scenario 3: Live certificate rotation (serial 1001 -> 2002) ==="

docker run -d --pull never --name "$name-rot" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/cert-src:/cert:ro" -v "$work/sync:/sync" \
	"$image" /dotdoh cert-rotate \
	-dot dot.test:2853 -doh https://dot.test:2443/dns-query -tls-host dot.test \
	-ca /cert/ca.pem -ready-file /sync/ready -rotated-file /sync/rotated >/dev/null

i=0
while [ "$i" -lt 120 ]; do
	if [ -f "$work/sync/ready" ]; then
		break
	fi
	state=$(docker inspect --format '{{.State.Running}}' "$name-rot" 2>/dev/null || echo false)
	if [ "$state" != "true" ]; then
		docker logs "$name-rot" >&2 || true
		echo "dot-doh [cert-rotate]: client exited before ready marker" >&2
		exit 1
	fi
	sleep 0.2
	i=$((i + 1))
done
if [ ! -f "$work/sync/ready" ]; then
	docker logs "$name-rot" >&2 || true
	echo "dot-doh [cert-rotate]: timed out waiting for ready marker" >&2
	exit 1
fi

# Atomically replace cert.pem and key.pem with serial 2002 and trigger SIGHUP.
cp "$work/cert-src/cert-v2.pem" "$work/cert-live/cert.pem.tmp"
cp "$work/cert-src/key-v2.pem" "$work/cert-live/key.pem.tmp"
chmod 0644 "$work/cert-live/cert.pem.tmp" "$work/cert-live/key.pem.tmp"
mv "$work/cert-live/cert.pem.tmp" "$work/cert-live/cert.pem"
mv "$work/cert-live/key.pem.tmp" "$work/cert-live/key.pem"
docker kill -s SIGHUP "$name-srv" >/dev/null
printf 'rotated\n' >"$work/sync/rotated"

rot_rc=$(docker wait "$name-rot")
docker logs "$name-rot"
if [ "$rot_rc" -ne 0 ]; then
	echo "dot-doh [cert-rotate]: failed with exit code $rot_rc" >&2
	exit 1
fi
docker rm -f -v "$name-rot" >/dev/null

# ==============================================================================
# SCENARIO 4: /metrics, query.log, DoT/DoH rate limits & DoT connection limit
# ==============================================================================
echo "dot-doh: === Scenario 4: /metrics, query.log, rate limits & DoT connection limit ==="

run docker run --rm --pull never --name "$name-metrics" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	"$image" /dotdoh check-metrics -metrics http://dot.test:2055

sleep 0.5
run docker exec "$name-srv" /dotdoh check-qlog -file /data/logs/query.log

docker rm -f -v "$name-srv" "$name-proxy" >/dev/null

# Dedicated rate-limited server for DoT/DoH rate-limit and DoT per-source connection limit proofs.
docker volume create "$name-limit" >/dev/null
docker run -d --pull never --name "$name-limit" --network "$net" --network-alias limit.test \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-limit:/data" -v "$work/cert-src:/cert:ro" \
	-e UDNS_SERVER_NAME=limit.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_DOT_LISTEN=:2853 \
	-e UDNS_DOH_ENABLED=true \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_DNS_RATE_LIMIT=5 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=10 \
	"$image" /udns-server serve >/dev/null
wait_ready "$name-limit"

run docker run --rm --pull never --name "$name-limit-chk" --network "$net" --ipc none \
	--user 10001:10001 --read-only --cap-drop ALL --security-opt no-new-privileges \
	--memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	-v "$work/cert-src:/cert:ro" \
	"$image" /dotdoh check-limits \
	-dns limit.test:2053 -dot limit.test:2853 -doh https://limit.test:2443/dns-query \
	-metrics http://limit.test:2055 -tls-host limit.test -ca /cert/ca.pem

echo "dot-doh: passed"
