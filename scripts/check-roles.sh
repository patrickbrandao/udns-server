#!/bin/sh
# Step [roles] of `make check-full` (specs/003, specs/009, specs/010; task 131):
# runs the real udns-server binary in a 1 CPU / 256 MB Docker container behind a real HTTP
# reverse proxy, checking:
#   - login refusal on the published Docker HTTP port (plain and with forged X-Forwarded-Proto);
#   - all HTTP/HTTPS/proxy transport modes;
#   - %2F and %5C047 URL handling behind the real reverse proxy (RFC 2317);
#   - the complete role matrix derived directly from openapi.yaml (any new route without a row fails);
#   - X-UDNS-Account, CSRF header, and ACME-only token enforcement;
#   - 100 simultaneous logins under the automatic memory limit (with concurrent DNS queries).
#
# Usage: scripts/check-roles.sh <output dir> [<extra args for roles run>...]
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <output dir> [<extra args for roles run>...]" >&2
	exit 2
fi
out=$1
shift

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "roles: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/roles.XXXXXX")
id=${work##*/roles.}
name=udns-server-roles-$id
net=$name-net
image=udns-server-roles:$id
child=

clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	for c in "$name-client" "$name-proxy" "$name-server" "$name-init"; do
		if [ -n "$(docker ps -aq --filter "name=^$c\$")" ]; then
			docker rm -f -v "$c" >/dev/null 2>&1 || left=1
		fi
	done
	if [ -n "$(docker network ls -q --filter "name=^$net\$")" ]; then
		docker network rm "$net" >/dev/null 2>&1 || left=1
	fi
	if [ -n "$(docker volume ls -q --filter "name=^$name\$")" ]; then
		docker volume rm "$name" >/dev/null 2>&1 || left=1
	fi
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "roles: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/cert"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/roles" ./test/roles
go build -o "$work/roles-host" ./test/roles
cp openapi.yaml "$work/image/openapi.yaml"
chmod 0755 "$work" "$work/image/udns-server" "$work/image/roles" "$work/roles-host"
chmod 0644 "$work/image/openapi.yaml"
chmod 0700 "$work/image/data"

"$work/roles-host" cert -dir "$work/cert" -hosts "server,127.0.0.1,localhost"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server roles openapi.yaml data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "roles: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
docker volume create "$name" >/dev/null

# Start the real HTTP/HTTPS reverse proxy first so we know its exact IP for UDNS_TRUSTED_PROXIES.
docker run -d --pull never --name "$name-proxy" --network "$net" --network-alias proxy \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=4096:8192 \
	"$image" /roles proxy -https :8443 -http :8080 -upstream http://server:2080 >/dev/null

proxy_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-proxy")
if [ -z "$proxy_ip" ]; then
	echo "roles: could not determine reverse proxy IP" >&2
	exit 1
fi

password=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')

# Start the real udns-server container with specs/003 limits (1 CPU, 256 MB, read-only root, no root).
docker run -d --pull never --name "$name-server" --network "$net" --network-alias server \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name:/data" -v "$work/cert:/cert:ro" \
	-p 127.0.0.1::2080 -p 127.0.0.1::2443 \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN=:2080 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/cert/cert.pem \
	-e UDNS_HTTPS_KEY_FILE=/cert/key.pem \
	-e UDNS_METRICS_LISTEN=127.0.0.1:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	-e "UDNS_TRUSTED_PROXIES=$proxy_ip/32" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

# Wait until udns-server is ready.
ready=0
i=0
while [ "$i" -lt 120 ]; do
	if docker exec "$name-server" /udns-server healthcheck -metrics-listen 127.0.0.1:2055 >/dev/null 2>&1 || \
		docker exec "$name-server" /udns-server healthcheck >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ "$ready" -ne 1 ]; then
	docker logs "$name-server" 2>&1 | tail -n 30 >&2
	echo "roles: udns-server did not become healthy" >&2
	exit 1
fi

host_http=$(docker port "$name-server" 2080/tcp | head -n 1)
host_https=$(docker port "$name-server" 2443/tcp | head -n 1)
if [ -z "$host_http" ] || [ -z "$host_https" ]; then
	echo "roles: could not read published ports of $name-server" >&2
	exit 1
fi

# 1. Verify login via the published Docker HTTP port is refused (plain and with forged headers).
run "$work/roles-host" check-published -http "http://$host_http" -https "https://$host_https" -user admin -pass "$password"

# 2. Run the full end-to-end suite (transport modes, %2F behind proxy, role matrix from openapi.yaml,
#    X-UDNS-Account, and 100 simultaneous logins burst) over the Docker network.
run docker run --rm --pull never --name "$name-client" --network "$net" \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 2 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	"$image" /roles run \
	-contract /openapi.yaml \
	-proxy-https https://proxy:8443 \
	-proxy-http http://proxy:8080 \
	-direct-http http://server:2080 \
	-direct-https https://server:2443 \
	-dns server:2053 \
	-user admin -pass "$password" "$@"

# 3. Verify udns-server survived without OOMKill and report memory usage.
state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-server")
docker exec "$name-server" /roles proc-mem || true
if [ "$state" != "true false" ]; then
	docker logs "$name-server" 2>&1 | tail -n 30 >&2
	echo "roles: server state after run is '$state' (want 'true false')" >&2
	exit 1
fi
echo "roles: passed"
