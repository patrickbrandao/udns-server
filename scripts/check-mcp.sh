#!/bin/sh
# Step [mcp] of `make check-full` (specs/010, specs/012, specs/021, specs/022; tasks 180, 115, 119):
# runs an independent Streamable HTTP JSON-RPC 2.0 MCP client against a real udns-server
# container to verify end-to-end:
#   1. Transport & auth enforcement: anonymous, web session cookie, Basic auth, revoked token,
#      unencrypted HTTP (403 insecure_connection), and GET /mcp (405) are all refused;
#   2. Full MCP protocol lifecycle (initialize 2025-03-26 & 2024-11-05, notifications/initialized,
#      ping, tools/list, tools/call across all 24 tools including list_views and all 11 record
#      group tools) with origin="mcp" verified in REST zone and record-group history, confirm guards;
#   3. Prompt-injection isolation: inserting an adversarial TXT record never alters tools/list;
#   4. Complete role matrix across all 6 token roles (viewer, editor, scoped_admin, global_admin,
#      view_editor, acme_only) x all 24 tools + explicit KindGroupPermission & view isolation (D-0067, D-0070).
#
# Usage: scripts/check-mcp.sh <output dir>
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
	echo "mcp: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/mcp.XXXXXX")
id=${work##*/mcp.}
name=udns-server-mcp-$id
net=$name-net
image=udns-server-mcp:$id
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
	[ "$left" -eq 0 ] || echo "mcp: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/pki"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
go build -o "$work/mcp-host" ./test/mcp
chmod 0755 "$work" "$work/image/udns-server" "$work/mcp-host"
chmod 0700 "$work/image/data"

"$work/mcp-host" cert -dir "$work/pki"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "mcp: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
docker volume create "$name-mcp1" >/dev/null

password="McpE2E-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
group_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

docker run -d --pull never --name "$name-mcp1" --network "$net" --network-alias mcp1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mcp1:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2080/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=mcp1.mcp.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN=:2080 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=mcp1:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	"$image" /udns-server serve >/dev/null

met_p=$(docker port "$name-mcp1" 2055/tcp | head -n 1)
i=0
ready=0
while [ "$i" -lt 120 ]; do
	if [ -n "$met_p" ] && curl -sf "http://$met_p/readyz" >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ "$ready" -ne 1 ]; then
	docker logs "$name-mcp1" 2>&1 | tail -n 30 >&2
	echo "mcp: $name-mcp1 did not become ready" >&2
	exit 1
fi

mcp1_http=$(docker port "$name-mcp1" 2080/tcp | head -n 1)
mcp1_https=$(docker port "$name-mcp1" 2443/tcp | head -n 1)

run "$work/mcp-host" run \
	-https "https://$mcp1_https" \
	-http "http://$mcp1_http" \
	-ca "$work/pki/ca.crt" \
	-user admin \
	-pass "$password"

state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-mcp1")
if [ "$state" != "true false" ]; then
	docker logs "$name-mcp1" 2>&1 | tail -n 30 >&2
	echo "mcp: $name-mcp1 state after run is '$state' (want 'true false')" >&2
	exit 1
fi

echo "mcp: passed"
