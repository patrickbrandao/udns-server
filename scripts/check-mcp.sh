#!/bin/sh
# Step [mcp] of `make check-full` (specs/010, specs/012, specs/020-025; tasks 180, 115, 119, 130, 140, 149, 167):
# runs an independent Streamable HTTP JSON-RPC 2.0 MCP client against real udns-server
# containers (across all 3 mcp.key_management modes: disabled, lifecycle default, and full,
# plus mcp.zone_certificates_private_key=false) to verify end-to-end:
#   1. Transport & auth enforcement: anonymous, web session cookie, Basic auth, revoked token,
#      unencrypted HTTP (403 insecure_connection), and GET /mcp (405) are all refused;
#   2. Full MCP protocol lifecycle (initialize 2025-03-26 & 2024-11-05, notifications/initialized,
#      ping, tools/list, tools/call across all 73 tools: 24 core/view/record-group tools + 2 F22
#      navigation tools [get_domain_tree, search_records] + 20 F20 private-key tools + 5 F21
#      $GENERATE tools + 22 F23 zone-certificate & PQC managed-key tools), numbered pagination &
#      limit="all" in list_zones/list_records, and origin="mcp" verified in REST history/audit;
#   3. All 3 mcp.key_management modes (disabled=57, lifecycle=70, full=73, export_only=60),
#      mcp.zone_certificates_private_key (true=73 vs false=71), token capabilities (manage_keys /
#      export_private_keys / manage_generate / download_zone_certificates), DestructiveHint +
#      confirm_target, and Pragma: no-cache;
#   4. Prompt-injection isolation: inserting an adversarial TXT record never alters tools/list;
#   5. Complete role matrix across all 7 regular token roles + 3 key-capable token roles x all 73
#      tools + explicit KindGroupPermission, view isolation, F22 tree/search isolation,
#      manage_generate, and F23 record_rules self-service & download_zone_certificates (D-0053,
#      D-0067, D-0070, D-0071, D-0072, D-0073, D-0074).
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
mkdir -p "$work/image/data" "$work/pki" "$work/cfg"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/mcp" ./test/mcp
go build -o "$work/mcp-host" ./test/mcp
chmod 0755 "$work" "$work/image/udns-server" "$work/image/mcp" "$work/mcp-host" "$work/cfg"
chmod 0700 "$work/image/data"

"$work/mcp-host" cert -dir "$work/pki"

cat >"$work/cfg/config.yaml" <<'EOF'
zone_certificates:
  enabled: true
  default_enabled: false
  default_profile: mcp-ca
  require_quorum: false
  delegation_check:
    mode: disabled
  profiles:
    mcp-ca:
      directory: https://mcp-acme:8443/directory
      email: ops@mcp.test
      accept_terms: true
      ca_bundle_file: /pki/ca.crt
      caa_identities:
        - mcp-acme.test
      account_key_algorithm: ecdsa-p384
      default_key_algorithm: ecdsa-p384
      ari_enabled: false
EOF
chmod 0644 "$work/cfg/config.yaml"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" udns-server mcp data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "mcp: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
for v in mcp1 mcp-dis mcp-full mcp-nopriv; do
	docker volume create "$name-$v" >/dev/null
done

# Start isolated mock ACME CA container so all 22 F23 MCP tools (including live renew, revoke,
# and roll_zone_acme_account_key) execute against a real TLS ACME server inside the Docker network.
docker run -d --pull never --name "$name-acme" --network "$net" --network-alias mcp-acme \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=1024:2048 \
	-v "$work/pki:/pki:ro" \
	-p 127.0.0.1::8443/tcp \
	"$image" /mcp acme-ca -listen :8443 -cert /pki/server.crt -key /pki/server.key -ca-cert /pki/ca.crt -ca-key /pki/ca.key >/dev/null

acme_port=$(docker port "$name-acme" 8443/tcp | head -n 1)
i=0
while [ "$i" -lt 80 ]; do
	if [ -n "$acme_port" ] && curl -sf --cacert "$work/pki/ca.crt" "https://$acme_port/healthz" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
	i=$((i + 1))
done

password="McpE2E-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
group_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')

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
	echo "mcp: $cname did not become ready" >&2
	return 1
}

# mcp1: default mcp.key_management (lifecycle) + plain HTTP port for 403 insecure_connection proof.
docker run -d --pull never --name "$name-mcp1" --network "$net" --network-alias mcp1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mcp1:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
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
	"$image" /udns-server serve -config /cfg/config.yaml >/dev/null

wait_ready "$name-mcp1"

# mcp-dis: mcp.key_management=disabled peer synced with mcp1.
docker run -d --pull never --name "$name-mcp-dis" --network "$net" --network-alias mcp-dis \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mcp-dis:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
	-p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=mcp-dis.mcp.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_MCP_KEY_MANAGEMENT=disabled \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=mcp-dis:2054 \
	-e UDNS_SYNC_PEERS=mcp1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	"$image" /udns-server serve -config /cfg/config.yaml >/dev/null

# mcp-full: mcp.key_management=full + mcp.zone_certificates_private_key=true peer synced with mcp1.
docker run -d --pull never --name "$name-mcp-full" --network "$net" --network-alias mcp-full \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mcp-full:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
	-p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=mcp-full.mcp.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_MCP_KEY_MANAGEMENT=full \
	-e UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY=true \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=mcp-full:2054 \
	-e UDNS_SYNC_PEERS=mcp1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	"$image" /udns-server serve -config /cfg/config.yaml >/dev/null

# mcp-nopriv: mcp.key_management=full + mcp.zone_certificates_private_key=false peer synced with mcp1.
docker run -d --pull never --name "$name-mcp-nopriv" --network "$net" --network-alias mcp-nopriv \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-mcp-nopriv:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
	-p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=mcp-nopriv.mcp.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_MCP_KEY_MANAGEMENT=full \
	-e UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY=false \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=mcp-nopriv:2054 \
	-e UDNS_SYNC_PEERS=mcp1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	"$image" /udns-server serve -config /cfg/config.yaml >/dev/null

wait_ready "$name-mcp-dis"
wait_ready "$name-mcp-full"
wait_ready "$name-mcp-nopriv"

mcp1_http=$(docker port "$name-mcp1" 2080/tcp | head -n 1)
mcp1_https=$(docker port "$name-mcp1" 2443/tcp | head -n 1)
mcp_dis_https=$(docker port "$name-mcp-dis" 2443/tcp | head -n 1)
mcp_full_https=$(docker port "$name-mcp-full" 2443/tcp | head -n 1)
mcp_nopriv_https=$(docker port "$name-mcp-nopriv" 2443/tcp | head -n 1)

run "$work/mcp-host" run \
	-https "https://$mcp1_https" \
	-https-disabled "https://$mcp_dis_https" \
	-https-full "https://$mcp_full_https" \
	-https-nopriv "https://$mcp_nopriv_https" \
	-http "http://$mcp1_http" \
	-ca "$work/pki/ca.crt" \
	-ca-key "$work/pki/ca.key" \
	-user admin \
	-pass "$password"

for node in mcp1 mcp-dis mcp-full mcp-nopriv; do
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-$node")
	if [ "$state" != "true false" ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "mcp: $name-$node state after run is '$state' (want 'true false')" >&2
		exit 1
	fi
done

echo "mcp: passed"
