#!/bin/sh
# Step [acme] of `make check-full` (specs/013; task 165):
# runs a 2-node synchronized udns-server group (ns1, ns2) and a real Pebble ACME CA configured
# with -dnsserver pointing ONLY to ns2:2053, proving:
#   1. Independent Client 1 (Certbot) obtains a real certificate for api.acme.example and
#      *.api.acme.example via the HTTP API using an acme_only token against ns1, validated by
#      Pebble querying ns2, with full X.509 chain verification against Pebble's root CA;
#   2. Independent Client 2 (lego) obtains a real certificate for tsig.acme.example and
#      *.tsig.acme.example via RFC 2136 DNS UPDATE + acme_only TSIG key against ns1, validated
#      by Pebble querying ns2, with full X.509 chain verification against Pebble's root CA;
#   3. Mandatory negative security tests (specs/013:71-72): acme_only token and TSIG key refuse
#      any name/type outside _acme-challenge TXT under acme_name; unsigned, replayed (UDP+TCP),
#      out-of-window (>300s), and tampered TSIG DNS UPDATE messages are refused.
#
# Usage: scripts/check-acme.sh <output dir>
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
	echo "acme: Docker is not running (docker info failed)" >&2
	exit 1
fi

# Pinned multi-arch (linux/amd64 + linux/arm64) test images (never part of the product).
PEBBLE_IMAGE="ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
CERTBOT_IMAGE="certbot/certbot@sha256:dcbbd3a80e18b7f36b2c901ccacf48902a6403feab191f8cc9807a106bd0b52c"
LEGO_IMAGE="goacme/lego@sha256:0fa29493509862be957ae838f71b1694dc62f57bd39deedad339b9d62d43bbf3"

work=$(mktemp -d "$out/acme.XXXXXX")
id=${work##*/acme.}
name=udns-server-acme-$id
net=$name-net
image=udns-server-acme:$id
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
	[ "$left" -eq 0 ] || echo "acme: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/pki" "$work/hooks" "$work/certbot-etc" "$work/certbot-var" "$work/certbot-log" "$work/lego"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/hooks/acme" ./test/acme
go build -o "$work/acme-host" ./test/acme
chmod 0755 "$work" "$work/image/udns-server" "$work/hooks/acme" "$work/acme-host"
chmod 0700 "$work/image/data"

cat >"$work/hooks/auth.sh" <<'EOF'
#!/bin/sh
exec /hooks/acme hook-auth
EOF
cat >"$work/hooks/cleanup.sh" <<'EOF'
#!/bin/sh
exec /hooks/acme hook-cleanup
EOF
chmod 0755 "$work/hooks/auth.sh" "$work/hooks/cleanup.sh"

"$work/acme-host" cert -dir "$work/pki"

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
	echo "acme: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
docker volume create "$name-ns1" >/dev/null
docker volume create "$name-ns2" >/dev/null

password="AcmeE2E-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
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
	echo "acme: $cname did not become ready" >&2
	return 1
}

# Start ns1 (group founder) and ns2 (synchronized peer queried by Pebble).
docker run -d --pull never --name "$name-ns1" --network "$net" --network-alias ns1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns1:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2053/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=ns1.acme.example \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=ns1:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-ns1"

docker run -d --pull never --name "$name-ns2" --network "$net" --network-alias ns2 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-ns2:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2053/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=ns2.acme.example \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=ns2:2054 \
	-e UDNS_SYNC_PEERS=ns1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-ns2"

ns1_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-ns1")
ns2_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-ns2")
ns1_https=$(docker port "$name-ns1" 2443/tcp | head -n 1)
ns2_https=$(docker port "$name-ns2" 2443/tcp | head -n 1)
ns1_dns_udp=$(docker port "$name-ns1" 2053/udp | head -n 1)
ns1_dns_tcp=$(docker port "$name-ns1" 2053/tcp | head -n 1)
ns2_dns_udp=$(docker port "$name-ns2" 2053/udp | head -n 1)

# Start real Pebble ACME CA configured to resolve DNS-01 challenges EXCLUSIVELY against ns2:2053.
docker run -d --name "$name-pebble" --network "$net" --network-alias pebble \
	--read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 \
	-v "$work/pki:/pki:ro" \
	-p 127.0.0.1::14000/tcp -p 127.0.0.1::15000/tcp \
	-e PEBBLE_VA_NOSLEEP=1 \
	-e PEBBLE_WFE_NONCEREJECT=0 \
	"$PEBBLE_IMAGE" -config /pki/pebble-config.json -dnsserver "$ns2_ip:2053" >/dev/null

pebble_dir=$(docker port "$name-pebble" 14000/tcp | head -n 1)
pebble_mgmt=$(docker port "$name-pebble" 15000/tcp | head -n 1)

i=0
pebble_ok=0
while [ "$i" -lt 80 ]; do
	if curl -sf --cacert "$work/pki/ca.crt" "https://$pebble_dir/dir" >/dev/null 2>&1; then
		pebble_ok=1
		break
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ "$pebble_ok" -ne 1 ]; then
	docker logs "$name-pebble" 2>&1 | tail -n 30 >&2
	echo "acme: Pebble did not become ready" >&2
	exit 1
fi

# Provision zone acme.example, acme_only API token, and acme_only TSIG key on ns1 and confirm sync to ns2.
run "$work/acme-host" setup \
	-ns1 "https://$ns1_https" \
	-ns2 "https://$ns2_https" \
	-ns2-dns "$ns2_dns_udp" \
	-ca "$work/pki/ca.crt" \
	-user admin -pass "$password" \
	-out "$work/creds.json"

json_field() {
	awk -F'"' -v k="$1" '$2 == k { print $4; exit }' "$work/creds.json"
}
api_token=$(json_field api_token)
tsig_key=$(json_field tsig_key)
tsig_secret=$(json_field tsig_secret)

# --- Client 1: Certbot via HTTP API with acme_only token (writes to ns1, Pebble validates on ns2) ---
echo "acme [1/3 certbot-api]: issuing certificate for api.acme.example and *.api.acme.example via HTTP API"
run docker run --rm --name "$name-certbot" --network "$net" \
	-v "$work/pki:/pki:ro" \
	-v "$work/hooks:/hooks:ro" \
	-v "$work/certbot-etc:/etc/letsencrypt" \
	-v "$work/certbot-var:/var/lib/letsencrypt" \
	-v "$work/certbot-log:/var/log/letsencrypt" \
	-e REQUESTS_CA_BUNDLE=/pki/ca.crt \
	-e UDNS_ACME_API=https://ns1:2443 \
	-e "UDNS_ACME_NS2_DNS=$ns2_ip:2053" \
	-e UDNS_ACME_CA=/pki/ca.crt \
	-e UDNS_ACME_ZONE=acme.example \
	-e "UDNS_ACME_TOKEN=$api_token" \
	"$CERTBOT_IMAGE" certonly --non-interactive --agree-tos \
	--email acme-api@acme.example \
	--server https://pebble:14000/dir \
	--manual --preferred-challenges dns \
	--manual-auth-hook /hooks/auth.sh \
	--manual-cleanup-hook /hooks/cleanup.sh \
	-d api.acme.example -d '*.api.acme.example'

run "$work/acme-host" verify-cert \
	-label certbot-api \
	-cert "$work/certbot-etc/live/api.acme.example/fullchain.pem" \
	-pebble-mgmt "https://$pebble_mgmt" \
	-ca "$work/pki/ca.crt" \
	-sans "api.acme.example,*.api.acme.example" \
	-cleanup-fqdn "_acme-challenge.api.acme.example." \
	-dns "$ns1_dns_udp,$ns2_dns_udp"

# --- Client 2: lego via RFC 2136 DNS UPDATE + TSIG acme_only key (writes to ns1, Pebble validates on ns2) ---
echo "acme [2/3 lego-tsig]: issuing certificate for tsig.acme.example and *.tsig.acme.example via DNS UPDATE + TSIG"
run docker run --rm --name "$name-lego" --network "$net" \
	-v "$work/pki:/pki:ro" \
	-v "$work/lego:/out" \
	-e LEGO_CA_CERTIFICATES=/pki/ca.crt \
	-e "RFC2136_NAMESERVER=$ns1_ip:2053" \
	-e "RFC2136_TSIG_KEY=$tsig_key" \
	-e "RFC2136_TSIG_SECRET=$tsig_secret" \
	-e RFC2136_TSIG_ALGORITHM=hmac-sha256. \
	-e RFC2136_PROPAGATION_TIMEOUT=30 \
	-e RFC2136_POLLING_INTERVAL=1 \
	-e RFC2136_SEQUENCE_INTERVAL=1 \
	"$LEGO_IMAGE" run --path /out --accept-tos \
	--email acme-tsig@acme.example \
	--server https://pebble:14000/dir \
	--dns rfc2136 --dns.resolvers "$ns2_ip:2053" --dns.propagation.disable-ans \
	--domains tsig.acme.example --domains '*.tsig.acme.example'

run "$work/acme-host" verify-cert \
	-label lego-tsig \
	-cert "$work/lego/certificates/tsig.acme.example.crt" \
	-pebble-mgmt "https://$pebble_mgmt" \
	-ca "$work/pki/ca.crt" \
	-sans "tsig.acme.example,*.tsig.acme.example" \
	-cleanup-fqdn "_acme-challenge.tsig.acme.example." \
	-dns "$ns1_dns_udp,$ns2_dns_udp"

# --- Negative security checks (specs/013:71-72) ---
echo "acme [3/3 negative]: verifying acme_only scope enforcement and TSIG replay/clock/MAC rejections"
run "$work/acme-host" negative \
	-ns1 "https://$ns1_https" \
	-ns1-dns-udp "$ns1_dns_udp" \
	-ns1-dns-tcp "$ns1_dns_tcp" \
	-ca "$work/pki/ca.crt" \
	-creds "$work/creds.json"

# Verify both udns-server nodes stayed healthy without OOMKill.
for node in ns1 ns2; do
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-$node")
	if [ "$state" != "true false" ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "acme: $name-$node state after run is '$state' (want 'true false')" >&2
		exit 1
	fi
done

echo "acme: passed"
