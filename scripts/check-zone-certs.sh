#!/bin/sh
# Step [zone-certs] of `make check-full` (specs/025, D-0074; task 167):
# proves all Phase F23 (Automatic Zone/Record TLS Certificates, Full Asymmetric & PQC Key Vault,
# P2P v5, CLI `cert pull`, Configurable Controls & Zero-Leak) acceptance criteria end-to-end
# against real read-only, non-root udns-server Docker containers (1 CPU / 256 MB each):
#   1. Full ACME DNS-01 issuance against an in-network HTTPS ACME CA (private CA via ca_bundle_file):
#      [zone, *.zone] with 2 simultaneous TXTs preserving external TXT + guaranteed cleanup in a
#      DNSSEC-signed zone, EAB HS256, ACME Profiles ("classic"), ARI RFC 9773, keyChange,
#      revokeCert (keyCompromise + reissue:true), PQC ML-DSA RFC 9881/9964 account + leaf cert,
#      and per-record certificate (mail.<zone>) via RRsetMeta auto_certificate;
#   2. Pre-flight delegation verification (internal iterative resolver with root_hints_file vs
#      configurable resolvers) blocking in waiting_delegation with 0 CA calls before delegation
#      and succeeding immediately after; incompatible CAA -> caa_blocked with 0 CA calls
#      (including ZeroSSL sectigo.com);
#   3. 3-node P2P v5 cluster (1 CPU / 256 MB RAM each): deterministic rendezvous hashing election,
#      quorum enforcement (require_quorum: true), P2P v5 bundle + encrypted private key replication,
#      immediate download on ANY node (incl. non-elected) with SHA256SUMS + ETag/304, cgroup
#      memory.peak <= 256 MiB, and real rolling upgrade tmsoftbrasil/udns-server:0.19.1 (v4) <->
#      current (v5) with 0 invalid_batches and full post-upgrade v5 convergence;
#   4. Manual certificate upload (400-day vault-matched + 7-day imported key), rotate_on_renew
#      false vs true with atomic cert+key binding, PQC & classical vault (ml-dsa-65, slh-dsa-sha2-128f,
#      ml-kem-768, Composite ML-DSA, rsa-4096, ecdsa-p384, ed448) + PKCS#10 CSR + seed/expanded/both
#      export, history listing/download, and retention (90d/5y/30y) with config check + simulated clock;
#   5. Multi-tenant matrix (record_rules mail self-service vs *.zone 403, no-@default 403
#      view_access_denied, viewer download_zone_certificates + certificates allowlist, acme_only 403)
#      and BOTH modes of all 4 configurable controls (keys.require_reauth_for_download,
#      keys.require_encrypted_export, keys.zone_cert_require_special_capability,
#      mcp.zone_certificates_private_key);
#   6. Real CLI `udns-server cert pull` (--once, 0600/0644, SHA256SUMS, --reload-cmd only on change,
#      304 on 2nd call, and --watch live renewal detection);
#   7. Mandatory zero-leak scan across all container stdout/stderr, service/query/debug/audit/access
#      logs, zone history, and /metrics against every private key, passphrase, EAB HMAC, token,
#      password, and master.key.
#
# Usage: scripts/check-zone-certs.sh <output dir>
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
	echo "zone-certs: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/zone-certs.XXXXXX")
id=${work##*/zone-certs.}
name=udns-server-zc-$id
net=$name-net
image=udns-server-zc:$id
image_old_tmp=udns-server-zc-v0191:$id
built_old_tmp=0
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
	if [ "$built_old_tmp" -eq 1 ] && [ -n "$(docker image ls -q "$image_old_tmp")" ]; then
		docker image rm "$image_old_tmp" >/dev/null 2>&1 || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "zone-certs: could not remove all Docker resources for $name" >&2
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
echo "zone-certs: machine: host='$host_os' docker='$docker_info' go='$go_ver' utc='$(date -u +%Y-%m-%dT%H:%M:%SZ)'"

arch=$(docker version --format '{{.Server.Arch}}')
mkdir -p "$work/image/usr/local/bin" "$work/image/data" "$work/pki" "$work/cfg" \
	"$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/usr/local/bin/udns-server" ./cmd/udns-server
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/zonecerts" ./test/zonecerts
go build -o "$work/udns-server-host" ./cmd/udns-server
go build -o "$work/zc-host" ./test/zonecerts
chmod 0755 "$work" "$work/image/usr/local/bin/udns-server" "$work/image/zonecerts" \
	"$work/udns-server-host" "$work/zc-host" "$work/cfg"
chmod 0700 "$work/image/data" "$work/out" "$work/logs-export" "$work/logs-all" "$work/master-keys"

# Dedicated isolated RFC 5737 TEST-NET-2 subnet (198.51.100.0/24) so:
#  - acme.zonecerts.test (198.51.100.10) is reachable for real RFC 9773 ARI GET under anti-SSRF;
#  - dns-mock (198.51.100.11:53) serves root_hints_file iterative referrals + recursive queries;
#  - ns1/ns2/ns3 sit at deterministic IPs (198.51.100.21..23) for NS glue records!
docker network create --subnet 198.51.100.0/24 "$net" >/dev/null

"$work/zc-host" cert -dir "$work/pki" \
	-hosts "acme.zonecerts.test,ns1,ns2,ns3,ns-strict,roll-new,roll-old,localhost,127.0.0.1,198.51.100.10,198.51.100.21,198.51.100.22,198.51.100.23,198.51.100.24,198.51.100.25,198.51.100.26"

case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=10001 --group=10001" ;;
*) owner="--uid 10001 --gid 10001" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" \
	-C "$work/image" usr zonecerts data

docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "zone-certs: failed to import scratch image" >&2
	exit 1
fi

# Resolve v0.19.1 image for real P2P v4 <-> v5 rolling upgrade (prefer local tmsoftbrasil/udns-server:0.19.1).
old_ref="tmsoftbrasil/udns-server:0.19.1"
old_arch=$(docker image inspect --format '{{.Architecture}}' "$old_ref" 2>/dev/null || true)
if [ "$old_arch" = "$arch" ]; then
	old_image="$old_ref"
	echo "zone-certs: using local release image $old_image ($old_arch) for v0.19.1 (v4) rolling-upgrade peer"
else
	echo "zone-certs: local image $old_ref ($old_arch != $arch) unavailable; building offline fallback from git tag v0.19.1"
	mkdir -p "$work/v0191-src" "$work/v0191-image/usr/local/bin" "$work/v0191-image/data"
	git archive v0.19.1 | tar -xf - -C "$work/v0191-src"
	(cd "$work/v0191-src" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/v0191-image/usr/local/bin/udns-server" ./cmd/udns-server)
	chmod 0755 "$work/v0191-image/usr/local/bin/udns-server"
	chmod 0700 "$work/v0191-image/data"
	# shellcheck disable=SC2086 # Two or four words.
	COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image-old.tar" \
		-C "$work/v0191-image" usr data
	docker_import_old() { exec docker import "$work/image-old.tar" "$image_old_tmp" >"$work/import-old.log" 2>&1; }
	if ! run docker_import_old; then
		cat "$work/import-old.log" >&2
		echo "zone-certs: failed to import v0.19.1 fallback image" >&2
		exit 1
	fi
	old_image="$image_old_tmp"
	built_old_tmp=1
fi

for v in ns1 ns2 ns3 strict rollnew rollold; do
	docker volume create "$name-$v" >/dev/null
done

# Ephemeral runtime secrets (never versioned or logged).
boot_pass="ZCertBoot-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
perm_pass="ZCertPerm-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
strict_boot="ZCStrictB-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
strict_perm="ZCStrictP-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_boot="ZCRollB-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
roll_perm="ZCRollP-$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
sync_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
roll_secret=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
eab_kid="zc-eab-kid-01"
eab_hmac=$(od -An -N 24 -tx1 /dev/urandom | tr -d ' \n' | base64 | tr '+/' '-_' | tr -d '=\n')

# Custom root.hints pointing iterative DelegationChecker to dns-mock at 198.51.100.11:53.
cat >"$work/cfg/root.hints" <<'EOF'
.                        3600000      NS    A.ROOT-SERVERS.ZCTEST.
A.ROOT-SERVERS.ZCTEST.   3600000      A     198.51.100.11
EOF
chmod 0644 "$work/cfg/root.hints"

cat >"$work/cfg/cluster.yaml" <<EOF
zone_certificates:
  enabled: true
  default_enabled: false
  default_profile: acme-eab
  default_include_apex: true
  default_include_wildcard: true
  default_key_algorithm: auto
  default_rotate_on_renew: false
  require_quorum: true
  delegation_check:
    mode: disabled
    timeout: 5s
  profiles:
    acme-eab:
      directory: https://acme.zonecerts.test:8443/eab/directory
      email: ops@zonecerts.test
      accept_terms: true
      eab_kid: $eab_kid
      eab_hmac_key: $eab_hmac
      ca_bundle_file: /pki/ca.crt
      acme_profile: classic
      caa_identities:
        - acme.zonecerts.test
      account_key_algorithm: ecdsa-p384
      default_key_algorithm: ecdsa-p384
      ari_enabled: true
      delegation_check:
        mode: disabled
    acme-pqc:
      directory: https://acme.zonecerts.test:8443/pqc/directory
      email: pqc@zonecerts.test
      accept_terms: true
      ca_bundle_file: /pki/ca.crt
      caa_identities:
        - acme.zonecerts.test
      account_key_algorithm: ml-dsa-65
      default_key_algorithm: ml-dsa-65
      pqc_leaf_supported: true
      ari_enabled: false
      delegation_check:
        mode: disabled
    acme-iter:
      directory: https://acme.zonecerts.test:8443/directory
      email: iter@zonecerts.test
      accept_terms: true
      ca_bundle_file: /pki/ca.crt
      caa_identities:
        - acme.zonecerts.test
      account_key_algorithm: ecdsa-p256
      default_key_algorithm: ecdsa-p256
      ari_enabled: false
      delegation_check:
        mode: iterative
        root_hints_file: /cfg/root.hints
        timeout: 5s
    acme-resolvers:
      directory: https://acme.zonecerts.test:8443/directory
      email: resolvers@zonecerts.test
      accept_terms: true
      ca_bundle_file: /pki/ca.crt
      caa_identities:
        - sectigo.com
      account_key_algorithm: ecdsa-p256
      default_key_algorithm: ecdsa-p256
      ari_enabled: false
      delegation_check:
        mode: resolvers
        resolvers:
          - 198.51.100.11:53
        timeout: 5s
EOF
chmod 0644 "$work/cfg/cluster.yaml"

# Verify retention.certificates CLI config validation (90d, 5y, 30y accepted; 89d, 31y refused).
for ok_ret in 90d 5y 30y; do
	if ! UDNS_DATA_DIR="$work/out" UDNS_RETENTION_CERTIFICATES="$ok_ret" "$work/udns-server-host" config check >/dev/null 2>&1; then
		echo "zone-certs: config check unexpectedly rejected valid retention.certificates=$ok_ret" >&2
		exit 1
	fi
done
for bad_ret in 89d 31y; do
	if UDNS_DATA_DIR="$work/out" UDNS_RETENTION_CERTIFICATES="$bad_ret" "$work/udns-server-host" config check >/dev/null 2>&1; then
		echo "zone-certs: config check unexpectedly accepted invalid retention.certificates=$bad_ret" >&2
		exit 1
	fi
done
echo "zone-certs: retention.certificates config bounds verified (90d/5y/30y accepted; 89d/31y refused)"

# Start ACME test CA server (198.51.100.10:8443) and DNS root/TLD/resolver mock (198.51.100.11:53).
docker run -d --pull never --name "$name-acme" --network "$net" --ip 198.51.100.10 --network-alias acme.zonecerts.test \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=1024:2048 \
	-v "$work/pki:/pki:ro" \
	-p 127.0.0.1::8091/tcp \
	"$image" /zonecerts acme-server \
		-listen :8443 -control :8091 \
		-cert /pki/server.crt -key /pki/server.key \
		-ca-cert /pki/ca.crt -ca-key /pki/ca.key \
		-dns-targets "198.51.100.21:53,198.51.100.22:53,198.51.100.23:53,198.51.100.24:53" \
		-eab-kid "$eab_kid" -eab-hmac "$eab_hmac" >/dev/null

docker run -d --pull never --name "$name-dnsmock" --network "$net" --ip 198.51.100.11 --network-alias dnsmock \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--sysctl net.ipv4.ip_unprivileged_port_start=53 \
	--cpus 1 --memory 128m --memory-swap 128m --pids-limit 128 --ulimit nofile=1024:2048 \
	-p 127.0.0.1::8092/tcp \
	"$image" /zonecerts dns-mock -listen :53 -control :8092 >/dev/null

acme_ctrl=$(docker port "$name-acme" 8091/tcp | head -n 1)
dns_ctrl=$(docker port "$name-dnsmock" 8092/tcp | head -n 1)

wait_http_ok() {
	url=$1
	label=$2
	i=0
	while [ "$i" -lt 100 ]; do
		if curl -sf "$url" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.1
		i=$((i + 1))
	done
	echo "zone-certs: $label ($url) did not become ready" >&2
	return 1
}

wait_http_ok "http://$acme_ctrl/healthz" "acme-mock"
wait_http_ok "http://$dns_ctrl/healthz" "dns-mock"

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
	echo "zone-certs: $cname did not become ready" >&2
	return 1
}

export_master_key() {
	cname=$1
	label=$2
	dst="$work/master-keys/$label.key"
	(umask 077 && docker cp "$cname:/data/master.key" "$dst")
	chmod 0600 "$dst"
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
		echo "zone-certs: $label state='$state' (want 'true false')" >&2
		exit 1
	fi
	docker exec "$cname" /zonecerts proc-mem -label "$label" -max-mib 256
}

# Start 3-node P2P v5 cluster (1 CPU / 256 MB RAM each, DNS on port 53 for iterative delegation!).
start_cluster_node() {
	idx=$1
	ip=$2
	node="ns$idx"
	new_group="false"
	peers="ns1:2054"
	if [ "$idx" -eq 1 ]; then
		new_group="true"
		peers=""
	elif [ "$idx" -eq 3 ]; then
		peers="ns1:2054,ns2:2054"
	fi
	docker run -d --pull never --name "$name-$node" --network "$net" --ip "$ip" --network-alias "$node" \
		--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
		--sysctl net.ipv4.ip_unprivileged_port_start=53 \
		--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
		--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
		-v "$name-$node:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
		-p 127.0.0.1::53/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
		-e "UDNS_SERVER_NAME=$node.zonecerts.test" \
		-e UDNS_DATA_DIR=/data \
		-e UDNS_DNS_LISTEN=:53 \
		-e UDNS_HTTP_LISTEN= \
		-e UDNS_HTTPS_LISTEN=:2443 \
		-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
		-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
		-e UDNS_METRICS_LISTEN=:2055 \
		-e UDNS_KEYS_REQUIRE_SPECIAL_TOKEN_CAPABILITY=false \
		-e UDNS_LOG_LEVEL=debug \
		-e UDNS_LOG_SERVICE=stdout,file \
		-e UDNS_LOG_QUERY=file \
		-e UDNS_LOG_DEBUG=file \
		-e UDNS_LOG_FILE_DIR=/data/logs \
		-e UDNS_SYNC_LISTEN=:2054 \
		-e "UDNS_SYNC_ADVERTISE=$node:2054" \
		-e "UDNS_SYNC_PEERS=$peers" \
		-e "UDNS_SYNC_NEW_GROUP=$new_group" \
		-e "UDNS_SYNC_GROUP_SECRET=$sync_secret" \
		-e UDNS_ADMIN_USERNAME=admin \
		-e "UDNS_ADMIN_PASSWORD=$boot_pass" \
		-e UDNS_DNS_RATE_LIMIT=0 \
		-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		"$image" /usr/local/bin/udns-server serve -config /cfg/cluster.yaml >/dev/null
}

echo "zone-certs: starting 3-node P2P v5 cluster (1 CPU / 256 MiB each) + strict-policy node"
start_cluster_node 1 198.51.100.21
wait_ready "$name-ns1"
start_cluster_node 2 198.51.100.22
start_cluster_node 3 198.51.100.23
wait_ready "$name-ns2"
wait_ready "$name-ns3"

# Strict-policy container (standalone N=1, quorum always true at t=0ms) proving all 4 configurable
# controls in strict mode AND deterministic startup ARI RFC 9773 reconcile!
docker run -d --pull never --name "$name-strict" --network "$net" --ip 198.51.100.24 --network-alias ns-strict \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--sysctl net.ipv4.ip_unprivileged_port_start=53 \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-strict:/data" -v "$work/pki:/pki:ro" -v "$work/cfg:/cfg:ro" \
	-p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=ns-strict.zonecerts.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:53 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_KEYS_REQUIRE_REAUTH_FOR_DOWNLOAD=true \
	-e UDNS_KEYS_REQUIRE_ENCRYPTED_EXPORT=true \
	-e UDNS_KEYS_ZONE_CERT_REQUIRE_SPECIAL_CAPABILITY=true \
	-e UDNS_KEYS_REQUIRE_SPECIAL_TOKEN_CAPABILITY=true \
	-e UDNS_MCP_ZONE_CERTIFICATES_PRIVATE_KEY=false \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$strict_boot" \
	"$image" /usr/local/bin/udns-server serve -config /cfg/cluster.yaml >/dev/null
wait_ready "$name-strict"

# Enable timed query-log & debug switches BEFORE secret-bearing operations!
for node in ns1 ns2 ns3 strict; do
	docker exec "$name-$node" /usr/local/bin/udns-server query-log on --hours 1 --json >/dev/null
	docker exec "$name-$node" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null
done

node_ep_json() {
	node=$1
	ip=$2
	dns_port=$3
	cname="$name-$node"
	https_p=$(docker port "$cname" 2443/tcp | head -n 1)
	met_p=$(docker port "$cname" 2055/tcp | head -n 1)
	dns_p=""
	if [ -n "$dns_port" ]; then
		dns_p=$(docker port "$cname" "$dns_port/udp" | head -n 1)
	fi
	printf '{"name":"%s","container":"%s","https_url":"https://%s","dns_addr":"%s","metrics_url":"http://%s","ip":"%s"}' \
		"$node" "$cname" "$https_p" "$dns_p" "$met_p" "$ip"
}

cat >"$work/run-main.json" <<EOF
{
  "nodes": [
    $(node_ep_json ns1 198.51.100.21 53),
    $(node_ep_json ns2 198.51.100.22 53),
    $(node_ep_json ns3 198.51.100.23 53)
  ],
  "strict_node": $(node_ep_json strict 198.51.100.24 ""),
  "acme_control_url": "http://$acme_ctrl",
  "dns_control_url": "http://$dns_ctrl",
  "ca_path": "$work/pki/ca.crt",
  "ca_key_path": "$work/pki/ca.key",
  "udns_bin": "$work/udns-server-host",
  "boot_pass": "$boot_pass",
  "perm_pass": "$perm_pass",
  "strict_boot_pass": "$strict_boot",
  "strict_perm_pass": "$strict_perm",
  "eab_hmac": "$eab_hmac",
  "state_out": "$work/out/state.json",
  "export_dir": "$work/logs-export"
}
EOF
chmod 0600 "$work/run-main.json"

# ==============================================================================
# Scenarios 1, 2, 3a, 4, 5, 6
# ==============================================================================
run "$work/zc-host" run-main -config "$work/run-main.json"

# ==============================================================================
# Scenario 3b/3c: Real Rolling Upgrade tmsoftbrasil/udns-server:0.19.1 (v4) <-> v5
# ==============================================================================
echo "zone-certs: starting real rolling-upgrade pair (roll-new v5 <-> roll-old $old_image v4)"
docker run -d --pull never --name "$name-rollnew" --network "$net" --ip 198.51.100.25 --network-alias roll-new \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-rollnew:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=roll-new.zonecerts.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=roll-new:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$roll_secret" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$roll_boot" \
	"$image" /usr/local/bin/udns-server serve >/dev/null
wait_ready "$name-rollnew"
docker exec "$name-rollnew" /usr/local/bin/udns-server query-log on --hours 1 --json >/dev/null
docker exec "$name-rollnew" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null

docker run -d --pull never --name "$name-rollold" --network "$net" --ip 198.51.100.26 --network-alias roll-old \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	--entrypoint /usr/local/bin/udns-server \
	-v "$name-rollold:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=roll-old.zonecerts.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=roll-old:2054 \
	-e UDNS_SYNC_PEERS=roll-new:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$roll_secret" \
	"$old_image" serve >/dev/null
wait_ready "$name-rollold"
docker exec "$name-rollold" /usr/local/bin/udns-server query-log on --hours 1 --json >/dev/null
docker exec "$name-rollold" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null

write_roll_cfg() {
	rn_https=$(docker port "$name-rollnew" 2443/tcp | head -n 1)
	rn_dns=$(docker port "$name-rollnew" 2053/udp | head -n 1)
	rn_met=$(docker port "$name-rollnew" 2055/tcp | head -n 1)
	ro_https=$(docker port "$name-rollold" 2443/tcp | head -n 1)
	ro_dns=$(docker port "$name-rollold" 2053/udp | head -n 1)
	ro_met=$(docker port "$name-rollold" 2055/tcp | head -n 1)
	cat >"$work/rolling.json" <<EOF
{
  "new_url": "https://$rn_https",
  "old_url": "https://$ro_https",
  "new_dns": "$rn_dns",
  "old_dns": "$ro_dns",
  "new_metrics": "http://$rn_met",
  "old_metrics": "http://$ro_met",
  "ca_path": "$work/pki/ca.crt",
  "ca_key_path": "$work/pki/ca.key",
  "boot_pass": "$roll_boot",
  "perm_pass": "$roll_perm",
  "state_path": "$work/out/state.json",
  "export_dir": "$work/logs-export"
}
EOF
	chmod 0600 "$work/rolling.json"
}

write_roll_cfg
run "$work/zc-host" run-rolling-before -config "$work/rolling.json"

# Capture v0.19.1 logs before in-place upgrade, then replace roll-old with current v5 image on SAME volume!
collect_node_logs "$name-rollold" "rollold-v0191"
docker rm -f "$name-rollold" >/dev/null

docker run -d --pull never --name "$name-rollold" --network "$net" --ip 198.51.100.26 --network-alias roll-old \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-rollold:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=roll-old.zonecerts.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_LOG_LEVEL=debug \
	-e UDNS_LOG_SERVICE=stdout,file \
	-e UDNS_LOG_QUERY=file \
	-e UDNS_LOG_DEBUG=file \
	-e UDNS_LOG_FILE_DIR=/data/logs \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=roll-old:2054 \
	-e UDNS_SYNC_PEERS=roll-new:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$roll_secret" \
	"$image" /usr/local/bin/udns-server serve >/dev/null
wait_ready "$name-rollold"
docker exec "$name-rollold" /usr/local/bin/udns-server query-log on --hours 1 --json >/dev/null
docker exec "$name-rollold" /usr/local/bin/udns-server debug on --hours 1 --json >/dev/null

write_roll_cfg
run "$work/zc-host" run-rolling-after -config "$work/rolling.json"

# ==============================================================================
# Health, cgroup memory.peak <= 256 MiB & Scenario 7 Mandatory ZERO-LEAK Scan
# ==============================================================================
for node in ns1 ns2 ns3 strict rollnew rollold; do
	check_container_healthy "$name-$node" "$node"
	collect_node_logs "$name-$node" "$node"
	export_master_key "$name-$node" "$node"
done

ZC_SECRET_SYNC="$sync_secret" \
	ZC_SECRET_ROLL_SYNC="$roll_secret" \
	ZC_SECRET_EAB_HMAC="$eab_hmac" \
	"$work/zc-host" scan-secrets \
	-state "$work/out/state.json" \
	-dir "$work/logs-all" \
	-dir "$work/logs-export" \
	-master-key "$work/master-keys/ns1.key" \
	-master-key "$work/master-keys/ns2.key" \
	-master-key "$work/master-keys/ns3.key" \
	-master-key "$work/master-keys/strict.key" \
	-master-key "$work/master-keys/rollnew.key" \
	-master-key "$work/master-keys/rollold.key"

echo "zone-certs: passed"
