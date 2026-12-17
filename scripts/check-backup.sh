#!/bin/sh
# Step [backup] of `make check-full` (specs/015, specs/003:93-95; task 180):
# runs a real S3-compatible server (VersityGW), a real Pebble ACME CA, and real udns-server
# containers to prove end-to-end:
#   1. Encrypted local backup + real S3 upload (AWS SigV4) via `udns-server backup create`,
#      `backup list`, `backup verify`, and Prometheus backup metrics;
#   2. Independent S3 download + tamper (1-bit ciphertext & header AAD) and wrong-key refusal
#      with zero writes to the target directory (specs/015:60);
#   3. Full `--new-group` restoration using ONLY the S3-downloaded backup and `backup.key`
#      (no old `master.key`), proving new ServerID, identical DNS answers and exact same DNSSEC
#      DS records (NSEC3 & NSEC), restored accounts/tokens/TSIG keys, `--force` guard, and a
#      fresh empty 2nd node (`new2`) joining and synchronizing;
#   4. Single-zone `--zone` restoration after deleting a zone, confirming DNS recovery and
#      group propagation to `new2`;
#   5. Server self-ACME HTTPS certificate issuance against Pebble via BOTH HTTP-01 and
#      TLS-ALPN-01, validating the served HTTPS chains against Pebble's root CA (/roots/0).
#
# Usage: scripts/check-backup.sh <output dir>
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
	echo "backup: Docker is not running (docker info failed)" >&2
	exit 1
fi

# Pinned multi-arch (linux/amd64 + linux/arm64) test images (never part of the product).
VERSITYGW_IMAGE="versity/versitygw@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158"
PEBBLE_IMAGE="ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"

work=$(mktemp -d "$out/backup.XXXXXX")
id=${work##*/backup.}
name=udns-server-backup-$id
net=$name-net
image=udns-server-backup:$id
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
	[ "$left" -eq 0 ] || echo "backup: could not remove all Docker resources for $name" >&2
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
mkdir -p "$work/image/data" "$work/pki" "$work/s3data/udns-backups" "$work/restore" "$work/untouched" "$work/cli"
chmod 0777 "$work/s3data" "$work/s3data/udns-backups" "$work/untouched"

CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/udns-server" ./cmd/udns-server
go build -o "$work/backup-host" ./test/backup
chmod 0755 "$work" "$work/image/udns-server" "$work/backup-host"
chmod 0700 "$work/image/data"

"$work/backup-host" cert -dir "$work/pki"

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
	echo "backup: failed to import scratch image" >&2
	exit 1
fi

docker network create "$net" >/dev/null
for v in orig1 new1 new2 acme-http01 acme-alpn01; do
	docker volume create "$name-$v" >/dev/null
done

# Ephemeral test credentials and encryption keys (never logged or versioned).
password="BkpE2E-$(od -An -N 12 -tx1 /dev/urandom | tr -d ' \n')"
group_secret_orig=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
group_secret_new=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
backup_key=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
wrong_backup_key=$(od -An -N 32 -tx1 /dev/urandom | tr -d ' \n')
s3_access="udnsbkp$(od -An -N 8 -tx1 /dev/urandom | tr -d ' \n')"
s3_secret=$(od -An -N 24 -tx1 /dev/urandom | tr -d ' \n')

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
	echo "backup: $cname did not become ready" >&2
	return 1
}

# --- Start S3-compatible server (VersityGW POSIX mode) ---
docker run -d --name "$name-s3" --network "$net" --network-alias s3 \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 \
	-v "$work/s3data:/s3data" \
	-p 127.0.0.1::7070/tcp \
	-e "ROOT_ACCESS_KEY=$s3_access" \
	-e "ROOT_SECRET_KEY=$s3_secret" \
	"$VERSITYGW_IMAGE" --region us-east-1 --port :7070 posix --nometa /s3data >/dev/null

s3_host=$(docker port "$name-s3" 7070/tcp | head -n 1)
i=0
s3_ok=0
while [ "$i" -lt 80 ]; do
	if [ -n "$s3_host" ] && curl -s -o /dev/null "http://$s3_host/" 2>/dev/null; then
		s3_ok=1
		break
	fi
	sleep 0.25
	i=$((i + 1))
done
if [ "$s3_ok" -ne 1 ]; then
	docker logs "$name-s3" 2>&1 | tail -n 30 >&2
	echo "backup: S3 server (versitygw) did not become ready" >&2
	exit 1
fi

# --- Start origin server (orig1) with local + S3 backup configured ---
docker run -d --pull never --name "$name-orig1" --network "$net" --network-alias orig1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-orig1:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2053/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=orig1.backup.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=orig1:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret_orig" \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	-e "UDNS_BACKUP_KEY=$backup_key" \
	-e UDNS_BACKUP_S3_ENDPOINT=http://s3:7070 \
	-e UDNS_BACKUP_S3_BUCKET=udns-backups \
	-e UDNS_BACKUP_S3_PREFIX=prod \
	-e UDNS_BACKUP_S3_REGION=us-east-1 \
	-e "UDNS_BACKUP_S3_ACCESS_KEY=$s3_access" \
	-e "UDNS_BACKUP_S3_SECRET_KEY=$s3_secret" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-orig1"

orig1_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-orig1")
orig1_https=$(docker port "$name-orig1" 2443/tcp | head -n 1)
orig1_dns=$(docker port "$name-orig1" 2053/udp | head -n 1)
orig1_metrics=$(docker port "$name-orig1" 2055/tcp | head -n 1)

docker exec "$name-orig1" /udns-server status --json >"$work/cli/orig-status.json"
orig_server_id=$("$work/backup-host" check-cli -kind status -file "$work/cli/orig-status.json")

# --- 1. Provision zones (DNSSEC NSEC3 & NSEC), accounts, tokens, TSIG keys on orig1 ---
echo "backup [1/5 provision+backup]: provisioning signed zones, accounts, tokens, TSIG and creating local+S3 backup"
run "$work/backup-host" provision \
	-api "https://$orig1_https" \
	-dns "$orig1_dns" \
	-ca "$work/pki/ca.crt" \
	-user admin -pass "$password" \
	-server-id "$orig_server_id" \
	-out "$work/state.json"

docker exec "$name-orig1" /udns-server backup create --json >"$work/cli/create.json"
create_info=$("$work/backup-host" check-cli -kind create -file "$work/cli/create.json")
local_bkp_path=${create_info%% *}
s3_bkp_key=${create_info#* }

docker exec "$name-orig1" /udns-server backup list --json >"$work/cli/list.json"
run "$work/backup-host" check-cli -kind list -file "$work/cli/list.json"

docker exec "$name-orig1" /udns-server backup verify --json "$local_bkp_path" >"$work/cli/verify.json"
run "$work/backup-host" check-cli -kind verify -file "$work/cli/verify.json"

run "$work/backup-host" check-metrics -metrics "http://$orig1_metrics"

# --- 2. Download backup independently from S3 & prove tamper/wrong-key rejections (zero writes) ---
echo "backup [2/5 s3-tamper]: downloading from S3 independently and proving 1-bit tamper and wrong-key rejections"
run "$work/backup-host" s3-download \
	-endpoint "http://$s3_host" \
	-bucket udns-backups -region us-east-1 \
	-access "$s3_access" -secret "$s3_secret" \
	-key "$s3_bkp_key" \
	-out "$work/restore/from-s3.udns.bak"

run "$work/backup-host" tamper \
	-in "$work/restore/from-s3.udns.bak" \
	-out-body "$work/restore/tampered-body.udns.bak" \
	-out-hdr "$work/restore/tampered-hdr.udns.bak" \
	-out-schema "$work/restore/tampered-schema.udns.bak"

# Verify tampered body, tampered header AAD (CreatedAt), tampered schema version, and wrong key
# are rejected by both verify and restore --new-group without writing.
for bad_case in \
	"tampered-body|/restore/tampered-body.udns.bak|$backup_key" \
	"tampered-hdr|/restore/tampered-hdr.udns.bak|$backup_key" \
	"tampered-schema|/restore/tampered-schema.udns.bak|$backup_key" \
	"wrong-key|/restore/from-s3.udns.bak|$wrong_backup_key"; do
	label=${bad_case%%|*}
	rest=${bad_case#*|}
	bfile=${rest%%|*}
	bkey=${rest#*|}
	if docker run --rm --pull never --user 10001:10001 --read-only --ipc none --cap-drop ALL \
		-v "$work/restore:/restore:ro" \
		-e UDNS_DATA_DIR=/tmp \
		-e "UDNS_BACKUP_KEY=$bkey" \
		"$image" /udns-server backup verify "$bfile" >/dev/null 2>&1; then
		echo "backup: backup verify unexpectedly accepted $label" >&2
		exit 1
	fi
	if docker run --rm --pull never --user 10001:10001 --read-only --ipc none --cap-drop ALL \
		-v "$work/restore:/restore:ro" -v "$work/untouched:/target" \
		-e UDNS_DATA_DIR=/target \
		-e "UDNS_BACKUP_KEY=$bkey" \
		"$image" /udns-server backup restore --new-group "$bfile" >/dev/null 2>&1; then
		echo "backup: backup restore --new-group unexpectedly accepted $label" >&2
		exit 1
	fi
	run "$work/backup-host" tamper -check-empty "$work/untouched"
done
echo "backup: tampered ciphertext, tampered header AAD, and wrong key rejected before any disk write"

# --- 3. Full --new-group restore from S3 backup ONLY (no old master.key) + fresh 2nd node join ---
echo "backup [3/5 new-group]: restoring into fresh new1 (no old master.key) and joining empty new2"
docker run --rm --pull never --user 10001:10001 --read-only --ipc none --cap-drop ALL \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	-v "$name-new1:/data" -v "$work/restore:/restore:ro" \
	-e UDNS_DATA_DIR=/data \
	-e "UDNS_BACKUP_KEY=$backup_key" \
	"$image" /udns-server backup restore --new-group --json /restore/from-s3.udns.bak >"$work/cli/restore-new.json"

new1_server_id=$("$work/backup-host" check-cli -kind restore-new -file "$work/cli/restore-new.json")

# Re-running restore --new-group without --force on non-empty data_dir must fail (specs/015:46).
if docker run --rm --pull never --user 10001:10001 --read-only --ipc none --cap-drop ALL \
	--tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	-v "$name-new1:/data" -v "$work/restore:/restore:ro" \
	-e UDNS_DATA_DIR=/data \
	-e "UDNS_BACKUP_KEY=$backup_key" \
	"$image" /udns-server backup restore --new-group /restore/from-s3.udns.bak >/dev/null 2>&1; then
	echo "backup: restore --new-group without --force on existing data unexpectedly succeeded" >&2
	exit 1
fi

# Start restored new1 (new group secret, no admin password env, fresh ServerID & master.key).
docker run -d --pull never --name "$name-new1" --network "$net" --network-alias new1 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-new1:/data" -v "$work/pki:/pki:ro" -v "$work/restore:/restore:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2053/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=new1.backup.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=new1:2054 \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret_new" \
	-e "UDNS_BACKUP_KEY=$backup_key" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-new1"

# Start completely empty new2 joining the restored new group.
docker run -d --pull never --name "$name-new2" --network "$net" --network-alias new2 \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-new2:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2053/udp -p 127.0.0.1::2053/tcp -p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e UDNS_SERVER_NAME=new2.backup.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN=:2053 \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_CERT_FILE=/pki/server.crt \
	-e UDNS_HTTPS_KEY_FILE=/pki/server.key \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN=:2054 \
	-e UDNS_SYNC_ADVERTISE=new2:2054 \
	-e UDNS_SYNC_PEERS=new1:2054 \
	-e UDNS_SYNC_NEW_GROUP=false \
	-e "UDNS_SYNC_GROUP_SECRET=$group_secret_new" \
	-e UDNS_DNS_RATE_LIMIT=0 \
	-e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-new2"

new1_https=$(docker port "$name-new1" 2443/tcp | head -n 1)
new1_dns=$(docker port "$name-new1" 2053/udp | head -n 1)
new2_https=$(docker port "$name-new2" 2443/tcp | head -n 1)
new2_dns=$(docker port "$name-new2" 2053/udp | head -n 1)

run "$work/backup-host" verify-restored \
	-api "https://$new1_https" -dns "$new1_dns" \
	-peer-api "https://$new2_https" -peer-dns "$new2_dns" \
	-ca "$work/pki/ca.crt" \
	-state "$work/state.json" \
	-new-server-id "$new1_server_id"

# --- 4. Single-zone restore (--zone) after zone deletion + propagation to new2 ---
echo "backup [4/5 zone-restore]: deleting nsec.backup.test, restoring via --zone and verifying group sync"
run "$work/backup-host" delete-zone \
	-api "https://$new1_https" \
	-ca "$work/pki/ca.crt" \
	-state "$work/state.json" \
	-zone nsec.backup.test \
	-dns "$new1_dns,$new2_dns"

docker exec "$name-new1" /udns-server backup restore --zone nsec.backup.test --json /restore/from-s3.udns.bak >"$work/cli/restore-zone.json"
run "$work/backup-host" check-cli -kind restore-zone -file "$work/cli/restore-zone.json"

run "$work/backup-host" verify-zone-restored \
	-dns "$new1_dns,$new2_dns" \
	-state "$work/state.json" \
	-zone nsec.backup.test

# --- 5. Server self-ACME HTTPS issuance against Pebble via HTTP-01 and TLS-ALPN-01 (specs/003:93-95) ---
echo "backup [5/5 self-acme]: proving udns-server HTTPS issuance via HTTP-01 and TLS-ALPN-01 against Pebble"
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$net")
picked=$("$work/backup-host" pick-ips -subnet "$subnet")
http01_ip=${picked%% *}
alpn01_ip=${picked#* }

run "$work/backup-host" setup-selfacme-dns \
	-api "https://$orig1_https" \
	-dns "$orig1_dns" \
	-ca "$work/pki/ca.crt" \
	-state "$work/state.json" \
	-http01-ip "$http01_ip" \
	-alpn01-ip "$alpn01_ip"

docker run -d --name "$name-pebble" --network "$net" --network-alias pebble \
	--read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 \
	-v "$work/pki:/pki:ro" \
	-p 127.0.0.1::14000/tcp -p 127.0.0.1::15000/tcp \
	-e PEBBLE_VA_NOSLEEP=1 \
	-e PEBBLE_WFE_NONCEREJECT=0 \
	"$PEBBLE_IMAGE" -config /pki/pebble-config.json -dnsserver "$orig1_ip:2053" >/dev/null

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
	echo "backup: Pebble did not become ready" >&2
	exit 1
fi

# HTTP-01 server: HTTP listens on Pebble's httpPort (5002), HTTPS on 2443 (Pebble's tlsPort 5001 is closed),
# guaranteeing exclusively HTTP-01 issuance.
docker run -d --pull never --name "$name-acme-http01" --network "$net" --ip "$http01_ip" \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-acme-http01:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::2443/tcp -p 127.0.0.1::2055/tcp \
	-e SSL_CERT_FILE=/pki/ca.crt \
	-e UDNS_SERVER_NAME=http01.selfacme.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN= \
	-e UDNS_HTTP_LISTEN=:5002 \
	-e UDNS_HTTPS_LISTEN=:2443 \
	-e UDNS_HTTPS_ACME_ENABLED=true \
	-e UDNS_HTTPS_ACME_ACCEPT_TERMS=true \
	-e UDNS_HTTPS_ACME_EMAIL=ops@selfacme.test \
	-e UDNS_HTTPS_ACME_DIRECTORY=https://pebble:14000/dir \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	"$image" /udns-server serve >/dev/null

# TLS-ALPN-01 server: HTTP is disabled (empty), HTTPS listens on Pebble's tlsPort (5001),
# guaranteeing exclusively TLS-ALPN-01 issuance.
docker run -d --pull never --name "$name-acme-alpn01" --network "$net" --ip "$alpn01_ip" \
	--user 10001:10001 --read-only --ipc none --cap-drop ALL --security-opt no-new-privileges \
	--tmpfs /run:rw,noexec,nosuid,nodev,size=16m --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
	--cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
	-v "$name-acme-alpn01:/data" -v "$work/pki:/pki:ro" \
	-p 127.0.0.1::5001/tcp -p 127.0.0.1::2055/tcp \
	-e SSL_CERT_FILE=/pki/ca.crt \
	-e UDNS_SERVER_NAME=alpn01.selfacme.test \
	-e UDNS_DATA_DIR=/data \
	-e UDNS_DNS_LISTEN= \
	-e UDNS_HTTP_LISTEN= \
	-e UDNS_HTTPS_LISTEN=:5001 \
	-e UDNS_HTTPS_ACME_ENABLED=true \
	-e UDNS_HTTPS_ACME_ACCEPT_TERMS=true \
	-e UDNS_HTTPS_ACME_EMAIL=ops@selfacme.test \
	-e UDNS_HTTPS_ACME_DIRECTORY=https://pebble:14000/dir \
	-e UDNS_METRICS_LISTEN=:2055 \
	-e UDNS_SYNC_LISTEN= \
	-e UDNS_SYNC_NEW_GROUP=true \
	-e UDNS_ADMIN_USERNAME=admin \
	-e "UDNS_ADMIN_PASSWORD=$password" \
	"$image" /udns-server serve >/dev/null

wait_ready "$name-acme-http01"
wait_ready "$name-acme-alpn01"

http01_https=$(docker port "$name-acme-http01" 2443/tcp | head -n 1)
http01_metrics=$(docker port "$name-acme-http01" 2055/tcp | head -n 1)
alpn01_https=$(docker port "$name-acme-alpn01" 5001/tcp | head -n 1)
alpn01_metrics=$(docker port "$name-acme-alpn01" 2055/tcp | head -n 1)

run "$work/backup-host" verify-selfacme \
	-label http-01 \
	-https "$http01_https" \
	-server-name http01.selfacme.test \
	-metrics "http://$http01_metrics" \
	-pebble-mgmt "https://$pebble_mgmt" \
	-ca "$work/pki/ca.crt"

run "$work/backup-host" verify-selfacme \
	-label tls-alpn-01 \
	-https "$alpn01_https" \
	-server-name alpn01.selfacme.test \
	-metrics "http://$alpn01_metrics" \
	-pebble-mgmt "https://$pebble_mgmt" \
	-ca "$work/pki/ca.crt"

# Verify every udns-server container stayed running without OOMKill.
for node in orig1 new1 new2 acme-http01 acme-alpn01; do
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name-$node")
	if [ "$state" != "true false" ]; then
		docker logs "$name-$node" 2>&1 | tail -n 30 >&2
		echo "backup: $name-$node state after run is '$state' (want 'true false')" >&2
		exit 1
	fi
done

echo "backup: passed"
