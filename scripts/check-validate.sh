#!/bin/sh
# Step [validate] of `make check-full` (specs/005 and 006; D-0032): the binary of the server, with signed
# zones, against programs of other projects that check DNSSEC: dnssec-verify, kzonecheck, ldns-verify-zone,
# delv and unbound. test/compare/validate.go says what is done.
#
# Usage: scripts/check-validate.sh <output dir> [--memory]
#
# With --memory, what runs is not the step, but what docs/dns.md says of the memory of a large signed zone:
# the server alone in containers of 256, 384 and 640 MB, which takes some minutes more.
#
# Builds test/compare and the server for Linux, and the stage validators of test/compare/Dockerfile, and
# runs everything in containers without a network: nothing is asked outside, nothing is published and
# no port of this machine is used. The first build downloads packages of Debian; the next ones come from
# the build cache of Docker, which nothing here prunes. The containers, the volumes, the image and the
# files have names of this run, and are removed when it ends, also after a failure or Ctrl-C.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ "${2---memory}" != --memory ]; then
	echo "usage: $0 <output dir> [--memory]" >&2
	exit 2
fi
out=$1
memory=${2-}

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "validate: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/validate.XXXXXX")
id=${work##*/validate.}
name=udns-server-validate-$id
image=udns-server-validate:$id
child=
clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	# The checker shares the network of the server, so it goes first.
	for c in "$name-check" "$name"; do
		if [ -n "$(docker ps -aq --filter "name=^$c\$")" ]; then
			docker rm -f "$c" >/dev/null || left=1
		fi
	done
	if [ -n "$(docker volume ls -q --filter "name=^$name\$")" ]; then
		docker volume rm "$name" >/dev/null || left=1
	fi
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "validate: could not remove everything named $name or the image $image" >&2
	return "$left"
}
trap 'trap - EXIT; clean || true; exit 130' INT TERM
trap 'rc=$?; trap - EXIT; clean || rc=1; exit "$rc"' EXIT

# In the background: sh runs a trap only when the command in the foreground ends.
run() {
	"$@" &
	child=$!
	run_rc=0
	wait "$child" || run_rc=$?
	child=
	return "$run_rc"
}

arch=$(docker version --format '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/" ./test/compare ./cmd/udns-server
chmod 0755 "$work" "$work/compare" "$work/udns-server"

echo "validate: building the image of the validators (its output is shown only when it fails)"
# From the standard input: there is no build context, so nothing of the repository goes in.
docker_build() { exec docker build --progress plain --load --target validators -t "$image" - <test/compare/Dockerfile >"$work/build.log" 2>&1; }
if ! run docker_build; then
	cat "$work/build.log" >&2
	echo "validate: the image of test/compare/Dockerfile could not be built" >&2
	exit 1
fi

# in_container <name> <options of docker run...>: what every container here has.
in_container() {
	container=$1
	shift
	run docker run --rm --pull never --name "$container" --ipc none --user 65534:65534 --read-only \
		--cap-drop ALL --security-opt no-new-privileges --log-driver none \
		-v "$work/compare:/compare:ro" -v "$work/udns-server:/udns-server:ro" "$@"
}

if [ -z "$memory" ]; then
	cpus=$(docker info --format '{{.NCPU}}')
	[ "$cpus" -le 4 ] || cpus=4
	in_container "$name" --init --network none --tmpfs /tmp:rw,noexec,nosuid,nodev,size=512m \
		--cpus "$cpus" --memory 2g --memory-swap 2g --pids-limit 1024 --ulimit nofile=4096:8192 \
		"$image" /compare validate /udns-server
	echo "validate: passed"
	exit 0
fi

# memory_case <MB> <nsec or nsec3> <nothing, enable or roll>: the last step that fits. The next one has to be
# refused, and the zone has to go on as it is. The password is of a server without a network, for this run.
memory_case() {
	echo "validate: $1 MB, $2: what has to fit: $3"
	docker volume create "$name" >/dev/null
	# The folder of a new volume is of root.
	docker run --rm --pull never --name "$name-check" --network none --log-driver none -v "$name:/data" "$image" chown 65534:65534 /data
	in_container "$name-check" --network none -v "$name:/data" "$image" /compare memory-make /data
	docker run -d --pull never --name "$name" --network none --user 65534:65534 --read-only --cap-drop ALL \
		--security-opt no-new-privileges --cpus 1 --memory "$1m" --memory-swap "$1m" -v "$name:/data" -v "$work/udns-server:/udns-server:ro" \
		-e UDNS_DATA_DIR=/data -e UDNS_DNS_LISTEN=127.0.0.1:5300 -e UDNS_METRICS_LISTEN=127.0.0.1:9153 -e UDNS_HTTP_LISTEN=127.0.0.1:8080 \
		-e UDNS_HTTPS_LISTEN= -e UDNS_SYNC_LISTEN= -e UDNS_DNS_RATE_LIMIT=0 -e UDNS_DNS_RATE_LIMIT_NETWORK=0 \
		-e UDNS_SYNC_NEW_GROUP=true -e UDNS_ADMIN_USERNAME=memory -e "UDNS_ADMIN_PASSWORD=$password" "$image" /udns-server serve >/dev/null
	case_rc=0
	in_container "$name-check" --network "container:$name" --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
		"$image" /compare memory-check "$2" "$3" "$password" 127.0.0.1:5300 127.0.0.1:9153 127.0.0.1:8080 || case_rc=1
	# The server must be the same process from the beginning: the system ends one that takes more.
	state=$(docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name")
	peak=$(docker exec "$name" cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0)
	if [ "$case_rc" -ne 0 ] || [ "$state" != "true false" ]; then
		docker logs "$name" 2>&1 | tail -n 20 >&2
		echo "validate: $1 MB, $2: failed (running, ended for the memory: $state)" >&2
		return 1
	fi
	echo "validate: $1 MB, $2: as it has to be; the container took up to $((peak / 1048576)) MiB, files in cache included"
	docker rm -f "$name" >/dev/null
	docker volume rm "$name" >/dev/null
}
password=$(od -An -N 16 -tx1 /dev/urandom | tr -d ' \n')
memory_case 256 nsec roll
memory_case 256 nsec3 nothing
memory_case 384 nsec3 enable
memory_case 640 nsec3 roll
echo "validate: the cases of memory passed"
