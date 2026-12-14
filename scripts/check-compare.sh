#!/bin/sh
# Step [compare] of `make check-full` (specs/005; D-0032): the answers of our server are
# equivalent to the ones of BIND, Knot and NSD, for the zones in test/compare/zones, except for the
# differences that test/compare/accepted.go explains.
#
# Usage: scripts/check-compare.sh <output dir>
#
# Builds test/compare for Linux, and the image with the other servers
# (test/compare/Dockerfile), and runs everything in a single container, without a network: the
# servers listen on its own 127.0.0.1, so nothing is published and no port of this machine is
# used. The first build downloads packages of Debian; the next ones come from the build cache of
# Docker, which nothing here prunes. The container, the image and the files have names of this run,
# and are removed when it ends, also after a failure or Ctrl-C.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <output dir>" >&2
	exit 2
fi
out=$1

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "compare: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/compare.XXXXXX")
id=${work##*/compare.}
name=udns-server-compare-$id
image=udns-server-compare:$id
child=
clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	if [ -n "$(docker ps -aq --filter "name=^$name\$")" ]; then
		docker rm -f "$name" >/dev/null || left=1
	fi
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "compare: could not remove the container $name or the image $image" >&2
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
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/compare" ./test/compare
chmod 0755 "$work" "$work/compare"

echo "compare: building the image of the other servers (its output is shown only when it fails)"
# From the standard input: there is no build context, so nothing of the repository goes in.
docker_build() { exec docker build --progress plain --load --target servers -t "$image" - <test/compare/Dockerfile >"$work/build.log" 2>&1; }
if ! run docker_build; then
	cat "$work/build.log" >&2
	echo "compare: the image of test/compare/Dockerfile could not be built" >&2
	exit 1
fi

cpus=$(docker info --format '{{.NCPU}}')
[ "$cpus" -le 4 ] || cpus=4
run docker run --rm --init --pull never --name "$name" --network none --ipc none \
	--user 65534:65534 --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
	--cap-drop ALL --security-opt no-new-privileges \
	--cpus "$cpus" --memory 1g --memory-swap 1g --pids-limit 512 --ulimit nofile=4096:8192 \
	--log-driver none -v "$work/compare:/compare:ro" "$image" /compare
echo "compare: passed"
