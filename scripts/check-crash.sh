#!/bin/sh
# Step [crash] of `make check-full` (specs/007, RF-01): a process that writes batches is killed
# with SIGKILL at random moments, hundreds of times, and each batch has to be whole or absent.
#
# Usage: scripts/check-crash.sh <output dir> [<argument of test/crash>...]
#
# Builds test/crash for Linux, where the product runs, and runs it in a container without a
# network, with the data folders in a volume, as the ones of the product. To repeat the steps of
# a run: -seed <seed>, which every run prints. The data folder that a failed run leaves stays in
# <output dir>/crash-failure.<random>, as the killed process left it. A run that is interrupted, or
# that has no time left, fails too, and leaves none.
#
# The image has only test/crash and an empty folder, which gives its owner to the volume of the data.
# docker import makes it, without a build: each run compiles another program, and the build cache of
# Docker would keep them all (task 110).
#
# The container, its volume, the image and the files have names of this run, and are removed when
# it ends, also after a failure or Ctrl-C.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <output dir> [<argument of test/crash>...]" >&2
	exit 2
fi
out=$1
shift

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "crash: Docker is not running (docker info failed)" >&2
	exit 1
fi

work=$(mktemp -d "$out/crash.XXXXXX")
id=${work##*/crash.}
name=udns-server-crash-$id
image=udns-server-crash:$id
child=
clean() {
	trap '' INT TERM
	left=0
	if [ -n "$child" ]; then
		kill "$child" 2>/dev/null || true
		wait "$child" 2>/dev/null || true
	fi
	if [ -n "$(docker ps -aq --filter "name=^$name\$")" ]; then
		# The copy belongs to who runs this, with the modes of the container: the user of the container
		# is nobody of this machine, and could not give a folder that this user removes.
		if docker cp "$name:/data/failure" "$work/failure" >/dev/null 2>&1; then
			mv "$work/failure" "$out/crash-failure.$id"
			echo "crash: the data folder of the failure is in $out/crash-failure.$id" >&2
		fi
		docker rm -f -v "$name" >/dev/null || left=1
	fi
	if [ -n "$(docker image ls -q "$image")" ]; then
		docker image rm "$image" >/dev/null || left=1
	fi
	rm -rf "$work"
	[ "$left" -eq 0 ] || echo "crash: could not remove the container $name or the image $image" >&2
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
mkdir -p "$work/image/data"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$work/image/crash" ./test/crash
chmod 0755 "$work" "$work/image/crash"
chmod 0700 "$work/image/data"

# The numbers of the user of the container, and no name of this machine. ustar has no place for the
# attributes that macOS gives to files.
case $(tar --version 2>&1) in
*"GNU tar"*) owner="--owner=65534 --group=65534" ;;
*) owner="--uid 65534 --gid 65534" ;;
esac
# shellcheck disable=SC2086 # Two or four words.
COPYFILE_DISABLE=1 tar --format ustar --numeric-owner $owner -cf "$work/image.tar" -C "$work/image" crash data
docker_import() { exec docker import "$work/image.tar" "$image" >"$work/import.log" 2>&1; }
if ! run docker_import; then
	cat "$work/import.log" >&2
	echo "crash: the image of test/crash could not be made" >&2
	exit 1
fi

cpus=$(docker info --format '{{.NCPU}}')
[ "$cpus" -le 4 ] || cpus=4
# Without --rm: clean takes the data folder of a failure out of the container, and removes it.
run docker run --init --pull never --name "$name" --network none --ipc none \
	--user 65534:65534 --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
	--cap-drop ALL --security-opt no-new-privileges \
	--cpus "$cpus" --memory 1g --memory-swap 1g --pids-limit 512 --ulimit nofile=4096:8192 \
	--log-driver none -v /data "$image" /crash -dir /data -keep /data/failure "$@"
echo "crash: passed"
