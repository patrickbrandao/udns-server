#!/bin/sh
# Runs the Go tests with the race detector and a coverage profile twice, at the same time:
# on this machine and on Linux, in a Docker container (specs/002, "Verificação"). The
# product runs only on Linux (D-0027), so code built only for Linux is tested there.
#
# Usage: scripts/check-tests.sh <output dir> <Linux image>
#
# Writes <output dir>/coverage-local.out and <output dir>/coverage-linux.out, read by
# scripts/check-coverage.sh. The output of both runs is printed when both finish. On
# failure, prints "FAIL [test] ..." (this machine) or "FAIL [test-linux] ..." and exits 1.
#
# The Linux run:
#   - uses the image pinned in the Makefile (GO_LINUX_IMAGE), whose Go version must be the
#     one in go.mod; the image is downloaded on first use;
#   - runs on the native architecture of the Docker engine;
#   - mounts the repository read-only and the module cache of this machine read-only,
#     with GOPROXY=off: the tests never reach the network;
#   - keeps the Go build cache in the Docker volume udns-server-check-gocache-<uid>;
#   - runs as an unprivileged user (the uid and gid of the caller, or 65534 for root), so
#     tests of file permissions behave as in production.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: $0 <output dir> <Linux image>" >&2
	exit 2
fi
out=$1
image=$2

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
local_profile=$out/coverage-local.out
linux_profile=$out/coverage-linux.out
local_log=$out/test-local.log
linux_log=$out/test-linux.log
rm -f "$local_profile" "$linux_profile" "$local_log" "$linux_log"

fail_linux() {
	printf '\nFAIL [test-linux] %s\n' "$1" >&2
	exit 1
}

# --- Preconditions of the Linux run, checked before any test starts -----------------------
if ! command -v docker >/dev/null 2>&1; then
	fail_linux "docker not found: install Docker; make check runs the tests on Linux in a container"
fi
if ! docker info >/dev/null 2>&1; then
	fail_linux "Docker is not running (docker info failed): start Docker and run make check again"
fi
mod_go=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' go.mod)
case $image in
golang:"$mod_go"-*) ;;
*) fail_linux "GO_LINUX_IMAGE ($image) does not have the Go version of go.mod ($mod_go); update it in the Makefile" ;;
esac
if ! docker image inspect "$image" >/dev/null 2>&1; then
	echo "test-linux: downloading $image (first use only)"
	docker pull -q "$image" >/dev/null || fail_linux "could not download $image"
fi
platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}' 2>/dev/null || echo linux)

# Every module the Linux tests need must be in the local module cache, since the container
# runs with GOPROXY=off. This downloads the missing ones (network, first time only).
GOOS=linux go list -deps -test ./... >/dev/null || fail_linux "go list could not load the packages for Linux"
modcache=$(go env GOMODCACHE)

uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
	uid=65534
	gid=65534
fi
volume=udns-server-check-gocache-$uid
name=udns-server-check-test-$$

flags="-race -shuffle=on -covermode=atomic"

# The container writes the test output to stderr and, at the end, the coverage profile to
# stdout, so nothing is written to the mounted repository.
# shellcheck disable=SC2016 # $rc is expanded by the shell in the container.
linux_script="if [ ! -f /src/go.mod ]; then echo 'test-linux: $root is not visible in the container; \
share it with Docker (file sharing settings of Docker Desktop, mounts of Colima)' >&2; exit 3; fi; \
chown $uid:$gid /gocache && setpriv --reuid=$uid --regid=$gid --clear-groups \
env HOME=/tmp go test $flags -coverprofile=/tmp/coverage.out ./... 1>&2; rc=\$?; \
if [ \$rc -eq 0 ]; then cat /tmp/coverage.out; fi; exit \$rc"

stop() {
	docker rm -f "$name" >/dev/null 2>&1 || true
}
trap 'stop; exit 130' INT TERM

echo "test: go test $flags on $(go env GOOS)/$(go env GOARCH) and, at the same time, on $platform in $image"
echo "test: the output of both runs follows when they finish"

# shellcheck disable=SC2086 # flags holds several words.
go test $flags -coverprofile="$local_profile" ./... >"$local_log" 2>&1 &
local_pid=$!

docker run --rm --init --name "$name" --network none \
	-v "$root:/src:ro" -v "$modcache:/gomod:ro" -v "$volume:/gocache" \
	-w /src -e GOCACHE=/gocache -e GOMODCACHE=/gomod -e GOPROXY=off -e GOTOOLCHAIN=local \
	"$image" sh -c "$linux_script" >"$linux_profile" 2>"$linux_log" &
linux_pid=$!

local_rc=0
wait "$local_pid" || local_rc=$?
linux_rc=0
wait "$linux_pid" || linux_rc=$?
trap - INT TERM

printf '\n--- go test on %s/%s (this machine)\n' "$(go env GOOS)" "$(go env GOARCH)"
cat "$local_log"
printf '\n--- go test on %s (container %s)\n' "$platform" "$image"
cat "$linux_log"

if [ "$local_rc" -ne 0 ]; then
	printf '\nFAIL [test] tests failed on this machine; see the output above\n' >&2
	exit 1
fi
if [ "$linux_rc" -ne 0 ] || [ ! -s "$linux_profile" ]; then
	fail_linux "tests failed on Linux; see the output above"
fi
