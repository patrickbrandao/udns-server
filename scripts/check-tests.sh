#!/bin/sh
# Runs the Go tests with the race detector and a coverage profile twice, at the same time:
# on this machine and on Linux, in a Docker container (specs/002, "Verificação"). The
# product runs only on Linux (D-0027), so code built only for Linux is tested there.
#
# Usage:
#   scripts/check-tests.sh <output dir> <Linux image>
#   scripts/check-tests.sh <output dir> norace <package>
#
# The second form is the step [store-norace] of make check-full: the tests of one package, such as
# internal/store, on this machine only, without the race detector and without coverage, with the same
# limit of time and the same report. On failure, it prints "FAIL [store-norace] ...".
#
# Writes <output dir>/coverage-local.out and <output dir>/coverage-linux.out, read by
# scripts/check-coverage.sh. On failure, prints "FAIL [test] ..." (this machine) or
# "FAIL [test-linux] ..." and exits 1.
#
# Both runs use go test -json. When both finish, test/check/testreport prints each output as
# go test prints it without -v (the result line of each package and the whole output of what
# failed) and lists the tests that were skipped (task 039). A skipped test checks nothing:
# the step fails when a test skips without an entry for that run in scripts/test-skips.txt,
# and when an entry names a run where its test did not skip. It also fails when a package
# with test files passes without running a single test (task 049): a TestMain that exits 0
# without calling m.Run prints "ok" and checks nothing. The runs are named by the GOOS of this
# machine (darwin, linux) and "container". A package that takes longer than test_slow, below, is
# named with its time, and nothing fails: only then is a slow growth of the tests seen (task 107).
#
# The Linux run:
#   - uses the image pinned in the Makefile (GO_LINUX_IMAGE), whose Go version must be the
#     one in go.mod; the image is downloaded on first use;
#   - runs on the native architecture of the Docker engine;
#   - mounts the repository read-only and the module cache of this machine read-only,
#     with GOPROXY=off: the tests never reach the network;
#   - keeps the Go build cache in the Docker volume udns-server-check-cache-<uid>, shared by
#     every working tree, with a limit (volume_limit) kept by test/check/gocache, as that of
#     the cache of this machine (scripts/check-cache.sh; task 069);
#   - runs as an unprivileged user (the uid and gid of the caller, or 65534 for root), so
#     tests of file permissions behave as in production;
#   - offers a tmpfs of 1 MiB on /udns-full to the tests that fill a file system: the test
#     binaries run through scripts/test-exec.sh (go test -exec), which names it in
#     UDNS_TEST_FULL_DIR for TestFileDiskFull of internal/log only.
# Docker must be running: without it the step fails, it is never skipped.
set -eu

step=test
package=
case $#:${2-} in
3:norace)
	step=store-norace
	package=$3
	;;
2:*) ;;
*)
	echo "usage: $0 <output dir> <Linux image> | $0 <output dir> norace <package>" >&2
	exit 2
	;;
esac
out=$1
image=$2

root=$(git rev-parse --show-toplevel)
cd "$root"
mkdir -p "$out"
local_profile=$out/coverage-local.out
linux_profile=$out/coverage-linux.out
local_json=$out/test-local.json
local_err=$out/test-local.err
linux_out=$out/test-linux.out
linux_json=$out/test-linux.json
linux_log=$out/test-linux.log
reporter=$out/testreport
container_gocache=$out/gocache-container
skips=$root/scripts/test-skips.txt

fail_local() {
	printf '\nFAIL [%s] %s\n' "$step" "$1" >&2
	exit 1
}

# The limit of go test for the tests of one package, only to stop a test that never ends: go test
# then fails, with the name of the test and the stack of every goroutine. The default, 10 minutes,
# was too close on a machine that runs the checks of several working trees (task 103). The tests of
# internal/store run one at a time and take about 85 s of CPU. On 8 cores, that took 213 s in this
# script with a load of 26; 265 s with no other package beside it, with a load of 40 to 90; and
# 589 s in a pre-push hook. What stretches them is mostly the rest of the machine, so running this
# machine and Linux in turn, or fewer packages at a time (-p 4), would not take the risk away; the
# first took longer in all, and the second as long. 30 minutes is three times the longest time seen.
# The stage test of the Dockerfile has the same limit (TestStageTimeout, in test/containers).
test_timeout=30m

# A package that takes longer than this is named in the output, and nothing fails. With the limit
# above, one could take three times the work without a sign. The slowest, internal/store, stayed
# under it in all the runs above but the one of the hook, so on a machine with nothing else to do the
# warning says that the tests grew.
test_slow=5m

module=$(go list -m)
hostos=$(go env GOOS)
local_root=""
[ "$(id -u)" -ne 0 ] || local_root=-root
[ -f "$skips" ] || fail_local "$skips is missing: it lists the tests allowed to skip"

build_reporter() {
	rm -f "$reporter"
	go build -o "$reporter" ./test/check/testreport || fail_local "test/check/testreport does not build"
}

# check_local_report <exit code of testreport for the run on this machine>
check_local_report() {
	case $1 in
	0) ;;
	3) fail_local "a test skipped on this machine without an entry in scripts/test-skips.txt, or an entry for this machine did not skip; see the list above" ;;
	4) fail_local "a package with test files passed on this machine without running a single test (NO TESTS above); make its tests run" ;;
	*) fail_local "test/check/testreport could not read the output of go test on this machine (exit code $1)" ;;
	esac
}

# --- The tests of one package without the race detector --------------------------------------
if [ -n "$package" ]; then
	build_reporter
	flags="-shuffle=on -count=1 -timeout=$test_timeout"
	echo "$step: go test $flags ./$package on $hostos/$(go env GOARCH); the output follows when it finishes"
	norace_rc=0
	# shellcheck disable=SC2086 # flags holds several words.
	go test -json $flags "./$package" >"$out/test-norace.json" 2>"$out/test-norace.err" || norace_rc=$?
	cat "$out/test-norace.err"
	norace_report=0
	# shellcheck disable=SC2086 # local_root is empty or -root.
	"$reporter" -run "$hostos" -skips "$skips" -module "$module" -package "$package" -slow "$test_slow" $local_root \
		<"$out/test-norace.json" || norace_report=$?
	[ "$norace_rc" -eq 0 ] || fail_local "the tests of $package failed without the race detector; see the output above"
	check_local_report "$norace_report"
	exit 0
fi

rm -f "$local_profile" "$linux_profile" "$local_json" "$local_err" "$linux_out" "$linux_json" "$linux_log"

fail_linux() {
	printf '\nFAIL [test-linux] %s\n' "$1" >&2
	exit 1
}

# --- Preconditions, checked before any test starts -----------------------------------------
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
build_reporter
CGO_ENABLED=0 GOOS=linux GOARCH="$(docker version --format '{{.Server.Arch}}')" \
	go build -o "$container_gocache" ./test/check/gocache ||
	fail_linux "test/check/gocache does not build for the container"

uid=$(id -u)
gid=$(id -g)
if [ "$uid" -eq 0 ]; then
	uid=65534
	gid=65534
fi
volume=udns-server-check-cache-$uid
volume_limit=4096 # MiB
name=udns-server-check-test-$$

# -count=1: go test never prints the result of an earlier run (-shuffle=on already sees to it),
# so a full cache saves compilations, never a test.
flags="-race -shuffle=on -count=1 -covermode=atomic -timeout=$test_timeout"

# The container writes the go test events to stdout and, after them, the coverage profile
# (its first line is "mode: atomic"; every event is a line starting with "{"), so nothing is
# written to the mounted repository. Messages of the go command go to stderr.
# shellcheck disable=SC2016 # $1 and $rc are expanded by the shell in the container.
linux_script='if [ ! -f /src/go.mod ]; then
	printf "test-linux: %s is not visible in the container; share it with Docker (file sharing settings of Docker Desktop, mounts of Colima)\n" "$1" >&2
	exit 3
fi
'"chown $uid:$gid /gocache /udns-full && setpriv --reuid=$uid --regid=$gid --clear-groups \\
env HOME=/tmp gocache -dir /gocache -limit $volume_limit go test -json -exec 'sh /src/scripts/test-exec.sh' $flags -coverprofile=/tmp/coverage.out ./...;"' rc=$?
if [ "$rc" -eq 0 ]; then cat /tmp/coverage.out; fi
exit "$rc"'

stop() {
	docker rm -f "$name" >/dev/null 2>&1 || true
}
trap 'stop; exit 130' INT TERM

echo "test: go test $flags on $hostos/$(go env GOARCH) and, at the same time, on $platform in $image"
echo "test: the output of both runs follows when they finish"

# shellcheck disable=SC2086 # flags holds several words.
go test -json $flags -coverprofile="$local_profile" ./... >"$local_json" 2>"$local_err" &
local_pid=$!

docker run --rm --init --pull=never --name "$name" --network none \
	-v "$root:/src:ro" -v "$modcache:/gomod:ro" -v "$volume:/gocache" \
	-v "$container_gocache:/usr/local/bin/gocache:ro" \
	--tmpfs /udns-full:rw,noexec,nosuid,nodev,size=1m \
	-w /src -e GOMODCACHE=/gomod -e GOPROXY=off -e GOTOOLCHAIN=local -e GOWORK=off \
	"$image" sh -c "$linux_script" sh "$root" >"$linux_out" 2>"$linux_log" &
linux_pid=$!

local_rc=0
wait "$local_pid" || local_rc=$?
linux_rc=0
wait "$linux_pid" || linux_rc=$?
trap - INT TERM

# The events, then the profile.
sed '/^mode: /,$d' "$linux_out" >"$linux_json"
sed -n '/^mode: /,$p' "$linux_out" >"$linux_profile"

# The output of each run as go test prints it without -v, and the verdict of testreport on
# the skipped tests (its exit code).
printf '\n--- go test on %s/%s (this machine, run %s)\n' "$hostos" "$(go env GOARCH)" "$hostos"
cat "$local_err"
local_report=0
# shellcheck disable=SC2086 # local_root is empty or -root.
"$reporter" -run "$hostos" -skips "$skips" -module "$module" -slow "$test_slow" $local_root <"$local_json" || local_report=$?
printf '\n--- go test on %s (container %s, run container)\n' "$platform" "$image"
cat "$linux_log"
linux_report=0
"$reporter" -run container -skips "$skips" -module "$module" -slow "$test_slow" <"$linux_json" || linux_report=$?

if [ "$local_rc" -ne 0 ]; then
	fail_local "tests failed on this machine; see the output above"
fi
if [ "$linux_rc" -ne 0 ] || [ ! -s "$linux_profile" ]; then
	fail_linux "tests failed on Linux; see the output above"
fi
check_local_report "$local_report"
case $linux_report in
0) ;;
3) fail_linux "a test skipped on Linux without an entry in scripts/test-skips.txt, or an entry for the container did not skip; see the list above" ;;
4) fail_linux "a package with test files passed on Linux without running a single test (NO TESTS above); make its tests run" ;;
*) fail_linux "test/check/testreport could not read the output of go test on Linux (exit code $linux_report)" ;;
esac
