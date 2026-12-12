#!/bin/sh
# Proves that the step [containers] of `make check-full` (task 022) fails, naming the
# defect, when a limit or a protection of the containers is removed.
#
# Usage: sh test/check/selftest-containers.sh   (also run by make check-selftest)
#
# Works on a scratch copy of the files Git would version, so the repository is never
# touched. Each case starts from a clean copy, injects one defect and runs
# `make containers`, which must stop with "FAIL [containers]" and name the defect. The
# step passing on the unchanged repository is proven by `make check-full` itself. Needs
# Go, Git and Docker running; each case takes from a few seconds (static checks) to about a
# minute (image build).
#
# SELFTEST_KEEP=1 keeps the scratch copy.
set -eu

root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
keep=${SELFTEST_KEEP:-}
cleanup() {
	if [ -n "$keep" ]; then
		echo "selftest-containers: scratch copy kept in $work"
	else
		chmod -R u+w "$work" 2>/dev/null || true
		rm -rf "$work"
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

copy=$work/repo
mkdir -p "$copy"
echo "selftest-containers: copying the repository to $copy"
cd "$root"
git ls-files -z --cached --others --exclude-standard |
	xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh |
	while IFS= read -r f; do
		mkdir -p "$copy/$(dirname "$f")"
		cp -p "$f" "$copy/$f"
	done

cd "$copy"
git init -q -b main
git config user.name "selftest"
git config user.email "selftest@example.invalid"
git config commit.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
log=$work/containers.log

reset_copy() {
	git reset -q --hard "$base"
	git clean -q -fdx -e .cache
}

# expect_fail <case> <text>: make containers must fail at [containers] and its output must
# contain <text> (a fixed string).
expect_fail() {
	name=$1
	text=$2
	if make --no-print-directory containers >"$log" 2>&1; then
		echo "selftest-containers: FAIL $name: make containers passed"
		failures=$((failures + 1))
	elif ! grep -q '^FAIL \[containers\]' "$log" || ! grep -qF -- "$text" "$log"; then
		echo "selftest-containers: FAIL $name: make containers failed, but not at [containers] with \"$text\"; last lines:"
		tail -n 25 "$log" | sed 's/^/    | /'
		failures=$((failures + 1))
	else
		echo "selftest-containers: ok   $name:"
		grep -F -- "$text" "$log" | head -n 3 | cut -c1-200 | sed 's/^/    | /'
	fi
	reset_copy
}

# edit <file> <sed expression> changes a file of the copy, and fails the case when nothing
# changed.
edit() {
	cp "$1" "$work/before"
	sed "$2" "$work/before" >"$1"
	if cmp -s "$1" "$work/before"; then
		echo "selftest-containers: the expression $2 did not change $1" >&2
		exit 1
	fi
}

compose=deploy/dev/docker-compose.yml

edit "$compose" '/pids_limit:/d'
expect_fail "pids_limit removed from Compose" "pids_limit"

edit "$compose" '/memswap_limit:/d'
expect_fail "memswap_limit removed from Compose (swap allowed)" "memswap_limit"

edit "$compose" '/^  ipc: none/d'
expect_fail "ipc: none removed from Compose" 'ipc = ""'

edit "$compose" 's|/tmp:rw,noexec,nosuid,nodev|/tmp:rw,nosuid,nodev|'
expect_fail "noexec removed from the tmpfs on /tmp" "tmpfs /tmp"

# The Compose files publish the ports on ${DEV_BIND}, set in .env.
edit .env 's|^DEV_BIND=127.0.0.1|DEV_BIND=0.0.0.0|'
expect_fail "ports published on every address" 'want 127.0.0.1'

edit .env 's|^# UDNS_ADMIN_PASSWORD=$|UDNS_ADMIN_PASSWORD=selftest-password|'
expect_fail "a secret with a value in .env" "UDNS_ADMIN_PASSWORD has a value"

# shellcheck disable=SC2016 # ${UDNS_BACKUP_KEY} is text for sed, not a shell expansion.
edit "$compose" 's|UDNS_BACKUP_KEY: \${UDNS_BACKUP_KEY:?[^}]*}|UDNS_BACKUP_KEY: ${UDNS_BACKUP_KEY}|'
expect_fail "a secret without \${VAR:?message} in Compose" "a secret must be"

edit .dockerignore '/^\*\*\/\*\.\[kK\]\[eE\]\[yY\]$/d'
expect_fail "*.key removed from .dockerignore" "bait.key is ignored by Git but reached the source stage"

edit Dockerfile 's|--chown=0:0 --chmod=0555 /tmp/out/udns-server|--chown=10001:10001 --chmod=0755 /tmp/out/udns-server|'
expect_fail "binary owned by the service user and writable" "/usr/local/bin/udns-server is 0755 owned by 10001:10001"

if [ "$failures" -ne 0 ]; then
	echo "selftest-containers: $failures case(s) failed"
	exit 1
fi
echo "selftest-containers: all cases passed"
