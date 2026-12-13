#!/bin/sh
# Runs a command with the Go cache of the verification (task 069):
#
#   sh scripts/check-cache.sh <command> [arguments...]
#   sh scripts/check-cache.sh -dir     only prints the folder, for who has to know it
#
# make check and make check-full run all their steps through it, and each step runs the go
# command, golangci-lint and govulncheck through it, for when it runs alone (make lint). So
# nothing that only the verification needs goes to the caches in HOME. The cache:
#   - is in .cache/check-cache/ of the main working tree, which Git ignores, whatever working
#     tree the command runs in: all of them share it. .cache/check-cache, when it exists in
#     this working tree, comes first: the pre-push hook (and test/check/selftest.sh) puts a
#     link there, since the clean copy of a commit is a repository of its own;
#   - does not depend on the path of the working tree: every build runs with -trimpath. With
#     the path in the keys, each clean copy of the hook, in a folder with a new name, wrote
#     every package again;
#   - has a limit (limit, below), kept by test/check/gocache, which then runs the command.
#     Removing it at any time, when nothing runs, only makes the next run slower.
# No variable of the environment chooses the folder or the limit: GOCACHE counts only when it
# names the cache that this script would choose, which says that the command already has it.
#
# gocache itself is built with the cache .cache/check-cache/tool/, which holds nothing else.
set -eu

# An exported CDPATH would make cd go to another folder, and print its name.
unset CDPATH

# In MiB. See "The caches of the verification" in docs/development.md.
limit=4096

if [ "$#" -eq 0 ]; then
	echo "usage: $0 <command> [arguments...], or $0 -dir" >&2
	exit 2
fi

case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac

cache=$root/.cache/check-cache
if [ ! -d "$cache" ]; then
	common=$(cd "$root" && git rev-parse --path-format=absolute --git-common-dir) || {
		echo "check-cache: $root is not a Git repository" >&2
		exit 1
	}
	case $common in
	*/.git) cache=${common%/.git}/.cache/check-cache ;;
	esac
	mkdir -p "$cache"
fi
cache=$(cd "$cache" && pwd -P)
if [ "$1" = -dir ]; then
	printf '%s\n' "$cache"
	exit 0
fi

# A step of make check: scripts/check-steps.sh started its make through this script already.
case ${GOCACHE-} in
"$cache"/go-*) exec "$@" ;;
esac

# For this machine, whatever platform the command builds for.
out=$root/.cache/check
mkdir -p "$out"
(cd "$root" && GOOS='' GOARCH='' GOFLAGS='' CGO_ENABLED=0 GOCACHE="$cache/tool" \
	go build -trimpath -buildvcs=false -o "$out/gocache" ./test/check/gocache) || {
	echo "check-cache: test/check/gocache does not build" >&2
	exit 1
}
exec "$out/gocache" -dir "$cache" -limit "$limit" "$@"
