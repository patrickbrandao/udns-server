#!/bin/sh
# Step [orphans] of `make check` (tasks 031 and 065): every Go file that Git would version
# must be built by at least one of the Linux platforms that make check builds, lints and tests.
# A file that none of them builds (behind //go:build integration or !linux, named
# *_freebsd.go, *_windows.go or *_darwin.go) is never compiled, linted, tested nor measured
# by make check on a Linux machine, so a defect in it passes every other step there. The
# product runs only on Linux (D-0027).
#
# Usage: scripts/check-go-files.sh
#
# The platforms, as the other steps build them on every machine:
#   - linux/amd64 and linux/arm64 with CGO_ENABLED=0: compile, lint and build;
#   - linux on the architecture of this machine, with cgo and the race build tag: the Linux
#     tests run with -race in a container that uses the architecture of the Docker engine,
#     normally the one of this machine.
# What only this machine builds (its own lint and tests, with its default cgo setting, with
# and without -race) does not count, whatever its system is: such a file would pass here and
# fail on a machine with another system. It is listed only to say so in the message. Code for
# another system goes in a file that Linux builds too (see test/containers/probe/ipc.go).
#
# For each platform, `go list ./...` gives the Go files of each package and of its tests
# (GoFiles, CgoFiles, TestGoFiles, XTestGoFiles). A versioned file in none of the lists
# fails the step, which prints it and says whether only this machine builds it or a build
# constraint excludes it everywhere. Folders that ./... skips (testdata, names starting with
# . or _, nested modules) are reported too: nothing in them is checked.
#
# The exceptions below are files that no checked platform builds, accepted only until the
# task that removes them is done. Each has a reason and a task. An exception that is no
# longer needed (the file is built or gone) fails the step too, so the list only shrinks.
set -eu

# One path per line, relative to the repository root.
exceptions='
'

if [ "$#" -ne 0 ]; then
	echo "usage: $0" >&2
	exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The Go files Git would version: tracked or new, not ignored, not deleted. The same list
# as the step [fmt].
# Written to a file first, so that a failure of git fails the step.
if ! git ls-files -z --cached --others --exclude-standard -- '*.go' >"$work/ls"; then
	echo "orphans: git ls-files failed" >&2
	exit 1
fi
xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh <"$work/ls" |
	LC_ALL=C sort -u >"$work/versioned"

if [ ! -s "$work/versioned" ]; then
	echo "orphans: no Go files"
	exit 0
fi

hostos=$(go env GOOS)
hostarch=$(go env GOARCH)

# shellcheck disable=SC2016 # The template is for go list, not for the shell.
built='{{$d := .Dir}}{{range .GoFiles}}{{$d}}/{{.}}
{{end}}{{range .CgoFiles}}{{$d}}/{{.}}
{{end}}{{range .TestGoFiles}}{{$d}}/{{.}}
{{end}}{{range .XTestGoFiles}}{{$d}}/{{.}}
{{end}}'
# shellcheck disable=SC2016
ignored='{{$d := .Dir}}{{range .IgnoredGoFiles}}{{$d}}/{{.}}
{{end}}'

# list <label> <template> <output> <env assignments and go list flags...>
list() {
	label=$1
	template=$2
	output=$3
	shift 3
	if ! env "$@" -f "$template" ./... >>"$output" 2>"$work/err"; then
		cat "$work/err" >&2
		echo "orphans: go list failed for $label" >&2
		exit 1
	fi
}

: >"$work/built.abs"
: >"$work/ignored.abs"
: >"$work/here.abs"
for spec in \
	"linux/amd64|GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list" \
	"linux/arm64|GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go list" \
	"linux/$hostarch with -race (Linux tests)|GOOS=linux GOARCH=$hostarch CGO_ENABLED=1 go list -tags=race"; do
	label=${spec%%|*}
	# shellcheck disable=SC2086 # The command is split into words on purpose.
	list "$label" "$built" "$work/built.abs" ${spec#*|}
	# shellcheck disable=SC2086
	list "$label" "$ignored" "$work/ignored.abs" ${spec#*|}
	echo "orphans: listed the files built for $label"
done
list "$hostos/$hostarch (this machine)" "$built" "$work/here.abs" go list
list "$hostos/$hostarch with -race (local tests)" "$built" "$work/here.abs" go list -tags=race

# go list prints absolute paths; the paths of Git are relative to the root.
to_relative() {
	while IFS= read -r p; do
		case $p in
		"$root"/*) printf '%s\n' "${p#"$root"/}" ;;
		*)
			printf 'orphans: go list gave %s, outside %s\n' "$p" "$root" >&2
			exit 1
			;;
		esac
	done
}
to_relative <"$work/built.abs" | LC_ALL=C sort -u >"$work/built"
to_relative <"$work/here.abs" | LC_ALL=C sort -u >"$work/here"
to_relative <"$work/ignored.abs" | LC_ALL=C sort -u >"$work/ignored"

printf '%s\n' "$exceptions" | sed '/^$/d' | LC_ALL=C sort -u >"$work/exceptions"

LC_ALL=C comm -23 "$work/versioned" "$work/built" >"$work/orphans"
LC_ALL=C comm -23 "$work/orphans" "$work/exceptions" >"$work/unexpected"
LC_ALL=C comm -13 "$work/orphans" "$work/exceptions" >"$work/stale"

rc=0
if [ -s "$work/unexpected" ]; then
	echo "orphans: these Go files are built by none of the checked Linux platforms:" >&2
	while IFS= read -r f; do
		if grep -qxF -- "$f" "$work/here"; then
			printf '  %s (only this machine, %s, builds it)\n' "$f" "$hostos/$hostarch" >&2
		elif grep -qxF -- "$f" "$work/ignored"; then
			printf '  %s (a build constraint excludes it on every checked platform)\n' "$f" >&2
		else
			printf '  %s (go list ./... does not see its folder)\n' "$f" >&2
		fi
	done <"$work/unexpected"
	echo "orphans: the product runs only on Linux (D-0027): build each file for Linux, or remove it" >&2
	rc=1
fi
if [ -s "$work/stale" ]; then
	echo "orphans: these exceptions of scripts/check-go-files.sh are no longer needed (the file is built or gone); remove them:" >&2
	sed 's/^/  /' "$work/stale" >&2
	rc=1
fi
if [ "$rc" -ne 0 ]; then
	exit 1
fi
if [ -s "$work/exceptions" ]; then
	echo "orphans: built by no checked platform, accepted until their task is done:"
	sed 's/^/  /' "$work/exceptions"
fi
echo "orphans: every other Go file is built for a checked Linux platform ($(wc -l <"$work/versioned" | tr -d ' ') files)"
