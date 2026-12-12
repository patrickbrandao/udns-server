#!/bin/sh
# Runs the steps of `make check` and `make check-full` (task 031) and prints the line
# "<name>: all steps passed" only when every step of the group ended with success.
#
# Usage: scripts/check-steps.sh <make> <name> "<steps>" [<name> "<steps>"]...
#
# Each group runs as one new make, with the steps as goals, in order; make stops at the
# first step that fails. That make starts without the options and variables that would
# change what a step does: MAKEFLAGS, MFLAGS and GNUMAKEFLAGS (-i ignores errors, -k keeps
# going, -n, -t and -q run nothing, -e lets the environment replace the pinned values),
# MAKEFILES (extra makefiles read before the Makefile), MAKEOVERRIDES and MAKELEVEL. So
# `make -k check` behaves as `make check`, and no option makes a failing step pass. The
# Makefile itself refuses -i, -n, -t, -q and -e before reaching this script.
#
# Variables set on the command line of the first make (TOOLS_DIR=..., used by the pre-push
# hook) reach the steps through the environment, like any environment variable: a variable
# that the Makefile sets with := keeps its value.
set -eu

if [ "$#" -lt 3 ] || [ $(($# % 2)) -ne 1 ]; then
	echo "usage: $0 <make> <name> \"<steps>\" [<name> \"<steps>\"]..." >&2
	exit 2
fi
make=$1
shift

root=$(git rev-parse --show-toplevel)

unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEFILES MAKEOVERRIDES MAKELEVEL MAKE

while [ "$#" -gt 0 ]; do
	name=$1
	steps=$2
	shift 2
	# shellcheck disable=SC2086 # steps holds several words.
	if ! "$make" --no-print-directory -C "$root" -f "$root/Makefile" $steps; then
		printf '\n%s: stopped at the first failing step (see above); the steps after it did not run\n' "$name" >&2
		exit 1
	fi
	printf '\n%s: all steps passed\n' "$name"
done
