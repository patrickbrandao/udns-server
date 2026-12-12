#!/bin/sh
# Runs the steps of `make check` and `make check-full` (tasks 031 and 046) and prints the line
# "<name>: all steps passed" only when every step of the group ended with success.
#
# Usage: scripts/check-steps.sh <root> <make> <name> "<steps>" [<name> "<steps>"]...
#
# <root> is the folder of the Makefile, given by the Makefile itself (not asked to git, which
# GIT_DIR or GIT_WORK_TREE would point elsewhere). Each group runs as one new make, with the
# steps as goals, in order; make stops at the first step that fails. That make starts through
# scripts/check-env.sh, with only the environment variables listed there: no MAKEFLAGS,
# MFLAGS, GNUMAKEFLAGS (-i ignores errors, -k keeps going, -n, -t and -q run nothing, -e lets
# the environment replace the pinned values), MAKEFILES, MAKEOVERRIDES or MAKELEVEL, and no
# GOFLAGS, NODE_OPTIONS, npm_config_*, GIT_*, TOOLS_DIR or any other variable that would
# change what a step runs. So `make -k check` behaves as `make check`, and no option or
# variable makes a failing step pass. The Makefile itself refuses -i, -n, -t, -q, -e, --eval,
# -o and variables on the command line before reaching this script.
set -eu

if [ "$#" -lt 4 ] || [ $(($# % 2)) -ne 0 ]; then
	echo "usage: $0 <root> <make> <name> \"<steps>\" [<name> \"<steps>\"]..." >&2
	exit 2
fi
root=$1
make=$2
shift 2

if [ ! -f "$root/Makefile" ] || [ ! -f "$root/scripts/check-env.sh" ]; then
	echo "check-steps: $root has no Makefile or scripts/check-env.sh" >&2
	exit 2
fi

while [ "$#" -gt 0 ]; do
	name=$1
	steps=$2
	shift 2
	if [ -z "$steps" ]; then
		echo "check-steps: the group $name has no steps" >&2
		exit 2
	fi
	# shellcheck disable=SC2086 # steps holds several words.
	if ! sh "$root/scripts/check-env.sh" "$make" --no-print-directory -C "$root" -f "$root/Makefile" $steps; then
		printf '\n%s: stopped at the first failing step (see above); the steps after it did not run\n' "$name" >&2
		exit 1
	fi
	printf '\n%s: all steps passed\n' "$name"
done
