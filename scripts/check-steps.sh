#!/bin/sh
# Runs the steps of `make check` and `make check-full` (tasks 031, 046 and 052). The Makefile
# runs it while it reads itself, before any target, through scripts/check-env.sh:
#
#   sh scripts/check-env.sh sh scripts/check-steps.sh <make> <name> "<steps>" [<name> "<steps>"]... 3>&1 1>&2
#
# from the folder of the Makefile. Each group runs as one new make, with the steps as goals,
# in order; that make stops at the first step that fails. It starts with only the environment
# variables of scripts/check-env.sh and with these arguments only: no option or variable of
# the make that runs `make check` reaches it (no MAKEFLAGS, MFLAGS, GNUMAKEFLAGS, MAKEFILES,
# MAKEOVERRIDES, MAKELEVEL, GOFLAGS, NODE_OPTIONS, GIT_*, TOOLS_DIR...). So `make -k check`
# behaves as `make check`, and no option or variable makes a failing step pass.
#
# scripts/check-cache.sh starts that make with the Go cache of the verification, so that its limit
# is checked once per group and the cache stays while any step uses it (task 069).
#
# After each group that passed it prints "<name>: all steps passed" (on its output, which the
# Makefile sends to the error output). After the last group it writes the answer
# "udns-check-steps-passed" to the descriptor 3, which the Makefile reads; the makes of the
# steps run with that descriptor closed, so no step can write the answer.
set -eu

if [ "$#" -lt 3 ] || [ $((($# - 1) % 2)) -ne 0 ]; then
	echo "usage: $0 <make> <name> \"<steps>\" [<name> \"<steps>\"]... 3>&1 1>&2" >&2
	exit 2
fi
make=$1
shift

# The folder of this script, not asked to git (which GIT_DIR or GIT_WORK_TREE would point
# elsewhere) nor to a variable.
case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac
if [ ! -f "$root/Makefile" ]; then
	echo "check-steps: $root has no Makefile" >&2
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
	if ! sh "$root/scripts/check-cache.sh" "$make" --no-print-directory -C "$root" -f "$root/Makefile" $steps 3>&-; then
		printf '\n%s: stopped at the first failing step (see above); the steps after it did not run\n' "$name"
		exit 1
	fi
	sh "$root/scripts/check-docker-cache.sh"
	printf '\n%s: all steps passed\n' "$name"
done
echo udns-check-steps-passed >&3
