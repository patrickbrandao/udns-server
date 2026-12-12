#!/bin/sh
# Finds, in the command line of a running make, the option -o (--old-file, --assume-old),
# which marks a target as up to date: `make -o check check` runs nothing and ends with
# success (task 046). make leaves -o out of MAKEFLAGS, so the Makefile cannot see it; this
# script reads the arguments of the make process, and the MAKEFLAGS and GNUMAKEFLAGS it was
# started with (GNU make 4 also reads -o there).
#
# Usage: scripts/check-make-args.sh <pid of make>
#
# Prints "-o" when the option is there, "none" when it is not, and "unreadable" when the
# command line of the process cannot be read. Always exits 0: the Makefile decides, and
# refuses anything else (a missing or broken script included).
#
# The arguments come from /proc/<pid>/cmdline and the environment from /proc/<pid>/environ
# (Linux), or else from ps and from the environment of this script (macOS: the words of an
# argument with spaces are split, which can only find -o where there is none; and only GNU
# make 3.81, the make of macOS, passes the MAKEFLAGS it was started with to $(shell)).
set -u

if [ "$#" -ne 1 ]; then
	echo "usage: $0 <pid of make>" >&2
	exit 2
fi
pid=$1

if [ -r "/proc/$pid/cmdline" ]; then
	args=$(tr '\0' '\n' <"/proc/$pid/cmdline" | sed 1d)
	flags=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^MAKEFLAGS=//p; s/^GNUMAKEFLAGS=//p')
elif cmdline=$(ps -ww -o args= -p "$pid" 2>/dev/null) && [ -n "$cmdline" ]; then
	args=$(printf '%s\n' "$cmdline" | tr ' ' '\n' | sed '/^$/d' | sed 1d)
	flags=$(printf '%s\n%s\n' "${MAKEFLAGS:-}" "${GNUMAKEFLAGS:-}")
else
	echo unreadable
	exit 0
fi

# is_prefix <word> <name>: true when <word> is a non-empty prefix of <name>, as getopt
# accepts an abbreviated long option.
is_prefix() {
	[ -n "$1" ] && case $2 in "$1"*) true ;; *) false ;; esac
}

# scan: reads one word per line, as make reads its arguments, and prints "-o" for each -o.
scan() {
	skip=""
	while IFS= read -r w; do
		if [ -n "$skip" ]; then
			skip=""
			continue
		fi
		case $w in
		--) return ;;
		--*)
			name=${w#--}
			name=${name%%=*}
			if is_prefix "$name" old-file || { [ "${#name}" -ge 8 ] && is_prefix "$name" assume-old; }; then
				echo "-o"
			fi
			# A long option whose required value is the next word.
			case $w in
			*=*) ;;
			*)
				for long in directory file makefile include-dir old-file assume-old new-file assume-new what-if eval; do
					is_prefix "$name" "$long" && skip=1
				done
				;;
			esac
			;;
		-?*)
			# A group of letters; after a letter that takes a value, the rest of the word is the
			# value, or the next word when nothing follows a letter whose value is required.
			letters=${w#-}
			while [ -n "$letters" ]; do
				rest=${letters#?}
				c=${letters%"$rest"}
				case $c in
				o | C | f | I | W | E)
					[ "$c" = o ] && echo "-o"
					[ -z "$rest" ] && skip=1
					break
					;;
				j | l | O) break ;;
				esac
				letters=$rest
			done
			;;
		esac
	done
}

# collect prints "-o" for each -o in the arguments and in MAKEFLAGS and GNUMAKEFLAGS.
collect() {
	printf '%s\n' "$args" | scan
	# MAKEFLAGS and GNUMAKEFLAGS: words separated by spaces; make adds a dash to the first one
	# when it lacks it.
	printf '%s\n' "$flags" | while IFS= read -r value; do
		set -f
		# shellcheck disable=SC2086 # split into words on purpose.
		set -- $value
		set +f
		[ "$#" -gt 0 ] || continue
		first=$1
		shift
		case $first in
		-*) ;;
		*) first=-$first ;;
		esac
		printf '%s\n' "$first" "$@" | scan
	done
}

found=$(collect)
case $found in
*-o*) echo "-o" ;;
*) echo none ;;
esac
