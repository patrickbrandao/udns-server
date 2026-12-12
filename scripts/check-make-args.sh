#!/bin/sh
# Finds the option -o (--old-file, --assume-old) in the command line of a running make, and in
# the MAKEFLAGS, GNUMAKEFLAGS and MFLAGS it was started with (tasks 046 and 052). -o marks a
# target as up to date: `make -o fmt fmt` runs nothing and ends with success. make leaves -o
# out of its own MAKEFLAGS, so the Makefile cannot see it; this script reads the process.
# (`make check` and `make check-full` are not affected by -o: their steps run while the
# Makefile is read, before any target. The other targets are.)
#
# Usage, from the Makefile, through scripts/check-env.sh:
#   scripts/check-make-args.sh <pid of make> <MAKEFLAGS> <GNUMAKEFLAGS> <MFLAGS>
# (the last three as the shell of $(shell) sees them).
#
# Prints "-o" when the option is there, "none" when it is not, and "unreadable" when the
# command line of the process cannot be read. Always exits 0: the Makefile decides, and
# refuses anything other than "none" (a missing or broken script included).
#
# The decision never splits the command line into arguments: on macOS, ps gives the
# arguments joined by spaces, and an argument with spaces ("-I ", then -o) cannot be told
# apart. The whole line is searched instead, and -o counts wherever a word starts with it:
#   - a dash and letters of options that take no value, ending in o: -o, -ko, -sko...
#     (a letter that takes a value, such as I, C, f, W, O, j or l, ends the search in that
#     word: -Onone and -Ifoo are not -o);
#   - --o, --o=, --ol..., --old-file, --assume-o..., --assume-old (getopt accepts a prefix).
# A value that itself starts a word with -o (make -I " -o" check, VERSION="1 -o") is refused
# too: a rare use, and the message says how to get around it.
#
# Sources: /proc/<pid>/cmdline and /proc/<pid>/environ on Linux; on macOS, ps for the
# command line and ps -E for the environment the process started with (the part after the
# command line), plus the three values given as arguments.
set -u

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <pid of make> [<MAKEFLAGS> <GNUMAKEFLAGS> <MFLAGS>]" >&2
	exit 2
fi
pid=$1
shift

# A word that starts with -o, as make reads its options; the text is searched with a leading
# space, so a word at the start counts too.
short='-[bBdehikLmnpqrRsStvw]*o'
pattern="[[:space:]]$short|[[:space:]]--o([[:space:]=]|l|\$)|[[:space:]]--assume-o"

nl='
'
if [ -r "/proc/$pid/cmdline" ]; then
	cmdline=$(tr '\0\n' '  ' <"/proc/$pid/cmdline")
	# Each value of MAKEFLAGS, GNUMAKEFLAGS and MFLAGS, as the process got it.
	flags=$(tr '\n\0' ' \n' <"/proc/$pid/environ" 2>/dev/null |
		sed -n 's/^MAKEFLAGS=//p; s/^GNUMAKEFLAGS=//p; s/^MFLAGS=//p')
elif cmdline=$(ps -ww -o args= -p "$pid" 2>/dev/null) && [ -n "$cmdline" ]; then
	cmdline=$(printf '%s' "$cmdline" | tr '\n' ' ')
	# ps -E adds the environment after the command line. A variable cannot be told apart from
	# the next one either, so from each MAKEFLAGS= (or GNUMAKEFLAGS=, MFLAGS=) on, the rest of
	# the line counts as its value.
	all=$(ps -E -ww -o args= -p "$pid" 2>/dev/null | tr '\n' ' ')
	envpart=${all#"$cmdline"}
	flags=$(printf ' %s\n' "$envpart" | awk '{
		s = $0
		while (match(s, /[[:space:]](GNUMAKEFLAGS|MAKEFLAGS|MFLAGS)=/)) {
			s = substr(s, RSTART + RLENGTH)
			print s
		}
	}')
else
	echo unreadable
	exit 0
fi

# The values given as arguments (the shell of $(shell) gets the environment of make).
for value in "$@"; do
	flags="$flags$nl$(printf '%s' "$value" | tr '\n' ' ')"
done

found=none
if printf ' %s\n' "$cmdline" | grep -Eq -- "$pattern"; then
	found=-o
fi
# make reads a value of MAKEFLAGS whose first word has no dash as if it had one ("o check").
printf '%s\n' "$flags" | {
	while IFS= read -r value; do
		value=${value#"${value%%[![:space:]]*}"}
		[ -n "$value" ] || continue
		case $value in
		-*) ;;
		*) value=-$value ;;
		esac
		if printf ' %s\n' "$value" | grep -Eq -- "$pattern"; then
			echo -o
			exit 0
		fi
	done
	echo "$found"
}
