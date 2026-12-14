#!/bin/sh
# Says whether another user of this machine can create something in a folder, or in one above it
# (task 116):
#
#   sh scripts/check-folder.sh <folder>
#
# Ends with 0 when only this user and root can, and otherwise prints the first folder where others can,
# with the reason, and ends with 1. Node.js takes programs and modules from the node_modules of every
# folder above the one where it works, so scripts/release.sh builds the web interface only in a folder
# that passes here. This is not a look at what is there now, which may change a moment later: in a folder
# that passes, only this user and root can change what is there, nor can others change that it passes.
#
# A folder passes when it, and each one above it up to the root, belongs to this user or to root and no
# one else writes in it. The sticky bit, as in /tmp, does not help: it stops others from removing, not
# from creating. A folder where the group writes passes only when the group is the private one of this
# user, as many Linux systems give to each user, with the umask 002: the main group of the user, with the
# same name and nobody else in it. Where nothing tells who is in a group (no getent, as on macOS), it does
# not pass.
set -euf

[ "$#" -eq 1 ] || {
	echo "usage: $0 <folder>" >&2
	exit 2
}

# Without the links: they are where someone put them, and what is checked is where they lead.
above=$(CDPATH='' cd -- "$1" 2>/dev/null && pwd -P) || {
	echo "there is no folder $1, or this user cannot enter it"
	exit 1
}
me=$(id -u)
name=$(id -un)

# private_group <number>: true when nobody but this user is in the group.
private_group() {
	if [ "$1" != "$(id -g)" ] || [ "$(id -gn)" != "$name" ] || ! command -v getent >/dev/null 2>&1; then
		return 1
	fi
	members=$(getent group "$1" | cut -d : -f 4 | tr ',' '\n') || return 1
	users=$(getent passwd | awk -F : -v group="$1" '$4 == group { print $1 }') || return 1
	! printf '%s\n%s\n' "$members" "$users" | grep . | grep -qvxF -- "$name"
}

refuse() {
	echo "others can write in ${above:-/} ($1)"
	exit 1
}

while :; do
	# The mode, the links, the owner and the group, as numbers.
	entry=$(ls -ldn "$above/.") || refuse "its mode cannot be read"
	# shellcheck disable=SC2086 # One word for each field.
	set -- $entry
	mode=$1
	case $3 in
	0 | "$me") ;;
	*) refuse "it belongs to the user number $3" ;;
	esac
	case $mode in
	d???????w*) refuse "mode $mode" ;;
	# With a + there is a list of users too, and the bits of the group are the most that it gives.
	d????w????+*) refuse "mode $mode, with an access control list" ;;
	d????w*) private_group "$4" || refuse "mode $mode, for the group number $4" ;;
	d*) ;;
	*) refuse "its mode cannot be read" ;;
	esac
	# On macOS the mode says nothing of the access control list, which may let others write.
	if [ "$(uname -s)" = Darwin ]; then
		list=$(/bin/ls -lde "$above/.") || refuse "its access control list cannot be read"
		if printf '%s\n' "$list" | grep -E '^ [0-9]+: .* allow ' | grep -vF ": user:$name " |
			grep -qE '[ ,](add_file|add_subdirectory|delete_child|writesecurity|chown)(,|$)'; then
			refuse "its access control list"
		fi
	fi
	[ -n "$above" ] || exit 0
	above=${above%/*}
done
