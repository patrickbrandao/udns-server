#!/bin/sh
# Step [fuzz] of `make check-full` (specs/005; D-0032): runs every fuzz target of the repository
# for a time, looking for an input that makes it fail.
#
# Usage: scripts/check-cache.sh sh scripts/check-fuzz.sh <output dir> <seconds> [<target>...]
#
# The seconds are for the whole step, shared equally among the targets: all the ones that
# go test -list finds, or only those given, by name. Two targets run at a time, each with one
# worker, whatever the machine is, so the step leaves the rest of it free. A target never has
# less than min_time, so the step takes longer than asked when there are too many: the go command
# gives up on an input that never ends after 60 seconds, and a shorter run would not see it.
#
# The memory of the processes of each target is measured while it runs, and one that takes more than
# max_memory is stopped and fails: nothing that comes from the network may make the server keep
# memory without a limit, and the machine has to survive a target that does.
#
# An input that fails is written by the go command to testdata/fuzz/<target>/ of its package,
# and shown here. From then on every `go test` runs it: commit it together with the fix.
#
# What a run learns (the inputs that reached new code) stays for the next ones in the cache of
# the verification, .cache/check-cache/fuzz/ of the main working tree (scripts/check-cache.sh),
# with a limit for each target. The go command would keep it in its own cache, without a limit.
# Each run works on a copy, so that runs at the same time do not get in the way of each other.
set -eu

min_time=90        # seconds for each target
stall_time=30      # seconds without progress, at the end, that count as a failure
minimize_time=1s   # for making an input smaller; the default, 60 s, leaves little for the fuzzing
keep_files=2000    # inputs kept for each target
keep_bytes=4194304 # and their size
max_memory=1024    # MiB of the processes of a target; see "Long fuzzing" in docs/development.md

# The names that the go command gives to the inputs: nothing else is kept.
input_name='[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
input_name=$input_name$input_name

# memory <pid> prints the MiB that a process and its children have taken, each at its highest until
# now: on Linux, what was in memory, and what is in the swap area; on macOS, the footprint, which
# also counts what the system compressed (ps does not). It prints nothing when they ended.
memory() {
	if [ -r /proc/self/status ]; then
		cat /proc/[0-9]*/status 2>/dev/null | awk -v top="$1" '
			$1 == "Pid:" { pid = $2 }
			$1 == "PPid:" { parent[pid] = $2 }
			$1 == "VmHWM:" || $1 == "VmSwap:" { size[pid] += $2 }
			END {
				for (pid in size) if (pid == top || parent[pid] == top) sum += size[pid]
				if (sum) print int(sum / 1024) + 1
			}' || true
	else
		# shellcheck disable=SC2046 # one argument for each word
		footprint -f bytes --noCategories $(ps -A -o pid= -o ppid= |
			awk -v top="$1" '$1 == top || $2 == top { print "-p", $1 }') 2>/dev/null |
			awk '$1 == "phys_footprint_peak:" { sum += $2 } END { if (sum) print int(sum / 1048576) + 1 }' || true
	fi
}

# watch <pid> <file> keeps the most that memory printed in the file, and stops the process above
# the limit.
watch() {
	most=0
	while kill -0 "$1" 2>/dev/null; do
		now=$(memory "$1")
		if [ "${now:-0}" -gt "$most" ]; then
			most=$now
			echo "$most" >"$2"
		fi
		if [ "$most" -gt "$max_memory" ]; then
			# As Ctrl-C, after which the go command writes no input; then by force.
			kill -INT "$1" 2>/dev/null || true
			sleep 10
			children=$(ps -A -o pid= -o ppid= 2>/dev/null | awk -v top="$1" '$2 == top { print $1 }') || true
			kill -KILL "$1" $children 2>/dev/null || true
			return 0
		fi
		sleep 2
	done
}

# --- One target: $0 one <work> <root> <seconds> <package folder> <target> ------------------------
# It runs in parallel with the other ones, so it writes to a file and prints it in the end.
if [ "${1-}" = one ]; then
	work=$2 root=$3 seconds=$4 folder=$5 target=$6
	key=$(printf '%s' "$folder" | tr '/' '-')
	log=$work/$key-$target.log
	mine=$work/corpus/$key
	known=$work/shared/$key/$target
	mkdir -p "$mine/$target"
	if [ -d "$known" ]; then
		cp -Rp "$known/." "$mine/$target/" 2>/dev/null || true # another run may be removing some
	fi
	[ ! -e "$work/stop" ] || exit 1
	cd "$root/$folder"
	TMPDIR=$work/tmp "$work/$key.test" -test.run '^$' -test.fuzz "^$target\$" -test.fuzztime "${seconds}s" \
		-test.fuzzminimizetime "$minimize_time" -test.fuzzcachedir "$mine" -test.parallel 1 \
		-test.paniconexit0 >"$log" 2>&1 &
	pid=$!
	echo "$pid" >"$work/$key-$target.pid"
	: >"$log.memory"
	watch "$pid" "$log.memory" >/dev/null 2>&1 &
	watcher=$!
	rc=0
	wait "$pid" || rc=$?
	kill "$watcher" 2>/dev/null || true
	wait "$watcher" 2>/dev/null || true
	rm -f "$work/$key-$target.pid"
	[ ! -e "$work/stop" ] || exit 1

	# The lines of progress: "fuzz: elapsed: 1m3s, execs: 1234 (56/sec), ...".
	summary=$(awk -v stall="$stall_time" '
		/^fuzz: elapsed: .*, execs: / {
			s = $3; sub(/,$/, "", s); t = 0
			if (match(s, /^[0-9]+h/)) { t += 3600 * substr(s, 1, RLENGTH - 1); s = substr(s, RLENGTH + 1) }
			if (match(s, /^[0-9]+m/)) { t += 60 * substr(s, 1, RLENGTH - 1); s = substr(s, RLENGTH + 1) }
			sub(/s$/, "", s); t += s
			if ($5 + 0 > execs || $9 + 0 > found) { execs = $5 + 0; found = $9 + 0; last = t }
			now = t
		}
		END {
			printf "%d executions, %d new inputs", execs, found
			if (execs == 0 || now - last >= stall) { printf ", stalled for the last %d s", now - last; exit 3 }
		}' "$log") || { [ "$rc" -ne 0 ] || rc=3; }
	if [ "$rc" -eq 0 ] && ! grep -q '^PASS$' "$log"; then
		rc=4
	fi
	most=$(cat "$log.memory")
	if [ "${most:-0}" -gt "$max_memory" ]; then
		rc=5
	elif [ -z "$most" ] && [ "$rc" -eq 0 ]; then
		rc=6
	fi
	if [ "$rc" -eq 0 ]; then
		echo "fuzz: ok   $folder $target: $summary in ${seconds} s, up to $most MiB"
		mkdir -p "$known"
		cp -Rp "$mine/$target/." "$known/" 2>/dev/null || true
		touch "$known" # cp gave it the time of the copy, which is of the last new input
		# The ones found last stay. Whatever is not an input was removed before the targets ran.
		ls -lnt "$known" | awk -v files="$keep_files" -v bytes="$keep_bytes" \
			'NF == 9 && $9 ~ /^[0-9a-f]+$/ { size += $5; if (++n > files || size > bytes) print $9 }' |
			while IFS= read -r f; do rm -f "$known/$f"; done
		exit 0
	fi
	{
		echo
		echo "fuzz: FAIL $folder $target ($summary; exit code $rc)"
		grep -v '^fuzz: elapsed: ' "$log" | sed 's/^/    | /'
		# "Failing input written to testdata/fuzz/<target>/<hash>"
		sed -n 's/^ *Failing input written to //p' "$log" | while IFS= read -r input; do
			echo "fuzz: $folder/$input has the input; commit it with the fix. It begins with:"
			head -c 2000 "$root/$folder/$input" | sed 's/^/    | /'
			echo
		done
		if [ "$rc" -eq 3 ]; then
			echo "fuzz: no input ran at the end: one that never ends, or that takes too long. The go command names it when"
			echo "fuzz: it has more time: sh scripts/check-cache.sh sh scripts/check-fuzz.sh .cache/check 600 $target"
		elif [ "$rc" -eq 5 ]; then
			echo "fuzz: its processes took $most MiB, and $max_memory is the most: it keeps memory, or an input takes too much"
		elif [ "$rc" -eq 6 ]; then
			echo "fuzz: the memory of its processes could not be measured (/proc on Linux; footprint and ps on macOS)"
		fi
	} >"$log.report"
	cat "$log.report"
	exit 1
fi

# --- All the targets -------------------------------------------------------------------------
if [ "$#" -lt 2 ]; then
	echo "usage: $0 <output dir> <seconds> [<target>...]" >&2
	exit 2
fi
out=$1
total=$2
shift 2

case $0 in
*/*) root=$(cd "${0%/*}/.." && pwd -P) ;;
*) root=$(cd .. && pwd -P) ;;
esac
cd "$root"
case ${GOCACHE-} in
*/go-*) shared=${GOCACHE%/go-*}/fuzz ;;
*)
	echo "fuzz: run it through scripts/check-cache.sh, which chooses the cache" >&2
	exit 2
	;;
esac
# As test/check/gocache for the rest of the cache: what is behind a link would have no limit.
odd=$(find "$shared" ! -type d ! -type f 2>/dev/null | head -n 1)
if [ -n "$odd" ]; then
	echo "fuzz: $odd is neither a folder nor a regular file: remove it" >&2
	exit 1
fi
mkdir -p "$out" "$shared"
work=$(mktemp -d "$(cd "$out" && pwd -P)/fuzz.XXXXXX")
child=
clean() {
	trap '' INT TERM
	: >"$work/stop" # no other target starts
	for f in "$work"/*.pid; do
		# As Ctrl-C does: the test ends its worker, even one that is stuck.
		[ ! -f "$f" ] || kill -INT "$(cat "$f")" 2>/dev/null || true
	done
	[ -z "$child" ] || wait "$child" 2>/dev/null || true
	rm -rf "$work"
}
trap 'trap - EXIT; clean; exit 130' INT TERM
trap 'rc=$?; trap - EXIT; clean; exit "$rc"' EXIT
mkdir "$work/tmp"
ln -s "$shared" "$work/shared"
# What the limit for each target would not see: anything that is not <package>/<target>/<input>.
find "$shared" -mindepth 1 -maxdepth 2 -type f -exec rm -f {} +
find "$shared" -mindepth 3 -maxdepth 3 \( -type d -o ! -name "$input_name" \) -exec rm -rf {} +

# Every target, as the go command sees them: lines with names, and then the one of the package.
module=$(go list -m)
go test -list '^Fuzz' ./... >"$work/list" || {
	cat "$work/list" >&2
	echo "fuzz: go test -list failed" >&2
	exit 1
}
awk -v module="$module/" '
	/^Fuzz/ { names[++n] = $1; next }
	$1 == "ok" || $1 == "?" { p = $2; sub("^" module, "", p); for (i = 1; i <= n; i++) print p, names[i]; n = 0 }
' "$work/list" | LC_ALL=C sort >"$work/targets"
# The same from the source, so that none is left out without a word: a target that this machine
# does not build, or a package that did not run.
git ls-files -z --cached --others --exclude-standard -- '*_test.go' |
	xargs -0 sh -c 'for f do [ ! -f "$f" ] || sed -n "s|^func \(Fuzz[A-Za-z0-9_]*\)(.*|${f%/*} \1|p" "$f"; done' sh |
	LC_ALL=C sort >"$work/source"
if ! cmp -s "$work/targets" "$work/source"; then
	echo "fuzz: the targets in the source (>) are not the ones that go test -list finds here (<):" >&2
	diff "$work/targets" "$work/source" >&2 || true
	exit 1
fi
# The inputs of a target that is gone, here and in the other working trees: each run touches the
# folder of every target that it knows, also of those that it does not run.
while read -r folder target; do
	known=$shared/$(printf '%s' "$folder" | tr '/' '-')/$target
	[ ! -d "$known" ] || touch "$known"
done <"$work/targets"
find "$shared" -mindepth 2 -maxdepth 2 -type d -mtime +90 -exec rm -rf {} + 2>/dev/null || true
for target; do
	grep -q " $target\$" "$work/targets" || {
		echo "fuzz: no target is called $target" >&2
		exit 1
	}
done
if [ "$#" -gt 0 ]; then
	names=" $* "
	awk -v names="$names" 'index(names, " " $2 " ")' "$work/targets" >"$work/some"
	mv "$work/some" "$work/targets"
fi
count=$(wc -l <"$work/targets" | tr -d ' ')
[ "$count" -gt 0 ] || {
	echo "fuzz: no target found" >&2
	exit 1
}

seconds=$((total * 2 / count))
[ "$count" -gt 1 ] || seconds=$total
[ "$seconds" -ge "$min_time" ] || seconds=$min_time

# With -fuzz, go test -c builds the code under test with the counters that guide the fuzzing.
for folder in $(cut -d' ' -f1 "$work/targets" | uniq); do
	go test -c -fuzz '^Fuzz' -o "$work/$(printf '%s' "$folder" | tr '/' '-').test" "./$folder"
done

echo "fuzz: $count targets, $seconds seconds each, two at a time"
xargs -P 2 -n 2 sh "$root/scripts/check-fuzz.sh" one "$work" "$root" "$seconds" <"$work/targets" &
child=$!
rc=0
wait "$child" || rc=$?
child=
if [ "$rc" -ne 0 ]; then
	echo "fuzz: a target failed (above)" >&2
	exit 1
fi
echo "fuzz: $count targets passed; $(find "$shared" -type f | wc -l | tr -d ' ') inputs kept in $shared"
