#!/bin/sh
# Checks the minimum test coverage of each Go package (specs/002, "Cobertura mínima").
#
# Usage: scripts/check-coverage.sh <module path> <Linux coverprofile> <local coverprofile>
#
# The profiles come from scripts/check-tests.sh (`go test -coverprofile ./...` on Linux, in
# a container, and on this machine). The product runs only on Linux (D-0027), so Linux is
# the measurement that counts:
#   - every file built on Linux is measured by the Linux run only;
#   - a file that Linux does not build (for example, *_darwin.go) does not get here: the step
#     [orphans] fails before, on every system (scripts/check-go-files.sh). This script is the
#     second barrier: it measures such a file by the local run, so that no package would
#     escape the minimum with an exception in that step. The packages marked "linux+local" in
#     the table have files measured that way.
#
# Packages without statements are skipped. Packages without tests appear in a profile with
# 0% and fail.
set -eu

if [ "$#" -ne 3 ]; then
	echo "usage: $0 <module path> <Linux coverprofile> <local coverprofile>" >&2
	exit 2
fi

module=$1
linux=$2
local=$3

for profile in "$linux" "$local"; do
	if [ ! -s "$profile" ]; then
		echo "coverage: profile $profile not found or empty; run the tests first" >&2
		exit 1
	fi
done

# Packages that need 90%, relative to the module root. Subpackages inherit the minimum.
STRICT="internal/dns internal/dnssec internal/server internal/store internal/sync internal/auth"
STRICT_MIN=90
DEFAULT_MIN=70

report=$(mktemp)
trap 'rm -f "$report"' EXIT

status=0
awk -v module="$module" -v strict="$STRICT" -v strict_min="$STRICT_MIN" -v default_min="$DEFAULT_MIN" '
BEGIN {
	n = split(strict, strict_list, " ")
}
FNR == 1 {
	# The first file is the Linux profile, the second the local one.
	source++
}
FNR == 1 && /^mode:/ { next }
{
	# Line format: <import path>/<file>.go:<start>,<end> <statements> <count>
	block = $1
	stmts = $2 + 0
	count = $3 + 0
	file = block
	sub(/:[^:]*$/, "", file)
	if (source == 1) {
		linux_file[file] = 1
	} else if (file in linux_file) {
		# Built on Linux: the Linux run already measured this file.
		next
	}
	if (!(block in seen)) {
		seen[block] = 1
		pkg = file
		sub(/\/[^\/]*$/, "", pkg)
		block_pkg[block] = pkg
		block_stmts[block] = stmts
		block_hit[block] = 0
		if (source == 2) {
			local_only[pkg] = 1
		}
	}
	if (count > 0) {
		block_hit[block] = 1
	}
}
END {
	for (block in seen) {
		pkg = block_pkg[block]
		total[pkg] += block_stmts[block]
		if (block_hit[block]) {
			covered[pkg] += block_stmts[block]
		}
	}
	failed = 0
	for (pkg in total) {
		if (total[pkg] == 0) {
			continue
		}
		rel = pkg
		if (rel == module) {
			rel = "."
		} else if (index(rel, module "/") == 1) {
			rel = substr(rel, length(module) + 2)
		}
		min = default_min
		for (i = 1; i <= n; i++) {
			if (rel == strict_list[i] || index(rel, strict_list[i] "/") == 1) {
				min = strict_min
			}
		}
		pct = 100 * covered[pkg] / total[pkg]
		shown = sprintf("%.1f", pct)
		status = ""
		if (pct < min - 1e-9) {
			# Rounding must not make a failing package look like it reached the minimum.
			if (shown + 0 >= min) {
				shown = sprintf("%.2f", int(pct * 100) / 100)
			}
			status = "  <- below minimum"
			failed++
		}
		where = (pkg in local_only) ? "linux+local" : "linux"
		printf "%s\t%6s%%  %6d%%  %-11s  %s%s\n", rel, shown, min, where, rel, status
	}
	exit(failed > 0 ? 1 : 0)
}
' "$linux" "$local" >"$report" || status=$?

printf '%-8s %-8s %-11s  %s\n' covered minimum measured package
sort "$report" | cut -f2-
if [ "$status" -ne 0 ]; then
	echo "coverage: packages marked above are below the minimum" \
		"(90% for DNS, DNSSEC, server, store, sync and auth; 70% for the rest)" >&2
fi
exit "$status"
