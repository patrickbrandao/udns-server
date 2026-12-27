#!/bin/sh
# Proves that the steps [compare], [validate], [crash] and [fuzz] of `make check-full` (tasks 079, 080, 096,
# 101, 105, 111, 114 and 130) fail, naming the defect: [compare] when an answer of the product is wrong, comes twice
# or late, when a connection without use, or with a byte now and then, is closed too soon or too late, or when
# the list of accepted differences does not say what happens; [validate] when a signature, a proof or the chain
# is wrong, or a wait of a change of key or of the end of DNSSEC is too short; [crash] when a batch is written
# in two parts, is confirmed too soon or never written, or moves the last version seen back, when one that was
# there already changes something, when a deletion leaves something behind, when a table lacks what only a later
# batch needs, and when the history does not have what was recorded; [fuzz] when an input breaks a target, when
# one never ends or takes too much memory, when a target keeps memory, also only for what is new, and when one
# would not run. Also that [crash] makes its image without a build and leaves only the data folder of a failure,
# that what [fuzz] keeps has a limit and no link, and stays while its target exists, and that nothing outside
# the cache of the verification goes away.
#
# Usage: sh test/check/selftest-compare.sh [<text>]   (also run by make check-selftest)
#
# With a text, runs only the cases whose name has it. Works on a scratch copy of the files Git
# would version, in a folder under TMPDIR (or /tmp), so the repository is never touched. Each case
# starts from a clean copy and plants one defect. The steps passing on the unchanged repository is
# proven by `make check-full` itself. Needs Go, Git and Docker running; each case takes about a
# minute, and the ones of [fuzz] up to two.
#
# A case that fails keeps the whole output of its run in a file, named in the message, in a
# folder udns-selftest-compare-logs.<random> under TMPDIR (or /tmp).
set -eu

root=$(git rev-parse --show-toplevel)
only=${1-}
work=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest-compare.XXXXXX")
finished=
on_exit() {
	rc=$?
	rm -rf "$work"
	# After a syntax error sh exits with status 0 without running the cases after it.
	if [ "$rc" -eq 0 ] && [ -z "$finished" ]; then
		echo "selftest-compare: stopped before the last case" >&2
		exit 1
	fi
}
trap on_exit EXIT
trap 'trap - EXIT; rm -rf "$work"; exit 130' INT TERM

copy=$work/repo
mkdir -p "$copy"
echo "selftest-compare: copying the repository to $copy"
cd "$root"
git ls-files -z --cached --others --exclude-standard >"$work/files"
xargs -0 sh -c 'for f do [ -f "$f" ] && printf "%s\n" "$f"; done; exit 0' sh <"$work/files" >"$work/list"
[ -s "$work/list" ] || {
	echo "selftest-compare: git listed no file" >&2
	exit 1
}
while IFS= read -r f; do
	mkdir -p "$copy/$(dirname "$f")"
	cp -p "$f" "$copy/$f"
done <"$work/list"

cd "$copy"
git init -q -b main
# The Go cache of the verification, so that no case starts by building every package again. What
# the planted defects teach the fuzzing stays here: a folder of its own, with the same entries, by
# hard links as test/check/gocache makes them, or copied when TMPDIR is in another disk. A link to
# the folder is refused. The command holds the lock of the folder while it runs. An entry that goes
# away meanwhile is only built again. trim.txt, which the go command writes in place, is not shared.
mkdir -p .cache/check-cache
sh "$root/scripts/check-cache.sh" sh -c '
	ln -s "${GOCACHE%/*}/tool" "$1/tool"
	cp -Rl "$GOCACHE" "$1/" 2>/dev/null || cp -Rp "$GOCACHE" "$1/" || true' sh "$copy/.cache/check-cache"
find .cache/check-cache/go-* -name trim.txt -exec rm -f {} +
git config user.name "selftest"
git config user.email "selftest@example.invalid"
git config commit.gpgsign false
git add -A
git commit -q -m "selftest baseline"
base=$(git rev-parse HEAD)

failures=0
ran=0
log=$work/run.log
logs_dir=

# expect_fail <case> <text> <command...>: the command must fail and its output contain each line
# of the text (fixed strings).
expect_fail() {
	name=$1
	text=$2
	shift 2
	ran=$((ran + 1))
	why=
	if "$@" >"$log" 2>&1; then
		why="passed"
	else
		printf '%s\n' "$text" >"$work/wanted"
		while IFS= read -r line; do
			grep -qF -- "$line" "$log" || why="failed without \"$line\""
		done <"$work/wanted"
	fi
	if [ -n "$why" ]; then
		failures=$((failures + 1))
		[ -n "$logs_dir" ] || logs_dir=$(mktemp -d "${TMPDIR:-/tmp}/udns-selftest-compare-logs.XXXXXX")
		cp "$log" "$logs_dir/$failures.log"
		echo "selftest-compare: FAIL $name: $* $why; whole output: $logs_dir/$failures.log"
		tail -n 25 "$log" | cut -c1-300 | sed 's/^/    | /'
	else
		echo "selftest-compare: ok   $name:"
		grep -F -- "$(printf '%s\n' "$text" | head -n 1)" "$log" | head -n 2 | cut -c1-200 | sed 's/^/    | /'
	fi
	git reset -q --hard "$base"
	git clean -q -fd
}

# selected <case>: true when the case runs.
selected() {
	case $1 in *"$only"*) return 0 ;; esac
	return 1
}

# edit <file> <sed expression> changes a file of the copy, and stops when nothing changed.
edit() {
	cp "$1" "$work/before"
	sed "$2" "$work/before" >"$1"
	if cmp -s "$1" "$work/before"; then
		echo "selftest-compare: the expression $2 did not change $1" >&2
		exit 1
	fi
}

# compare_case <name> <text> <file> <sed expression>
compare_case() {
	selected "$1" || return 0
	edit "$3" "$4"
	expect_fail "$1" "$2
FAIL [compare]" make --no-print-directory compare
}

zone=internal/dns/zone.go
respond=internal/server/respond.go
new="not in the list of accepted differences"

# --- [compare]: defects of the product -----------------------------------------------------------
compare_case "compare, AA in a referral" "bind: www.sub.example.: aa" \
	"$respond" 's/Authoritative = r.Kind != dns.Referral/Authoritative = true/'
compare_case "compare, NXDOMAIN at a name that has only names below it" "knot: parent.example.: rcode" \
	"$zone" 's/p.exists = true \/\/ only as the parent.*/p.exists = false/'
compare_case "compare, negative answer with the TTL of the SOA" "differs in authority" \
	"$zone" 's/z.soa.TTL = min(s.TTL, soa.Minimum)/z.soa.TTL = max(s.TTL, soa.Minimum)/'
compare_case "compare, referral without the addresses of its servers" "bind: www.sub.example.: additional" \
	"$zone" 's/return Result{Kind: Referral, \(.*\), extra: s.extra, glue: s.glue}/return Result{Kind: Referral, \1}/'
# The reader of the product would read it without a problem.
compare_case "compare, name compressed in SRV" "$new" \
	internal/dns/rdata.go 's/{prefix: 6, names: 1}/{prefix: 6, names: 1, compress: true}/'
compare_case "compare, RCODE 0 for an alias whose target is not there" "$new" \
	"$respond" 's/a.b.Header.RCode = dns.RCodeNXDomain .*/if a.b.Mark() == a.start {\
			a.b.Header.RCode = dns.RCodeNXDomain\
		}/'
compare_case "compare, REFUSED for a class that is not IN" "nsd: class-hs message over udp: differs in rcode" \
	"$respond" 's/q.Class != dns.ClassIN/false/'

# What the client does not show by itself, because it asks again until it has an answer.
compare_case "compare, TCP connection closed after an answer" "asked again over tcp, 1 in all, and 0 is the most: " \
	internal/server/tcp.go 's/if r.Message == nil || r.RCode == dns.RCodeFormErr {/if true {/'
compare_case "compare, one in 500 messages over UDP without an answer" "asked again over udp, 2 in all, and 1 is the most: " \
	"$respond" 's/^func (r \*Responder) Respond(.*{$/var planted atomic.Int64\
\
&\
	if q.Transport == UDP \&\& planted.Add(1)%500 == 0 {\
		return Reply{}\
	}/'
# The client looks for the answer of its query, and would leave out any other message.
compare_case "compare, each answer over UDP sent twice" "over udp, a message that no query waited for:" \
	internal/server/listen.go 's/^			k, werr := bc\.WriteBatch(outMsgs\[sent:\])$/			_, _ = bc.WriteBatch(outMsgs[sent:])\
&/
s/^	if _, _, err := c\.WriteMsgUDPAddrPort(reply\.Message, source, from); err == nil {$/	_, _, _ = c.WriteMsgUDPAddrPort(reply.Message, source, from)\
&/'
compare_case "compare, answers that take long" "answers took 2s or more, and " \
	"$respond" 's/^func (r \*Responder) Respond(.*{$/var planted atomic.Int64\
\
&\
	if planted.Add(1)%200 == 0 {\
		time.Sleep(2500 * time.Millisecond)\
	}/'
compare_case "compare, idle connection closed too soon" ": a connection without use, " \
	internal/server/listen.go 's/idle: 10 \* time.Second/idle: 8 * time.Second/'
compare_case "compare, idle connection closed too late" ": still open after " \
	internal/server/listen.go 's/idle: 10 \* time.Second/idle: 15 * time.Second/'
compare_case "compare, connection that stays open with a byte now and then" ": a connection without use, a query a byte at a time, at 127.0.0.1:
: a connection without use, a query answered, and the end of another one a byte at a time, at 127.0.0.1:" \
	internal/server/tcp.go 's/^\/\/ read reads a message\..*$/type planted struct{ c *conn }\
\
func (p planted) Read(b []byte) (int, error) {\
	_ = p.c.stream.SetReadDeadline(p.c.l.tuning.now().Add(p.c.l.tuning.idle))\
	return p.c.stream.Read(b)\
}\
\
&/
	s/io.ReadFull(c.stream, /io.ReadFull(planted{c}, /'
compare_case "compare, DO missing from the answers over TCP" "udns: *.deeper.toalias.example. A over tcp-do: EDNS {size:1232 version:0 do:false" \
	"$respond" 's/SetEDNSInline(MaxUDPSize, a.query.EDNS.DO,/SetEDNSInline(MaxUDPSize, a.query.EDNS.DO \&\& !a.tcp,/'
compare_case "compare, REFUSED for RRSIG" "bind: *.wild.example.: rcode,aa,authority: RRSIG over edns edns-900 tcp tcp-do udp" \
	"$respond" 's/q.Type == dns.TypeAXFR/q.Type == dns.TypeRRSIG, &/'
# Several defects in each run, which takes most of a minute: each of the lines is of one of them.
if selected "compare, a byte less, RD and an operation that cannot be read"; then
	edit "$respond" 's/min(len(buf), limit)/min(len(buf), limit-1)/'
	edit "$respond" 's/const keep = 0x79/const keep = 0x78/'
	edit "$respond" 's/if recordCount(q.Message) > maxRefusedRecords || m.Unpack/if m.Unpack/
/m.Unpack(q.Message) != nil {/,/}/s/dns.RCodeNotImp/dns.RCodeNoError/'
	expect_fail "compare, a byte less, RD and an operation that cannot be read" "knot: fit-512.example.: tc,answer: ANY TXT
knot: fit-900.example.: tc,answer: ANY TXT
udns: message opcode-15-cut over tcp: RD is not the one of the query
nsd: opcode-15-cut: rcode
FAIL [compare]" make --no-print-directory compare
fi
if selected "compare, a byte more, an address too many, bytes as letters and many records"; then
	edit "$respond" 's/min(len(buf), limit)/min(cap(buf), limit+1)/'
	edit "$zone" 's/^	return missing$/	if r.Set.Type == TypeHTTPS \&\& r.Set.Name.isWildcard() {\
		s, err := ParseRRset(r.Set.Name, TypeA, 300, []string{"192.0.2.66"}, r.Set.Name)\
		if err != nil {\
			return err\
		}\
		_ = s.AddTo(b, SectionAdditional)\
	}\
&/'
	edit internal/dns/name.go "s/if c >= 'A' \&\& c <= 'Z' {/if c >= '@' \&\& c <= '_' {/"
	edit "$respond" 's/if recordCount(q.Message) > maxRefusedRecords || m.Unpack/if recordCount(q.Message) > maxRefusedRecords {\
			return Reply{}\
		}\
		if m.Unpack/'
	expect_fail "compare, a byte more, an address too many, bytes as letters and many records" "udns: *.wild.example. HTTPS over tcp: additional: *.wild.example. A: not the set that the server has
knot: over-512.example.: tc,answer: ANY TXT
knot: over-900.example.: tc,answer: ANY TXT
knot: a@b.example.: rcode
knot: a[b.example.: rcode
nsd: opcode-15-5-records: answered
FAIL [compare]" make --no-print-directory compare
fi

# --- [compare]: the list of accepted differences ---------------------------------------------------
compare_case "compare, accepted difference that is not there" "nsd: www.example. A over udp: the answers are now equivalent
no longer there" \
	test/compare/accepted.go 's/^var acceptedDifferences = \[\]accepted{$/&\
	{reason: "planted", servers: []string{"nsd"}, names: []string{"www.example."}, types: []string{"A"}, fields: "rcode", holds: always},/'
compare_case "compare, accepted difference taken out of the list" "$new" \
	test/compare/accepted.go 's/codes(5, 4)/codes(5, 9)/'

# --- [validate] -------------------------------------------------------------------------------------
# validate_case <name> <text> <file> <sed expression>: what programs of other projects have to find.
validate_case() {
	selected "$1" || return 0
	edit "$3" "$4"
	expect_fail "$1" "$2
FAIL [validate]" make --no-print-directory validate
}

validate_case "validate, signature of a wildcard that counts the asterisk" "unbound udp: wildcard: any.wild.example. A: SERVFAIL
delv tcp: wildcard: any.wild.example. A: " \
	internal/dnssec/signature.go 's/^		n--$/		n -= 0/'
validate_case "validate, signature that is not good yet" "ldns-verify-zone: whole zones: example.: refused
DNSSEC signature not incepted yet" \
	internal/dnssec/signature.go 's/now.Add(-Backdate)/now.Add(72*time.Hour)/'
validate_case "validate, NXDOMAIN without the proof of the wildcard" "unbound udp: NXDOMAIN: 0.hard.test. A: SERVFAIL
the defect could not be planted" \
	internal/server/proof.go 's/ || a.prove(wildcardOf(r))$//'
validate_case "validate, chain without a name" "kzonecheck: whole zones: example.: refused
ldns-verify-zone: whole zones: example.: refused" \
	internal/dnssec/chain.go 's/^func (b \*chainBuilder) add(name dns.Name, types \[\]dns.Type) {$/&\
	if strings.HasPrefix(name.String(), "mail.") {\
		return\
	}/'
validate_case "validate, DS that does not wait for the TTL of the zone" "wrong answers during the life of a zone
validation failure" \
	internal/server/waits.go 's/wait{total: total, counting: allViewsSignWith(all, z, k)}/wait{total: 0 * total, counting: allViewsSignWith(all, z, k)}/'
validate_case "validate, change of key that does not wait for the TTL of the DS" "wrong answers during the life of a zone
validation failure" \
	internal/store/dnssec.go 's/return time.Duration(f.TTL)\*time.Second + time.Duration(f.KeyTTL)\*time.Second/return time.Duration(f.KeyTTL) * time.Second/'
validate_case "validate, end of DNSSEC that does not wait for the TTL of the keys" "wrong answers during the life of a zone
validation failure" \
	internal/store/dnssec.go 's/return time.Duration(f.TTL)\*time.Second + time.Duration(f.KeyTTL)\*time.Second/return time.Duration(f.TTL) * time.Second/'
validate_case "validate, change of key that signs data only with the old key" "signed by key tags
wrong answers during the life of a zone
validation failure" \
	internal/dnssec/signatures.go 's/func (z \*Zone) NumSignatures(position int) int { return z.at(position).Len() }/func (z *Zone) NumSignatures(position int) int {\
	if len(z.keys) > 1 \&\& (position >= z.zone.NumSets() || z.zone.Set(position).Type != 48) {\
		return 1\
	}\
	return z.at(position).Len()\
}/
s/return z.at(position).At(i).AppendData(dst, z.name)/if len(z.keys) > 1 \&\& (position >= z.zone.NumSets() || z.zone.Set(position).Type != 48) {\
		i = len(z.keys) - 1\
	}\
	return z.at(position).At(i).AppendData(dst, z.name)/'
validate_case "validate, chain TTL set to 86400" "has TTL 86400, want " \
	internal/dnssec/chain.go 's/b.ttl, _ = zone.NegativeTTL()/b.ttl = 86400/g'

# --- [crash] ----------------------------------------------------------------------------------------
# crash_case <name> <text> <file> <sed expression>: the defects of writing that a killed process shows.
crash_case() {
	selected "$1" || return 0
	edit "$3" "$4"
	expect_fail "$1" "$2
FAIL [crash]" make --no-print-directory crash
}

crash_case "crash, batch divided in two transactions" "is not recorded, and yet a part of it is there" \
	internal/store/apply.go 's/^func (a \*applier) settle() error {$/&\
	_, _ = a.t.exec("COMMIT; BEGIN IMMEDIATE")/'
crash_case "crash, batch confirmed before it is written" "no transaction was committed for it" \
	internal/store/store.go 's/^	return s.write(ctx, s.inTurn(fn))$/	result := make(chan error, 2)\
	go func() {\
		result <- s.write(context.WithoutCancel(ctx), func(t *txn) error {\
			err := s.inTurn(fn)(t)\
			if err == nil {\
				result <- nil\
				time.Sleep(time.Second)\
			}\
			return err\
		})\
	}()\
	return <-result/'
crash_case "crash, last version seen that goes back" "the last version seen went back" \
	internal/store/apply.go 's/SET last = max(last, ?)/SET last = ?/'
crash_case "crash, batch confirmed and undone" "no transaction was committed for it" \
	internal/store/txn.go 's/^\/\/ write runs fn in a transaction/var planted int\
\
&/
	s/^		return s.commit(tx)$/		if s.copies.Load() != nil {\
			if planted++; planted % 15 == 0 {\
				return tx.Rollback()\
			}\
		}\
&/'
crash_case "crash, batch received again that deletes the sets" "the table rrset does not have" \
	internal/store/apply.go 's/^	if result.Known {$/&\
		_, _ = t.exec("DELETE FROM rrset")/'
crash_case "crash, change that is not kept in reserve" "the table reserve does not have" \
	internal/store/apply.go 's/^func (a \*applier) keepReserve(.*{$/&\
	if len(k.View) == 0 {\
		return nil\
	}/'
crash_case "crash, private part that did not arrive and is not marked" "the table item has another private_missing" \
	internal/store/apply.go 's/r.private, r.missing, r.on.Zone/r.private, false, r.on.Zone/'
crash_case "crash, sets of a deleted zone that are not in the history" "the table dropped_rrset does not have" \
	internal/store/apply.go 's/ AND version < ?\([23]\) AND value IS NOT NULL"/ AND version < ?\1 AND value IS NOT NULL AND 0"/'
crash_case "crash, zone or account that does not know of its deletion" "the table item has another floor" \
	internal/store/apply.go 's/r.floor.bytes(), r.created.bytes()/Version{}.bytes(), r.created.bytes()/'

# What stays in reserve by mistake is seen there, or where it comes back to, whichever the script gets to first.
crash_case "crash, deletion of a zone that does not clean the reserve" "(differences in the tables: " \
	internal/store/apply.go '/DELETE FROM reserve WHERE "+scope+" AND zone_created < ?"/d'
crash_case "crash, deletion of an account that does not clean the reserve" "(differences in the tables: " \
	internal/store/apply.go '/DELETE FROM reserve WHERE "+scope+" AND account_created < ?"/d'
crash_case "crash, deletion of a zone that leaves its TSIG keys and permissions" "the table item has" \
	internal/store/apply.go "s/DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec', 'tsig-key', 'permission')/DELETE FROM item WHERE kind IN ('dnssec-key', 'dnssec')/"
crash_case "crash, full reserve that is not filled again" "the table reserve does not have" \
	internal/store/apply.go 's/range full {/range full[:0] {/'
# Two sets of a name that cannot be together, when one goes away with the zone that had it, and at the top of a zone.
crash_case "crash, deletion of a zone that does not bring back what had lost" "is in use: false, not true" \
	internal/store/apply.go 's/^				a.touchName(set)$/				_ = set/'
crash_case "crash, CNAME that wins at the top of a zone" "is in use: " \
	internal/store/apply.go 's/^	if k.Name == k.Zone {$/	if k.Name == k.Zone \&\& cname.IsZero() {/'
# What only the history and the synchronization read.
crash_case "crash, batch of another source" "its source is" \
	internal/store/apply.go 's/string(b.Source), b.Time.UnixMilli())/"other", b.Time.UnixMilli())/'
crash_case "crash, batch of another time" "its time is" \
	internal/store/apply.go 's/string(b.Source), b.Time.UnixMilli())/string(b.Source), b.Time.UnixMilli()+1)/'
crash_case "crash, change without the previous value" "has the previous value nothing, not" \
	internal/store/apply.go 's/c.value, c.meta, c.previous, c.previousMeta, c.PreviousVersion/c.value, c.meta, []byte(nil), c.previousMeta, c.PreviousVersion/
s/c.value, c.previous, c.PreviousVersion/c.value, []byte(nil), c.PreviousVersion/'
crash_case "crash, deletion of a zone without the newest version seen" "newest version seen of the zone was 00000000000000000000000000000000, not" \
	internal/store/apply.go 's/c.PrivateOmitted, c.Seen.bytes()/c.PrivateOmitted, Version{}.bytes()/'
crash_case "crash, every change marked as out of a full reserve" "(displaced), and it did" \
	internal/store/apply.go 's/^	_, _ = t.exec("UPDATE clock SET last = max(last, ?)", version)$/	_, _ = t.exec("UPDATE change SET displaced = 1 WHERE version = ?", version)\
&/'

# What the step itself leaves, with a batch divided in two, so that there is a data folder of a failure:
# a docker that writes down what it is asked for, and the files that the image is made from.
if selected "crash, what it leaves"; then
	ran=$((ran + 1))
	edit internal/store/apply.go 's/^func (a \*applier) settle() error {$/&\
	_, _ = a.t.exec("COMMIT; BEGIN IMMEDIATE")/'
	lab=$work/lab
	mkdir -p "$lab/bin"
	: >"$lab/asked"
	: >"$lab/files"
	: >"$lab/volumes"
	cat >"$lab/bin/docker" <<EOF
#!/bin/sh
real="$(command -v docker)"
echo "\$*" >>"$lab/asked"
case \$1 in
import) tar --numeric-owner -tvf "\$2" >"$lab/files" ;;
rm)
	for last; do :; done
	"\$real" inspect --format '{{range .Mounts}}{{println .Name}}{{end}}' "\$last" >>"$lab/volumes"
	;;
esac
exec "\$real" "\$@"
EOF
	chmod +x "$lab/bin/docker"
	rm -rf .cache/check/crash-failure.*
	why=
	# With a mask that gives other modes than the ones of the image to whatever is not set.
	if (umask 027 && PATH="$lab/bin:$PATH" && sh scripts/check-cache.sh sh scripts/check-crash.sh .cache/check) >"$log" 2>&1 ||
		! grep -qF "is not recorded, and yet a part of it is there" "$log"; then
		why="$why; it did not fail with the planted defect"
	fi
	image=$(sed -n 's/^import .* \(udns-server-crash:[^ ]*\)$/\1/p' "$lab/asked")
	if [ -z "$image" ] || grep -Eq '^(build|buildx|image build|builder|compose) ' "$lab/asked"; then
		why="$why; the image is not made with docker import, but with a build, which fills the build cache of Docker"
	fi
	name=udns-server-crash-${image#*:}
	[ -z "$image" ] || [ -z "$(docker image ls -aq "$image")" ] || why="$why; the image $image is still there"
	[ -z "$image" ] || [ -z "$(docker ps -aq --filter "name=^$name\$")" ] || why="$why; the container $name is still there"
	volume=$(head -n 1 "$lab/volumes")
	if [ -z "$volume" ] || docker volume inspect "$volume" >/dev/null 2>&1; then
		why="$why; the volume \"$volume\" of the container is still there, or the case did not see it"
	fi
	if [ "$(wc -l <"$lab/files")" -ne 2 ] || ! grep -Eq '^-rwxr-xr-x[^0-9]+([0-9]+ +)?65534[ /]+65534 .* crash$' "$lab/files" ||
		! grep -Eq '^drwx------[^0-9]+([0-9]+ +)?65534[ /]+65534 .* data/$' "$lab/files"; then
		why="$why; the image has not only the program, 0755, and the folder of the data, 0700, of the user of the container: $(cat "$lab/files")"
	fi
	left=$(cd .cache/check && find . -path './crash*' -prune | sort | tr '\n' ' ')
	if [ "$left" != "./crash-failure.${image#*:} " ] ||
		[ "$(find ".cache/check/crash-failure.${image#*:}" -prune -type d -perm 700 -user "$(id -u)")" = "" ] ||
		[ -z "$(find ".cache/check/crash-failure.${image#*:}" -name udns.db)" ]; then
		why="$why; what stays in .cache/check/ is not the data folder of the failure alone, 0700, of who runs the step: $left"
	fi
	if [ -n "$why" ]; then
		failures=$((failures + 1))
		echo "selftest-compare: FAIL crash, what it leaves$why"
		tail -n 25 "$log" | cut -c1-300 | sed 's/^/    | /'
		[ -z "$image" ] || docker rm -f -v "$name" >/dev/null 2>&1 || true
		[ -z "$image" ] || docker image rm "$image" >/dev/null 2>&1 || true
		[ -z "$volume" ] || docker volume rm "$volume" >/dev/null 2>&1 || true
	else
		echo "selftest-compare: ok   crash, what it leaves: the data folder of the failure, and no image, container or volume; the image was made without a build:"
		sed 's/^/    | /' "$lab/files"
	fi
	rm -rf .cache/check/crash-failure.* "$lab"
	git reset -q --hard "$base"
	git clean -q -fd
fi

# --- [fuzz] -----------------------------------------------------------------------------------------
# The target alone, for the shortest time that the step gives to one.
fuzz_one() { sh scripts/check-cache.sh sh scripts/check-fuzz.sh .cache/check 90 "$1"; }

if selected "fuzz, input that breaks the product"; then
	# An input that no seed is close to: the fuzzing has to find it.
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/&\
	if len(s) > 3 \&\& s[0] == 0x7f {\
		panic("planted")\
	}/'
	expect_fail "fuzz, input that breaks the product" "internal/log/testdata/fuzz/FuzzAppendJSONString/
fuzz: FAIL internal/log FuzzAppendJSONString" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, input that never ends"; then
	# From 45 seconds after the first input: there is no time left for the go command to notice it.
	printf '%s\n' 'package log' 'import ("os"; "time")' 'func planted() {' \
		'	name := os.Getenv("TMPDIR") + "/planted"' \
		'	if f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL, 0o600); err == nil { _ = f.Close() }' \
		'	for i, err := os.Stat(name); err == nil && time.Since(i.ModTime()) > 45*time.Second; {}' '}' >internal/log/planted.go
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/&\
	planted()/'
	expect_fail "fuzz, input that never ends" "stalled for the last
no input ran at the end" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, target that keeps memory"; then
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/var planted [][]byte\
\
&\
	planted = append(planted, []byte(strings.Repeat("kept", 16<<10)))/'
	# Over the limit while it is fuzzed, or in the runs after it, where the process is always the same.
	expect_fail "fuzz, target that keeps memory" "it keeps memory
fuzz: FAIL internal/log FuzzAppendJSONString" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, target that keeps little memory"; then
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/var planted []*[96]byte\
\
&\
	planted = append(planted, new([96]byte))/'
	expect_fail "fuzz, target that keeps little memory" "fuzz: each execution, of the same inputs again, leaves
fuzz: FAIL internal/log FuzzAppendJSONString
it keeps memory
this is what grew:" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, target that keeps each input that it did not have"; then
	# With the same inputs again, it keeps nothing more.
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/var planted = map[string]bool{}\
\
&\
	planted[strings.Clone(s)] = true/'
	expect_fail "fuzz, target that keeps each input that it did not have" "fuzz: each execution, of an input that it never had, leaves
fuzz: FAIL internal/log FuzzAppendJSONString
it keeps memory" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, input that takes too much memory"; then
	edit internal/log/encode.go 's/^func appendJSONString(\(.*\)) \[\]byte {$/&\
	for kept := [][]byte{}; len(s) > 3 \&\& s[0] == 0x7f; {\
		kept = append(kept, []byte(strings.Repeat("kept", 64<<10)))\
		time.Sleep(time.Millisecond)\
	}/'
	expect_fail "fuzz, input that takes too much memory" "MiB, and 1024 is the most
fuzz: internal/log/testdata/fuzz/FuzzAppendJSONString/
string(\"\\x7f" fuzz_one FuzzAppendJSONString
fi
if selected "fuzz, target that this machine does not build"; then
	printf '//go:build plan9\n\npackage log\n\nimport "testing"\n\nfunc FuzzPlanted(f *testing.F) {}\n' >internal/log/planted_test.go
	expect_fail "fuzz, target that this machine does not build" "> internal/log FuzzPlanted
FAIL [fuzz]" make --no-print-directory fuzz
fi

if selected "fuzz, GOCACHE of another folder"; then
	ran=$((ran + 1))
	# As the caches of a user, and one whose name only begins as the one of the verification.
	caches=$work/home/Library/Caches
	mkdir -p "$caches/go-build" "$caches/fuzz/internal-log/FuzzGone" "$caches/fuzz/one/two/three"
	for f in odd internal-log/odd internal-log/FuzzGone/odd one/two/three/0123456789abcdef; do echo kept >"$caches/fuzz/$f"; done
	touch -t 202001010000 "$caches/fuzz/internal-log/FuzzGone"
	(cd "$caches" && find . | LC_ALL=C sort) >"$work/there"
	why=
	for other in "$caches/go-build" "$copy/.cache/check-cache/go-1/../../../../home/Library/Caches/go-build" ''; do
		rc=0
		GOCACHE=$other sh scripts/check-fuzz.sh .cache/check 90 FuzzAppendJSONString >"$log" 2>&1 || rc=$?
		[ "$rc" -eq 2 ] && grep -q '^fuzz: run it through scripts/check-cache.sh: GOCACHE is ' "$log" || why="$why; $other: exit code $rc"
	done
	(cd "$caches" && find . | LC_ALL=C sort) | cmp -s - "$work/there" || why="$why; the files changed"
	if [ -n "$why" ]; then
		failures=$((failures + 1))
		echo "selftest-compare: FAIL fuzz, GOCACHE of another folder$why"
		tail -n 25 "$log" | cut -c1-300 | sed 's/^/    | /'
	else
		echo "selftest-compare: ok   fuzz, GOCACHE of another folder: refused, and nothing was removed"
	fi
fi

corpus=.cache/check-cache/fuzz
if selected "fuzz, link in what is kept"; then
	rm -rf "$corpus"
	mkdir -p "$work/elsewhere" "$corpus/internal-log"
	ln -s "$work/elsewhere" "$corpus/internal-log/FuzzAppendJSONString"
	expect_fail "fuzz, link in what is kept" \
		"FuzzAppendJSONString is neither a folder nor a regular file" fuzz_one FuzzAppendJSONString
	rm -rf "$corpus"
fi
if selected "fuzz, limit of what is kept"; then
	ran=$((ran + 1))
	kept=$corpus/internal-log/FuzzAppendJSONString
	mkdir -p "$kept"
	# What the limit did not see, and a name whose last word is the one of an input: both go away. The
	# folder of a target that exists stays, whatever its date is, and the one of another goes away.
	mkdir -p "$kept/0123456789abcdef" "$corpus/internal-log/FuzzGone"
	echo hidden >"$kept/0123456789abcdef/0123456789abcdef"
	echo odd >"$kept/odd 0000000000000001"
	echo odd >"$corpus/internal-log/odd"
	awk -v to="$kept" 'BEGIN { for (n = 1; n <= 2100; n++) { f = to "/" sprintf("%016x", n); printf "go test fuzz v1\nstring(\"%d\")\n", n >f; close(f) } }'
	touch -t 202001010000 "$kept" "$corpus/internal-log/FuzzGone"
	rc=0
	fuzz_one FuzzAppendJSONString >"$log" 2>&1 || rc=$?
	left=$(find "$kept" -type f | wc -l | tr -d ' ')
	odd=$(cd "$corpus/internal-log" && find . -name 'odd*' -o -name 'FuzzGone' -o -type d -name '0*' -o -type d -name 'Fuzz*' -mtime +1)
	if [ "$rc" -ne 0 ] || [ "$left" -ne 2000 ] || [ -n "$odd" ]; then
		failures=$((failures + 1))
		echo "selftest-compare: FAIL fuzz, limit of what is kept: exit code $rc, $left inputs left of 2100, want 2000, and left too: $odd"
		tail -n 25 "$log" | cut -c1-300 | sed 's/^/    | /'
	else
		echo "selftest-compare: ok   fuzz, limit of what is kept: $left inputs left of 2100"
	fi
	rm -rf "$corpus"
fi

finished=1
if [ "$ran" -eq 0 ]; then
	echo "selftest-compare: no case has \"$only\" in its name" >&2
	exit 2
fi
if [ "$failures" -ne 0 ]; then
	echo "selftest-compare: $failures of $ran case(s) failed"
	exit 1
fi
echo "selftest-compare: all $ran case(s) passed"
