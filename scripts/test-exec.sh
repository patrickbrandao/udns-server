#!/bin/sh
# Runs one Go test binary of the Linux run of `make check` (scripts/check-tests.sh passes it
# to go test -exec, task 039): `test-exec.sh <binary> <arguments...>`.
#
# The tests of internal/log (binary log.test) get UDNS_TEST_FULL_DIR=/udns-full, the tmpfs of
# 1 MiB of the container, so that TestFileDiskFull fills a real file system instead of
# skipping. Only them: the tests of internal/config load the environment of the process and
# refuse any UDNS_* variable that the server does not know, as the server does. When the
# test reads its folder some other way, this script goes away.
set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <test binary> [arguments...]" >&2
	exit 2
fi

case ${1##*/} in
log.test)
	UDNS_TEST_FULL_DIR=/udns-full
	export UDNS_TEST_FULL_DIR
	;;
esac
exec "$@"
