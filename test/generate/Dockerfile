# Independent BIND 9 (`named-checkzone`, `delv`, `dig`) + NLnet Labs `unbound` validator image
# for the [generate] step of `make check-full` (specs/023, D-0072; task 140).
# Uses the exact same pinned Debian Trixie digest and snapshot timestamp as
# test/compare/Dockerfile, test/groups/Dockerfile, and test/keys/Dockerfile so all validator
# binaries are bit-for-bit reproducible across amd64 and arm64.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN set -eu; \
	at=20261201T000000Z; \
	keyring=/usr/share/keyrings/debian-archive-keyring.pgp; \
	rm -f /etc/apt/sources.list.d/*; \
	for source in "debian trixie" "debian-security trixie-security"; do \
		echo "deb [signed-by=$keyring check-valid-until=no] http://snapshot.debian.org/archive/${source% *}/$at ${source#* } main"; \
	done >/etc/apt/sources.list; \
	apt-get -o Acquire::Retries=5 update; \
	DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
		bind9-dnsutils=1:9.20.30-1~deb13u1 bind9-utils=1:9.20.30-1~deb13u1 unbound=1.26.2-0+deb13u1; \
	rm -rf /var/lib/apt/lists/*; \
	command -v named-checkzone dnssec-verify delv dig unbound >/dev/null; \
	install -d -o 65534 -g 65534 -m 0700 /out /logs-export
