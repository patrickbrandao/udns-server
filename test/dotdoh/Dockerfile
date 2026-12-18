# Independent DNS-over-TLS and DNS-over-HTTPS client image for the [dot-doh] step of `make check-full`
# (specs/018; task 205). Uses the same pinned Debian Trixie digest and snapshot timestamp as
# test/compare/Dockerfile so BIND 9 `dig` (9.20.30) and Knot `kdig` (3.4.6) are reproducible across
# amd64 and arm64.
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
		bind9-dnsutils=1:9.20.30-1~deb13u1 knot-dnsutils=3.4.6-2; \
	rm -rf /var/lib/apt/lists/*
