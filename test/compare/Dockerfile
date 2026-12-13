# Image of the step [compare] of `make check-full`: the authoritative DNS servers that ours is
# compared with (D-0032). It is only for the tests, and nothing of it goes to the product, whose
# image is the one of the Dockerfile in the root. scripts/check-compare.sh builds it without a
# build context and removes it at the end.
#
# The official image of BIND 9.20 is only for amd64, and NSD has none, so the servers are the
# packages of Debian. The same build, at any time and in both architectures, gives the same
# versions: the base image is pinned by the digest of its multi-platform index, and the packages,
# with all their dependencies, come from the archive as it was at a given instant, which
# snapshot.debian.org keeps. apt checks the signature of Debian on it.
#
# To update: a new instant in `at`, the versions that it has, and the digest that
# `docker buildx imagetools inspect debian:trixie-slim` shows.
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
		bind9=1:9.20.30-1~deb13u1 knot=3.4.6-2 nsd=4.12.0-1; \
	rm -rf /var/lib/apt/lists/*
