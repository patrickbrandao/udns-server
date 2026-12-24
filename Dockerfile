# Image of udns-server (specs/003, "Em contêiner").
#
# Stages: Go dependencies, files of the runtime root, web interface, sources, tests, binary
# and runtime. The tests run on every image build: the binary is built on top of the stage
# that ran them, so a failing test stops the build. The build stages run on the platform of
# the build machine and cross-compile the binary for the target platform (linux/amd64 or
# linux/arm64).
#
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     --build-arg VERSION=0.0.1 --build-arg COMMIT="$(git rev-parse HEAD)" \
#     --build-arg DATE="$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" .
#
# Base images are pinned by the digest of their multi-platform index. To update one, read
# the new digest with `docker buildx imagetools inspect <image>:<tag>`. The Go version
# matches go.mod; the Node.js major matches web/.nvmrc.
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
ARG NODE_IMAGE=node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818

# --- Go dependencies -------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS deps
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

# --- Files of the runtime root ---------------------------------------------------------
# The files that the runtime image gets besides the binary, with their modes set here: folders
# 0755 and files 0444, all owned by root (the COPY below sets the owner). Docker mounts
# resolv.conf and hosts into /etc at run time, so the service user must be able to traverse it.
# A COPY --chmod would apply the file mode to the folders it creates as well.
# /.udns-server-image tells the binary, which is the one of a host installation, to use the
# defaults of the image: /data/config.yaml, /data, ports 2053, 2853, 2080 and 2443. Its path and its
# text are the ones of cmd/udns-server/profile.go.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS rootfs
RUN echo container >/tmp/.udns-server-image && install -d -m 0755 /rootfs/etc /rootfs/etc/ssl /rootfs/etc/ssl/certs \
    && install -p -m 0444 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs && install -m 0444 /tmp/.udns-server-image /rootfs

# --- Web interface ---------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc web/.nvmrc ./
RUN --mount=type=cache,id=udns-server-npm,target=/root/.npm \
    npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- Sources ---------------------------------------------------------------------------
# Everything below works offline: modules come from the deps stage only.
FROM deps AS source
ENV GOPROXY=off \
    GOCACHE=/tmp/gocache \
    HOME=/tmp
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/ web/
# Read by the tests that check the configurations of deploy/: the commented example and the
# one of the development group. Only in the build stages, never in the runtime image.
COPY deploy/examples/config.yaml deploy/examples/config.yaml
COPY deploy/dev/config.yaml deploy/dev/config.yaml
# Read by the tests of internal/log that check docs/logging.md against the code. Only in the
# build stages, never in the runtime image.
COPY docs/logging.md docs/logging.md
COPY --from=web /src/web/dist/ web/dist/
# Make /src readable by the unprivileged test stage (10001:10001) even when the build context
# comes from a Linux checkout under umask 077 (0600 files, 0700 folders), keeping root as owner.
RUN chmod -R a+rX /src

# --- Tests -----------------------------------------------------------------------------
# go vet and the Go tests of every package, on Linux, as an unprivileged user, so that the
# permission tests see what the server sees in production. Nothing is excluded. The race
# detector needs cgo and runs in `make check` instead. -count=1 always runs the tests,
# even with a warm build cache; -timeout is the one of scripts/check-tests.sh, which says why.
FROM source AS test
USER 10001:10001
RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \
    go vet ./... && go test -count=1 -timeout=30m ./...

# --- Binary ----------------------------------------------------------------------------
# Built on top of the test stage: no tests, no binary. COMMIT and DATE left empty are reported as
# "unknown": the build context has no Git data. For a version, scripts/release.sh compiles the same
# binary, byte by byte, without the cache below, which every build shares, and puts it in the place
# of this stage: a change to the command changes that script too.
FROM test AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=""
ARG DATE=""
RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -buildvcs=false -ldflags "-s -w -buildid= -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /tmp/out/udns-server ./cmd/udns-server \
    && mkdir /tmp/out/data

# --- Runtime ---------------------------------------------------------------------------
# No shell, no package manager, no libraries: the static binary, the marker of the image, the
# third-party license notices (/LICENSES), the CA certificates for outgoing TLS (remote syslog,
# ACME, S3) and /data, the only writable folder. /etc holds only the CA certificates; Docker
# adds resolv.conf, hosts and hostname when it starts.
FROM scratch AS runtime
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=""
ARG DATE=""
LABEL org.opencontainers.image.title="udns-server" \
      org.opencontainers.image.description="Authoritative-only DNS server" \
      org.opencontainers.image.source="https://github.com/patrickbrandao/udns-server" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}"
COPY --from=rootfs --chown=0:0 /rootfs/ /
COPY --chown=0:0 --chmod=0444 cmd/udns-server/licenses/linux_${TARGETARCH}.txt /LICENSES
COPY --from=build --chown=10001:10001 --chmod=0750 /tmp/out/data /data
# Owned by root and not writable by the service user, even without a read-only root.
COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
# DNS, DoT, DoQ, HTTP, HTTPS (H1/H2/H3) and synchronization. Metrics and health (2055) stay on 127.0.0.1.
EXPOSE 2053/udp 2053/tcp 2853/tcp 2853/udp 2080/tcp 2443/tcp 2443/udp 2054/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --start-interval=1s --retries=3 \
    CMD ["/usr/local/bin/udns-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/udns-server"]
CMD ["serve"]
