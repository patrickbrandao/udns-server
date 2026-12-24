package containers

// wantDockerfile is the Dockerfile of the repository, instruction by instruction, as it is today
// (task 055): every line of every instruction, exactly as written, without the comments and the
// blank lines between instructions. It is written here, not read from the Dockerfile, which is
// what the test checks (D-0053, "Limite da verificação do Dockerfile"): any instruction added,
// removed or changed fails make check (TestRepositoryFiles) until this text changes too, in the
// same commit, so that the review of the commit sees the change. Spaces are kept as they are:
// inside quotes and in the commands of RUN, Docker reads them.
//
// The checks of properties (the stage test, the lineage of the binary, GOFLAGS, the pins by
// digest, the user and the health check) still run on top of this one.
const wantDockerfile = `
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
ARG NODE_IMAGE=node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS deps
ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS rootfs
RUN echo container >/tmp/.udns-server-image && install -d -m 0755 /rootfs/etc /rootfs/etc/ssl /rootfs/etc/ssl/certs \
    && install -p -m 0444 /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs && install -m 0444 /tmp/.udns-server-image /rootfs
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc web/.nvmrc ./
RUN --mount=type=cache,id=udns-server-npm,target=/root/.npm \
    npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build
FROM deps AS source
ENV GOPROXY=off \
    GOCACHE=/tmp/gocache \
    HOME=/tmp
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/ web/
COPY deploy/examples/config.yaml deploy/examples/config.yaml
COPY deploy/dev/config.yaml deploy/dev/config.yaml
COPY docs/logging.md docs/logging.md
COPY --from=web /src/web/dist/ web/dist/
RUN chmod -R a+rX /src
FROM source AS test
USER 10001:10001
RUN --mount=type=cache,id=udns-server-gocache,target=/tmp/gocache,uid=10001,gid=10001 \
    go vet ./... && go test -count=1 -timeout=30m ./...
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
COPY --from=build --chown=0:0 --chmod=0555 /tmp/out/udns-server /usr/local/bin/udns-server
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 2053/udp 2053/tcp 2853/tcp 2853/udp 2080/tcp 2443/tcp 2443/udp 2054/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --start-interval=1s --retries=3 \
    CMD ["/usr/local/bin/udns-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/udns-server"]
CMD ["serve"]
`
