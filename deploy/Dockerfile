# syntax=docker/dockerfile:1.7
#
# Build one of the three runtime targets with BuildKit:
#   docker buildx build --target server  -t <server-image>  -f deploy/Dockerfile .
#   docker buildx build --target worker  -t <worker-image>  -f deploy/Dockerfile .
#   docker buildx build --target updater -t <updater-image> -f deploy/Dockerfile .
#
# The deployment Compose file consumes the resulting image digests. It never
# builds images at runtime.

FROM golang:1.26.0-bookworm AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-server ./cmd/server && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-worker ./cmd/worker && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-updater ./cmd/updater && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-fence-launcher ./cmd/fence-launcher && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-worker-supervisor ./cmd/worker-supervisor && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/sec-node-provision ./cmd/node-provision

FROM node:22.14.0-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM python:3.13.1-slim-bookworm AS engine-builder
ARG TARGETARCH
WORKDIR /build
COPY config/engines.lock.json config/engines.lock.json
COPY scripts/install_engines.py scripts/install_engines.py
RUN python3 scripts/install_engines.py --engine core --platform linux --arch ${TARGETARCH} --destination /opt/sec/bin

FROM debian:bookworm-slim AS runtime-base
ARG TARGETARCH
RUN apt-get update && \
    apt-get install --no-install-recommends --yes ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 sec && \
    useradd --system --uid 10001 --gid 10001 --home-dir /runtime --no-create-home sec && \
    install -d -o 10001 -g 10001 -m 0700 /runtime /runtime/worker /runtime/inputs /runtime/reports /vuln-data /opt/sec/bin /opt/sec/web

# Iter 1: per-target runtime. The server never executes the scan engines or
# the worker/updater binaries, so it only carries sec-server (its entrypoint),
# sec-node-provision (deploy scripts run it from the server image via
# --entrypoint /opt/sec/bin/sec-node-provision) and the web dist it serves
# via --ui-dir /opt/sec/web/dist. Worker-only packages (nftables for the
# fence, util-linux setpriv) move to the worker target.
# Iter 2: server-only base. Measured 2026-12-06: the 112 MB server image
# was 83 MB of Debian /usr (the bookworm-slim base alone is 78 MB) vs
# 23 MB of Go binaries + 1.7 MB web dist. The server binaries are static
# Go (CGO_ENABLED=0), and the only OS services
# they need are CA certificates (TLS) and tzdata (time.LoadLocation for
# Asia/Shanghai etc. in scheduler/scope). (Correction, iter 3: the server
# DOES exec one external tool, busybox ping, from
# internal/assets/reachability.go.) Alpine 3.21 is 8 MB; with
# ca-certificates + tzdata + the sec user it is ~10 MB. Worker/updater
# stay on Debian: they need nftables/util-linux and the engines.
FROM alpine:3.21 AS server-base
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S -g 10001 sec && \
    adduser -S -u 10001 -G sec -h /runtime -D sec && \
    mkdir -p /runtime /runtime/worker /runtime/inputs /runtime/reports /vuln-data /opt/sec/bin /opt/sec/web && \
    chown 10001:10001 /runtime /runtime/worker /runtime/inputs /runtime/reports /vuln-data /opt/sec/bin /opt/sec/web && \
    chmod 0700 /runtime /runtime/worker /runtime/inputs /runtime/reports /vuln-data /opt/sec/bin /opt/sec/web

# Iter 4: scratch server base. Measured 2026-12-06: the 35.2 MB Alpine
# server image is ~8.5 MB of Alpine /usr+lib+bin+etc. The server's only
# external exec is busybox ping (internal/assets/reachability.go); ssh is
# worker/node-deploy only and sec-node-provision is pure Go (no exec).
# The Go binaries are static (CGO_ENABLED=0). So scratch only needs:
# busybox (+musl) for ping, the CA bundle for TLS, full zoneinfo (time
# windows accept any IANA zone, so trimming zones is unsafe), passwd/group
# for uid 10001, and the runtime dirs. The alpine server-base stage below
# is now only a source stage that prepares those files.
FROM scratch AS server
COPY --from=server-base /bin /bin
COPY --from=server-base /lib /lib
COPY --from=server-base /etc/passwd /etc/passwd
COPY --from=server-base /etc/group /etc/group
COPY --from=server-base /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=server-base /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=server-base --chown=10001:10001 /tmp /tmp
COPY --from=server-base --chown=10001:10001 /runtime /runtime
COPY --from=server-base --chown=10001:10001 /vuln-data /vuln-data
COPY --from=go-builder --chmod=0755 --chown=10001:10001 /out/sec-server /out/sec-node-provision /opt/sec/bin/
COPY --from=web-builder --chown=10001:10001 /src/web/dist/ /opt/sec/web/dist/
ENV PATH=/bin
USER 10001:10001
ENTRYPOINT ["/opt/sec/bin/sec-server"]

FROM runtime-base AS worker
RUN apt-get update && \
    apt-get install --no-install-recommends --yes nftables util-linux && \
    rm -rf /var/lib/apt/lists/*
COPY --from=go-builder /out/sec-worker /out/sec-worker-supervisor /out/sec-fence-launcher /opt/sec/bin/
COPY --from=engine-builder /opt/sec/bin/ /opt/sec/bin/
RUN chmod 0755 /opt/sec/bin/sec-worker /opt/sec/bin/sec-worker-supervisor /opt/sec/bin/sec-fence-launcher /opt/sec/bin/nuclei /opt/sec/bin/trivy
# The supervisor needs root only to create the one-shot namespace and cgroup;
# the Worker drops to uid 10001 before starting an engine.
ENTRYPOINT ["/opt/sec/bin/sec-worker-supervisor"]

FROM runtime-base AS updater
COPY --from=go-builder /out/sec-updater /opt/sec/bin/
COPY --from=engine-builder /opt/sec/bin/ /opt/sec/bin/
RUN chmod 0755 /opt/sec/bin/sec-updater /opt/sec/bin/nuclei /opt/sec/bin/trivy
USER 10001:10001
ENTRYPOINT ["/opt/sec/bin/sec-updater"]
