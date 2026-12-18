# Build the hub binary. The image carries no web client: set WAVVON_WEB_CLIENT
# (an https:// address of a built client, or a path mounted into the container)
# to host one.
#
#   docker build -f crates/hub/Dockerfile -t ghcr.io/wavvon/hub:latest .

# ── Rust build stage ──────────────────────────────────────────────────────────
# Builder and runtime MUST be pinned to the same Debian release: a floating
# rust:1-slim tracks the newest Debian, and a binary built against its glibc
# will not start on an older runtime base (bit us on v0.2.1: GLIBC_2.38).
FROM rust:1-slim-trixie AS builder

# perl + make came in for a vendored OpenSSL, which left with webauthn-rs.
# Kept until an image build without them confirms the remaining native
# build scripts (aws-lc-sys, ring) do not need them.
RUN apt-get update && apt-get install -y \
    perl \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .
RUN cargo build --release -p wavvon-hub

# ── runtime ───────────────────────────────────────────────────────────────────
FROM debian:trixie-slim

# postgresql-client: `wavvon-hub backup` / `restore` shell out to
# pg_dump/pg_restore. Without them in the image the backup command an operator
# is told to run before every upgrade fails on the box where they run it.
# Trixie's client is PG 17, which dumps from every server back to our declared
# floor of 14 (pg_dump is forward-compatible with older servers).
# libxml2: the bundled PostgreSQL (used when WAVVON_DATABASE_URL is unset)
# links it dynamically, and trixie-slim does not ship it.
RUN apt-get update && apt-get install -y \
    ca-certificates \
    postgresql-client \
    libxml2 \
    && rm -rf /var/lib/apt/lists/*

# initdb refuses to run as root, so bundled mode needs an unprivileged user.
# The ownership is copied into a fresh named volume; a bind-mounted host
# directory has to be chowned to this uid by the operator.
RUN groupadd --system --gid 10001 wavvon \
    && useradd --system --uid 10001 --gid wavvon --home-dir /data wavvon \
    && mkdir -p /data && chown wavvon:wavvon /data

# The hub writes hub_identity.json (and, in bundled mode, the database) into
# the working directory. Mount a volume here so data survives restarts.
WORKDIR /data
VOLUME ["/data"]

COPY --from=builder /build/target/release/wavvon-hub /usr/local/bin/wavvon-hub

# HTTP API
EXPOSE 3000
# Voice UDP relay
EXPOSE 3001/udp

# All env vars the hub reads. Override in docker-compose.yml or with -e flags.
ENV WAVVON_HTTP_PORT=3000
ENV WAVVON_VOICE_UDP_PORT=3001
# ENV WAVVON_TLS_CERT=/certs/fullchain.pem
# ENV WAVVON_TLS_KEY=/certs/privkey.pem
# ENV WAVVON_FARM_URL=http://farm:4000
# ENV WAVVON_LOG_FORMAT=json
# ENV WAVVON_OTLP_ENDPOINT=http://otel-collector:4318

USER wavvon

ENTRYPOINT ["/usr/local/bin/wavvon-hub"]
