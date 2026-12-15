# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /app

# Cache dependency compilation separately from source changes
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    printf 'fn main() {}\n' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src

# Build the actual binary
COPY src ./src
RUN find src -type f -exec touch {} + && \
    cargo build --release --locked && \
    cp target/release/research-gateway /usr/local/bin/research-gateway && \
    strip /usr/local/bin/research-gateway || true

FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 gateway && \
    useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /var/lib/research-gateway --shell /usr/sbin/nologin gateway && \
    mkdir -p /var/lib/research-gateway /etc/research-gateway && \
    chown -R gateway:gateway /var/lib/research-gateway /etc/research-gateway

COPY --from=builder /usr/local/bin/research-gateway /usr/local/bin/research-gateway

ENV GATEWAY_BIND=0.0.0.0:3100 \
    GATEWAY_DB_PATH=/var/lib/research-gateway/gateway.db \
    GATEWAY_KEYS_FILE=/etc/research-gateway/keys

USER gateway

VOLUME ["/var/lib/research-gateway"]
EXPOSE 3100

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["sh", "-c", "PORT=${GATEWAY_BIND##*:}; curl -fsS \"http://127.0.0.1:${PORT:-3100}/healthz\" || exit 1"]

ENTRYPOINT ["/usr/local/bin/research-gateway"]
