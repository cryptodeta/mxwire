# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /usr/src/mxwire

COPY Cargo.toml Cargo.lock README.md ./
COPY src ./src

RUN cargo build --release --locked --bin mxwire

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mxwire \
    && useradd --system --uid 10001 --gid mxwire --home-dir /var/lib/mxwire --shell /usr/sbin/nologin mxwire \
    && mkdir -p /etc/mxwire /var/lib/mxwire/queue \
    && chown -R mxwire:mxwire /etc/mxwire /var/lib/mxwire

COPY --from=builder /usr/src/mxwire/target/release/mxwire /usr/local/bin/mxwire
COPY mxwire.example.toml /etc/mxwire/mxwire.toml

USER mxwire
WORKDIR /var/lib/mxwire

EXPOSE 25 465 587 8081

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8081/healthz || exit 1

ENTRYPOINT ["mxwire"]
CMD ["serve", "--config", "/etc/mxwire/mxwire.toml"]
