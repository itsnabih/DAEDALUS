# syntax=docker/dockerfile:1

# Phase 5 multi-stage container build (user-space proxy without eBPF).
FROM rust:1.89-bookworm AS builder
WORKDIR /app

# Copy workspace manifests first for dependency caching
COPY Cargo.toml Cargo.lock ./
COPY daedalus-core/Cargo.toml daedalus-core/Cargo.toml
COPY daedalus-ebpf-common/Cargo.toml daedalus-ebpf-common/Cargo.toml
COPY daedalus-detect/Cargo.toml daedalus-detect/Cargo.toml
COPY daedalus-labyrinth/Cargo.toml daedalus-labyrinth/Cargo.toml
COPY daedalus-telemetry/Cargo.toml daedalus-telemetry/Cargo.toml
COPY daedalus-proxy/Cargo.toml daedalus-proxy/Cargo.toml

# Copy workspace source trees
COPY daedalus-core/src daedalus-core/src
COPY daedalus-ebpf-common/src daedalus-ebpf-common/src
COPY daedalus-detect/src daedalus-detect/src
COPY daedalus-labyrinth/src daedalus-labyrinth/src
COPY daedalus-labyrinth/assets daedalus-labyrinth/assets
COPY daedalus-telemetry/src daedalus-telemetry/src
COPY daedalus-proxy/src daedalus-proxy/src
COPY config config

RUN cargo build --locked --release --bin daedalus

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app

COPY --from=builder /app/target/release/daedalus /usr/local/bin/daedalus
COPY --from=builder /app/config/daedalus.example.toml /app/config/daedalus.toml

ENV DAEDALUS_CONFIG=/app/config/daedalus.toml
EXPOSE 8443 9090
USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/daedalus"]
