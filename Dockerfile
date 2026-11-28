# syntax=docker/dockerfile:1.6

FROM rust:1-bookworm AS builder
WORKDIR /app

# Target microarchitecture (default x86-64-v4 for GCP C3 / modern Xeon & EPYC).
# Override with e.g. `--build-arg TARGET_CPU=x86-64-v3` for older hosts.
ARG TARGET_CPU=x86-64-v4

# Cache dependency compilation in its own Docker layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo "pub fn _dummy() {}" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && RUSTFLAGS="-C target-cpu=${TARGET_CPU}" cargo build --locked --release --target x86_64-unknown-linux-gnu \
    && rm -rf src

# Build the actual crate.
COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && RUSTFLAGS="-C target-cpu=${TARGET_CPU}" cargo build --locked --release --target x86_64-unknown-linux-gnu

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app

COPY --from=builder /app/target/x86_64-unknown-linux-gnu/release/udp-relay /usr/local/bin/udp-relay

ENV PORT=8080
EXPOSE 8080/tcp
EXPOSE 7878/udp

STOPSIGNAL SIGTERM
USER nonroot
ENTRYPOINT ["/usr/local/bin/udp-relay"]
