# syntax=docker/dockerfile:1.6

FROM rustlang/rust:nightly-bookworm AS builder
WORKDIR /app

# Cache dependencies by copying manifest files first.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo "fn main() {}" > src/main.rs \
    && cargo fetch --locked \
    && rm -rf src

COPY src ./src

RUN RUSTFLAGS="-C target-cpu=x86-64-v4" cargo build --locked --release --target x86_64-unknown-linux-gnu

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app

COPY --from=builder /app/target/x86_64-unknown-linux-gnu/release/udp-relay /usr/local/bin/udp-relay

ENV PORT=8080
EXPOSE 8080/tcp
EXPOSE 7878/udp

USER nonroot
ENTRYPOINT ["/usr/local/bin/udp-relay"]
