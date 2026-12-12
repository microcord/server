# syntax=docker/dockerfile:1.7
#
# Builds dcb into a small, non-root image. The Rust build always runs on the machine
# doing the build and cross-compiles for the target platform, so a multi-arch build
# (linux/amd64 + linux/arm64) needs no emulation and no Rust on the host.
#
#   docker build -t dcb .
#   docker buildx build --platform linux/amd64,linux/arm64 -t dcb .
#   docker buildx build --target binary --output dist .     # just the binary

ARG RUST_IMAGE=lukemathwalker/cargo-chef:latest-rust-1-bookworm

# ---- toolchain: Rust plus a C cross compiler for the target (ring and zstd build C code)
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS chef
ARG TARGETARCH
WORKDIR /src
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-gnu;  gnu=x86_64-linux-gnu ;; \
      arm64) target=aarch64-unknown-linux-gnu; gnu=aarch64-linux-gnu ;; \
      *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    echo "$target" > /rust-target; \
    rustup target add "$target"; \
    if [ "$(dpkg --print-architecture)" != "$TARGETARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$(echo $gnu | tr _ -)" "libc6-dev-$TARGETARCH-cross"; \
      rm -rf /var/lib/apt/lists/*; \
    fi
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
    CARGO_INCREMENTAL=0

# ---- dependency recipe: changes only when Cargo.toml / Cargo.lock change
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ---- build: dependencies first (cached layer), then dcb itself
FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --target "$(cat /rust-target)" --recipe-path recipe.json
COPY . .
RUN set -eux; \
    cargo build --release --locked --target "$(cat /rust-target)" --bin dcb; \
    mkdir -p /out /out/data/files; \
    cp "target/$(cat /rust-target)/release/dcb" /out/dcb

# ---- `--target binary`: only the executable, for `--output`
FROM scratch AS binary
COPY --from=builder /out/dcb /dcb

# ---- runtime: glibc + libgcc + CA certificates, no shell, runs as uid 65532
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=builder /out/dcb /usr/local/bin/dcb
COPY --from=builder --chown=65532:65532 /out/data /var/lib/dcb
COPY docker/dcb.toml /etc/dcb/dcb.toml
ENV DCB_CONFIG=/etc/dcb/dcb.toml
WORKDIR /var/lib/dcb
# API, gateway, CDN, voice WebSocket, voice media (UDP)
EXPOSE 8080 8081 8082 8083 50000/udp
# dcb shuts down cleanly on Ctrl-C (SIGINT).
STOPSIGNAL SIGINT
LABEL org.opencontainers.image.title="dcb" \
      org.opencontainers.image.description="A self-hosted backend compatible with Discord clients" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
ENTRYPOINT ["/usr/local/bin/dcb"]
