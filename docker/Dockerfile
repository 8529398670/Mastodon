# syntax=docker/dockerfile:1

# --- build stage -----------------------------------------------------------
# Only this stage needs the Rust toolchain, the crate cache and the source.
# None of it survives into the shipped image.
#
# rust:alpine builds for the musl target, so the result is one statically
# linked binary with no libc to match. musl-dev is the C library's headers and
# start files; cmake and make are for the C code in rustls's crypto provider
# (aws-lc-sys). The image already has the C compiler.
FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev cmake make

WORKDIR /build

# The dependency layer. Only the manifests are copied, over empty sources, so
# Docker caches the download and compile of every crate until Cargo.toml or
# Cargo.lock changes: an edit to the Rust source re-runs only the build below.
# `macros` is a workspace member (the proc-macro crate), so it needs its own
# manifest here too.
COPY Cargo.toml Cargo.lock ./
COPY macros/Cargo.toml macros/Cargo.toml
RUN mkdir -p src macros/src \
 && echo 'fn main() {}' > src/main.rs \
 && : > macros/src/lib.rs \
 && cargo build --release --features container \
 && rm -rf src macros/src

# The real sources, and what is compiled into the binary: static/ (the
# frontend) and config/ (defaults.yaml, language.yaml, example_header.yaml,
# api.* and mcp.*). .dockerignore keeps config.yaml and secret.key out of the
# context, so they cannot be embedded.
COPY . .

# COPY keeps each file's own modification time, which can be older than the
# empty sources above; cargo would then think the crates are unchanged.
RUN touch src/main.rs macros/src/lib.rs

# One binary. The frontend is compiled into it, and account administration is
# the "manage" subcommand, so the image needs no static directory, no
# language.yaml and no second executable.
#
# --features container pins the image's fixed layout into the binary: config at
# /app/config/config.yaml with secret.key beside it, state in /app/data, the
# control socket on the tmpfs at /tmp, listening on 0.0.0.0. That is what
# replaces setting them through ENV, and why `docker exec <name> /app/server
# manage ...` needs nothing extra. The program itself reads no environment.
RUN cargo build --release --features container \
 && install -D target/release/server /out/server

# --- runtime stage ---------------------------------------------------------
FROM alpine:3.24 AS runtime

# ca-certificates is the only package added: without it any outbound HTTPS
# this app makes (webhooks) fails with an opaque certificate error.
#
# The uid/gid are fixed at 10001 rather than left to Alpine's system range.
# docker/run.sh grants this user the host's data directory, and this group
# read-write access to config.yaml and read access to secret.key; a number in
# the low hundreds is likely to belong to a real account on a Linux host, and
# that account would get the same access.
RUN apk add --no-cache ca-certificates \
 && addgroup -S -g 10001 app \
 && adduser -S -u 10001 -G app -h /app -s /sbin/nologin app

WORKDIR /app

COPY --from=builder /out/server ./

# Which build this is, passed by docker/lib.sh and read from beside the binary,
# so `docker exec <name> /app/server version` is as informative as a portable
# binary. It is written here and not compiled in: the values change on every
# run of the scripts, and compiling the server again takes minutes.
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG SKILL=
ARG SKILL_COMMIT=
RUN printf 'version=%s\ncommit=%s\ndate=%s\nskill=%s\nskill_commit=%s\n' \
    "$VERSION" "$COMMIT" "$BUILD_DATE" "$SKILL" "$SKILL_COMMIT" > build-info

# There is no ENV here, and no config.yaml or secret.key in the image
# (.dockerignore keeps them out -- an image layer is forever, and a key in
# one is everyone's). docker/run.sh mounts the project's config/config.yaml
# (writable) and config/secret.key (read-only) into /app/config at run time,
# so one image serves any deployment. Most settings apply while it runs --
# from the owner's Settings screen, or by editing config.yaml on the host;
# the rest need a restart, never a rebuild.
#
# server.static_dir (./static, i.e. /app/static) does not exist in this
# image, so the embedded frontend is used. Mounting over it, or putting a
# language.yaml in the data directory, is the supported way to run the shipped
# UI with different wording:
#   -v ./config/language.yaml:/app/data/language.yaml:ro

# Only the data directory is writable, and only by the app user. Everything
# else stays owned by root and read-only to the process -- so even a bug that
# lets someone run code in here cannot rewrite the binary or the frontend.
# docker/run.sh mounts /app/data as a volume and runs the container with
# --read-only, which is what makes that guarantee real rather than a
# convention.
# /app/config is only a mount point for config.yaml and secret.key; it stays
# root's. That is why the container rewrites config.yaml in place rather than
# by renaming a new file over it.
RUN mkdir -p /app/data /app/config && chown app:app /app/data

# Note: this ownership survives into a *named* volume, but a bind mount
# shadows it with the host's ownership. docker/run.sh uses a bind mount, so the
# database stays visible on the host for backups, and chowns that directory to
# this user before starting the container. Running this image against a bind
# mount without that step fails with "permission denied" on the database.

USER app

# No EXPOSE: the port is server.port in config.yaml, and docker/run.sh
# publishes it from there. A hardcoded EXPOSE would be stale documentation
# the first time someone changed it.
#
# `/app/server health` reads the same config.yaml for the port and asks
# /api/health, which touches nothing -- so a slow database query can never get
# a healthy container killed.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/server", "health"]

ENTRYPOINT ["/app/server"]
