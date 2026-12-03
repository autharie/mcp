# 1.94 at least: the AWS SDK the object store adapter uses declares that as its
# minimum, and 1.91 refuses the whole workspace before compiling a line. A
# developer toolchain is newer than this image, so the mismatch only shows up
# here.
FROM rust:1.96-bookworm AS chef

WORKDIR /usr/local/src/mcp

RUN cargo install cargo-chef --version 0.1.77 --locked

# --- Plan: extract a recipe of the workspace dependency graph ----------
# Only the manifests and the lockfile shape this file, so a source-only
# change leaves the recipe -- and therefore the cook layer -- untouched.
FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# --- Cook: build every dependency from the recipe ----------------------
# Cached as long as the dependency graph is stable. This is the layer
# that used to be faked with dummy sources, and the reason the per-crate
# COPY list existed at all.
FROM chef AS builder

COPY --from=planner /usr/local/src/mcp/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

# --- Build the workspace binaries --------------------------------------
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim AS runtime

RUN \
    apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates=20230311+deb12u1 \
    libssl3=3.0.17-1~deb12u2 && \
    rm -rf /var/lib/apt/lists/* && \
    addgroup \
    --system \
    --gid 1000 \
    autharie && \
    adduser \
    --system \
    --no-create-home \
    --disabled-login \
    --uid 1000 \
    --gid 1000 \
    autharie

USER autharie

FROM runtime AS mcp-gateway

COPY --from=builder /usr/local/src/mcp/target/release/mcp-gateway /usr/local/bin/

EXPOSE 8080

ENTRYPOINT [ "mcp-gateway" ]

FROM runtime AS ferriskey-mcp

COPY --from=builder /usr/local/src/mcp/target/release/ferriskey-mcp /usr/local/bin/

EXPOSE 8080

ENTRYPOINT [ "ferriskey-mcp" ]

FROM runtime AS mcp

COPY --from=builder /usr/local/src/mcp/target/release/autharie-mcp /usr/local/bin/

EXPOSE 8081

ENTRYPOINT [ "autharie-mcp" ]
