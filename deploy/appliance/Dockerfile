# syntax=docker/dockerfile:1.7
# Single-tenant self-hosted Ordinality governance appliance image.
# Builds the production service, consolidated daemon runner, and appliance CLI
# with PostgreSQL support enabled.

ARG RUST_IMAGE=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_IMAGE=docker.io/library/debian:12.11-slim@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef

FROM ${RUST_IMAGE} AS builder

WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates

ENV LC_ALL=C
RUN --mount=type=cache,id=appliance-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=appliance-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=appliance-target,target=/src/target,sharing=locked \
    RUSTUP_TOOLCHAIN="${RUST_VERSION}" cargo build --release --locked \
        -p pqvcs-m8-production-service --features postgres --bin pqvcs-m8-production-service \
        -p pqvcs-hosted-service --features postgres \
        --bin pqvcs-hosted-service \
        --bin pqvcs-appliance \
    && mkdir -p /out \
    && cp /src/target/release/pqvcs-m8-production-service \
          /src/target/release/pqvcs-hosted-service \
          /src/target/release/pqvcs-appliance \
          /out/

FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="Ordinality Self-Hosted Governance Appliance" \
      org.opencontainers.image.description="Single-tenant self-hosted Ordinality governance appliance (pqvcs-m8-production-service, pqvcs-hosted-service, pqvcs-appliance) with OIDC IAM and SIEM JSONL audit export." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 ordinality \
    && useradd --system --uid 1001 --gid 1001 --home-dir /var/lib/ordinality --create-home ordinality

COPY --from=builder /out/pqvcs-m8-production-service /usr/local/bin/pqvcs-m8-production-service
COPY --from=builder /out/pqvcs-hosted-service /usr/local/bin/pqvcs-hosted-service
COPY --from=builder /out/pqvcs-appliance /usr/local/bin/pqvcs-appliance

RUN chmod 0755 \
    /usr/local/bin/pqvcs-m8-production-service \
    /usr/local/bin/pqvcs-hosted-service \
    /usr/local/bin/pqvcs-appliance \
    && mkdir -p /var/lib/ordinality \
    && chown -R ordinality:ordinality /var/lib/ordinality

USER ordinality:ordinality
WORKDIR /var/lib/ordinality

EXPOSE 8443 8444 8445 8446 8447 8448
ENTRYPOINT ["/usr/local/bin/pqvcs-m8-production-service"]
CMD ["--config", "/var/lib/ordinality/service-config.json"]
