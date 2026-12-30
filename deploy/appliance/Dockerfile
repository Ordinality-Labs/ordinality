# syntax=docker/dockerfile:1.7
# Single-tenant self-hosted Ordinality governance appliance image.
# Builds the production service, consolidated daemon runner, and appliance CLI
# with PostgreSQL support enabled.

ARG RUST_IMAGE=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_IMAGE=docker.io/library/debian:12.11-slim@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef

FROM ${RUST_IMAGE} AS builder

WORKDIR /src
RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    pkg-config \
    libssl-dev

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates

ENV LC_ALL=C CARGO_INCREMENTAL=0

RUN --mount=type=cache,id=appliance-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=appliance-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=appliance-target,target=/src/target,sharing=locked \
    --mount=type=bind,source=scripts/build-appliance-binaries.sh,target=/tmp/build-appliance-binaries.sh,readonly \
    --mount=type=bind,source=scripts/prune_target_cache.py,target=/tmp/prune-scripts/prune_target_cache.py,readonly \
    --mount=type=bind,source=scripts/prune_target_cache_units.py,target=/tmp/prune-scripts/prune_target_cache_units.py,readonly \
    set -eu; \
    active_units="$(mktemp /tmp/appliance-active-units.XXXXXX)"; \
    trap 'rm -f "$active_units"' EXIT; \
    bash /tmp/build-appliance-binaries.sh \
        --target-dir /src/target \
        --out-dir /out \
        --active-units-file "$active_units"; \
    PYTHONDONTWRITEBYTECODE=1 python3 /tmp/prune-scripts/prune_target_cache.py \
        --target /src/target \
        --active-units "$active_units"; \
    rm -rf \
        /src/target/release/incremental \
        /src/target/release/pqvcs-m8-production-service \
        /src/target/release/pqvcs-m8-production-service.d \
        /src/target/release/pqvcs-hosted-service \
        /src/target/release/pqvcs-hosted-service.d \
        /src/target/release/pqvcs-appliance \
        /src/target/release/pqvcs-appliance.d \
        /src/target/release/deps/pqvcs_m8_production_service-* \
        /src/target/release/deps/pqvcs_hosted_service-* \
        /src/target/release/deps/pqvcs_appliance-*

FROM ${RUNTIME_IMAGE} AS runtime-base

LABEL org.opencontainers.image.title="Ordinality Self-Hosted Governance Appliance" \
      org.opencontainers.image.description="Single-tenant self-hosted Ordinality governance appliance (pqvcs-m8-production-service, pqvcs-hosted-service, pqvcs-appliance) with OIDC IAM and SIEM JSONL audit export." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="LicenseRef-Ordinality-Commercial"

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && groupadd --system --gid 1001 ordinality \
    && useradd --system --uid 1001 --gid 1001 --home-dir /var/lib/ordinality --create-home ordinality

WORKDIR /var/lib/ordinality

EXPOSE 8443 8444 8445 8446 8447 8448
ENTRYPOINT ["/usr/local/bin/pqvcs-m8-production-service"]
CMD ["--config", "/var/lib/ordinality/service-config.json"]

FROM runtime-base AS runtime-prebuilt

COPY --from=prebuilt pqvcs-m8-production-service /usr/local/bin/pqvcs-m8-production-service
COPY --from=prebuilt pqvcs-hosted-service /usr/local/bin/pqvcs-hosted-service
COPY --from=prebuilt pqvcs-appliance /usr/local/bin/pqvcs-appliance

RUN chmod 0755 \
    /usr/local/bin/pqvcs-m8-production-service \
    /usr/local/bin/pqvcs-hosted-service \
    /usr/local/bin/pqvcs-appliance \
    && mkdir -p /var/lib/ordinality \
    && chown -R ordinality:ordinality /var/lib/ordinality

USER ordinality:ordinality

FROM runtime-base AS runtime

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
