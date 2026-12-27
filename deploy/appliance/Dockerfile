# syntax=docker/dockerfile:1.7
# Single-tenant self-hosted Ordinality governance appliance image.
# Builds the production service, consolidated daemon runner, and appliance CLI
# with PostgreSQL support enabled.

ARG RUST_IMAGE=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_IMAGE=docker.io/library/debian:12.11-slim@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef

FROM ${RUNTIME_IMAGE} AS manifests

WORKDIR /src
COPY crates ./crates
RUN set -eu; \
    mkdir -p /manifests/crates; \
    for manifest in crates/*/Cargo.toml; do \
        crate_dir="$(dirname "$manifest")"; \
        dest="/manifests/${crate_dir}"; \
        mkdir -p "${dest}/src"; \
        cp "$manifest" "${dest}/Cargo.toml"; \
        printf '%s\n' '// dummy lib for dependency prebuild' > "${dest}/src/lib.rs"; \
        if [ -f "${crate_dir}/build.rs" ]; then \
            printf '%s\n' 'fn main() {}' > "${dest}/build.rs"; \
        fi; \
        awk ' \
            function flush() { \
                if (section != "") { \
                    if (path != "") { \
                        print path; \
                    } else if (name != "") { \
                        if (section == "test") print "tests/" name ".rs"; \
                        else if (section == "example") print "examples/" name ".rs"; \
                        else if (section == "bench") print "benches/" name ".rs"; \
                        else if (section == "bin") print "src/bin/" name ".rs"; \
                    } \
                } \
                section = ""; name = ""; path = ""; \
            } \
            /^\[\[(bin|test|example|bench)\]\]/ { \
                flush(); \
                section = $0; \
                sub(/^\[\[/, "", section); \
                sub(/\]\].*/, "", section); \
                next; \
            } \
            /^\[/ { flush(); next; } \
            section != "" && /^[[:space:]]*name[[:space:]]*=[[:space:]]*"[^"]*"/ { \
                name = $0; \
                sub(/^[[:space:]]*name[[:space:]]*=[[:space:]]*"/, "", name); \
                sub(/".*/, "", name); \
            } \
            section != "" && /^[[:space:]]*path[[:space:]]*=[[:space:]]*"[^"]*"/ { \
                path = $0; \
                sub(/^[[:space:]]*path[[:space:]]*=[[:space:]]*"/, "", path); \
                sub(/".*/, "", path); \
            } \
            END { flush(); } \
        ' "$manifest" | while IFS= read -r target_path; do \
            mkdir -p "${dest}/$(dirname "$target_path")"; \
            printf '%s\n' 'fn main() {}' > "${dest}/${target_path}"; \
        done; \
    done; \
    find /manifests -exec touch -t 197001010000 {} +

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
COPY --from=manifests /manifests/crates ./crates

ENV LC_ALL=C CARGO_INCREMENTAL=0
RUN --mount=type=cache,id=appliance-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=appliance-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=appliance-target,target=/src/target,sharing=locked \
    RUSTUP_TOOLCHAIN="${RUST_VERSION}" cargo build --release --locked \
        -p pqvcs-m8-production-service --features postgres --bin pqvcs-m8-production-service \
        -p pqvcs-hosted-service --features postgres \
        --bin pqvcs-hosted-service \
        --bin pqvcs-appliance \
    && rm -rf \
        /src/target/release/.fingerprint/pqvcs-* \
        /src/target/release/deps/libpqvcs_* \
        /src/target/release/deps/pqvcs_* \
        /src/target/release/build/pqvcs-* \
        /src/target/release/pqvcs-*

COPY crates ./crates

RUN --mount=type=cache,id=appliance-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=appliance-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=appliance-target,target=/src/target,sharing=locked \
    --mount=type=bind,source=scripts/__init__.py,target=/tmp/prune-scripts/scripts/__init__.py,readonly \
    --mount=type=bind,source=scripts/prune_target_cache.py,target=/tmp/prune-scripts/scripts/prune_target_cache.py,readonly \
    --mount=type=bind,source=scripts/prune_target_cache_units.py,target=/tmp/prune-scripts/scripts/prune_target_cache_units.py,readonly \
    set -eu; \
    active_units="$(mktemp /tmp/appliance-active-units.XXXXXX)"; \
    trap 'rm -f "$active_units"' EXIT; \
    RUSTUP_TOOLCHAIN="${RUST_VERSION}" cargo build --release --locked \
        --message-format=json-render-diagnostics \
        -p pqvcs-m8-production-service --features postgres --bin pqvcs-m8-production-service \
        -p pqvcs-hosted-service --features postgres \
        --bin pqvcs-hosted-service \
        --bin pqvcs-appliance \
        > "$active_units"; \
    install -Dm0755 /src/target/release/pqvcs-m8-production-service /out/pqvcs-m8-production-service; \
    install -Dm0755 /src/target/release/pqvcs-hosted-service /out/pqvcs-hosted-service; \
    install -Dm0755 /src/target/release/pqvcs-appliance /out/pqvcs-appliance; \
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/tmp/prune-scripts python3 -m scripts.prune_target_cache \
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

FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="Ordinality Self-Hosted Governance Appliance" \
      org.opencontainers.image.description="Single-tenant self-hosted Ordinality governance appliance (pqvcs-m8-production-service, pqvcs-hosted-service, pqvcs-appliance) with OIDC IAM and SIEM JSONL audit export." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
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
