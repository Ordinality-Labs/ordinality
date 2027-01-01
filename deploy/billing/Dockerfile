# syntax=docker/dockerfile:1.7
# Isolated Stripe billing webhook and ML-DSA-87 offline license-signing service
# container for GCP Cloud Run (`billing.ordinality.dev`).
#
# Security boundary:
# - Runs strictly outside the `ordinality.dev` Cloudflare Worker and outside
#   customer self-hosted appliances.
# - Mounts the ML-DSA-87 vendor root signing key from GCP Secret Manager at
#   runtime via `PQVCS_LICENSE_SIGNING_KEY_FILE`.
# - Ships system `ca-certificates` for TLS 1.3 verification of `api.stripe.com`
#   and `storage.googleapis.com`.

ARG RUST_IMAGE=docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_IMAGE=docker.io/library/debian:12.11-slim@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef

FROM ${RUST_IMAGE} AS builder

WORKDIR /src

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    pkg-config

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates

ENV LC_ALL=C CARGO_INCREMENTAL=0 AWS_LC_SYS_SMALL=1

RUN --mount=type=cache,id=billing-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=billing-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=billing-target,target=/src/target,sharing=locked \
    cargo build --locked --release -p pqvcs-hosted-service --bin pqvcs-billing-service \
    && mkdir -p /out \
    && cp /src/target/release/pqvcs-billing-service /out/pqvcs-billing-service \
    && /out/pqvcs-billing-service --help > /dev/null

FROM ${RUNTIME_IMAGE} AS runtime

LABEL org.opencontainers.image.title="Ordinality Billing & ML-DSA-87 License Service" \
      org.opencontainers.image.description="Isolated Stripe billing webhook, customer portal, and ML-DSA-87 offline license-signing service deployed on GCP Cloud Run." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="LicenseRef-Ordinality-Commercial"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 billing \
    && useradd --system --uid 1001 --gid 1001 --home-dir /nonexistent --no-create-home billing

COPY --from=builder /out/pqvcs-billing-service /usr/local/bin/pqvcs-billing-service
RUN chmod 0755 /usr/local/bin/pqvcs-billing-service

ENV PORT=8080 \
    PQVCS_BILLING_BIND=0.0.0.0:8080 \
    PQVCS_BILLING_ALLOWED_ORIGIN=https://ordinality.dev

EXPOSE 8080
USER billing:billing

ENTRYPOINT ["/usr/local/bin/pqvcs-billing-service"]
