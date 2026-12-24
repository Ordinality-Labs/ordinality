# syntax=docker/dockerfile:1.7
# Single-tenant self-hosted Ordinality governance appliance image.
# Intentionally builds ONLY production appliance binaries and omits the
# qualification/dev `pqvcs-hosted-service --echo` binary.

ARG RUST_IMAGE=rust:1.86-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

FROM ${RUST_IMAGE} AS builder

WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . .

ENV LC_ALL=C
RUN cargo build --release --locked \
    -p pqvcs-m8-production-service --bin pqvcs-m8-production-service \
    -p pqvcs-hosted-service \
    --bin witness_operator \
    --bin backup_custody \
    --bin telemetry_server \
    --bin pqvcs-appliance

FROM ${RUNTIME_IMAGE} AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 ordinality \
    && useradd --system --uid 1001 --gid 1001 --home-dir /var/lib/ordinality --create-home ordinality

COPY --from=builder /src/target/release/pqvcs-m8-production-service /usr/local/bin/pqvcs-m8-production-service
COPY --from=builder /src/target/release/witness_operator /usr/local/bin/witness_operator
COPY --from=builder /src/target/release/backup_custody /usr/local/bin/backup_custody
COPY --from=builder /src/target/release/telemetry_server /usr/local/bin/telemetry_server
COPY --from=builder /src/target/release/pqvcs-appliance /usr/local/bin/pqvcs-appliance

RUN chmod 0755 \
    /usr/local/bin/pqvcs-m8-production-service \
    /usr/local/bin/witness_operator \
    /usr/local/bin/backup_custody \
    /usr/local/bin/telemetry_server \
    /usr/local/bin/pqvcs-appliance \
    && mkdir -p /var/lib/ordinality \
    && chown -R ordinality:ordinality /var/lib/ordinality

USER ordinality:ordinality
WORKDIR /var/lib/ordinality

EXPOSE 8443 8444 8445 8446 8447
ENTRYPOINT ["/usr/local/bin/pqvcs-m8-production-service"]
CMD ["--config", "/var/lib/ordinality/service-config.json"]
