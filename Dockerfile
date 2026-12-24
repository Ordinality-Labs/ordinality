# syntax=docker/dockerfile:1
#
# Evaluation container for Ordinality (early developer preview).
# Builds `ord` (pqvcs-cli) and `pqvcs-sign` with the pinned Rust 1.100.1
# toolchain from rust-toolchain.toml and packages them into a minimal Debian
# runtime image with git, bash, and python3 for disposable-repository evaluation.

FROM rust:1.100.1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign

FROM debian:12.11-slim AS runtime

LABEL org.opencontainers.image.title="Ordinality Evaluation Container" \
      org.opencontainers.image.description="Local-first early developer preview of Ordinality (ord and pqvcs-sign). No server, no numbered release, no frozen file format, and no cryptographic certification." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        git \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash dev \
    && mkdir -p /workspace \
    && chown dev:dev /workspace

COPY --from=builder /src/target/release-dist/ord /usr/local/bin/ord
COPY --from=builder /src/target/release-dist/ord /usr/local/bin/ordinality
COPY --from=builder /src/target/release-dist/pqvcs-sign /usr/local/bin/pqvcs-sign

RUN chmod 0755 /usr/local/bin/ord /usr/local/bin/ordinality /usr/local/bin/pqvcs-sign \
    && printf '%s\n' \
      'case $- in *i*)' \
      '  printf "\nOrdinality Evaluation Container (early developer preview)\n"' \
      '  printf "Local-first preview only: no server, draft unfrozen file formats, no CNSA 2.0/FIPS certification.\n"' \
      '  printf "Try: ord --version | pqvcs-sign --version | ord init\n\n"' \
      ';; esac' \
      >> /home/dev/.bashrc \
    && chown dev:dev /home/dev/.bashrc

USER dev
WORKDIR /workspace

CMD ["/bin/bash"]
