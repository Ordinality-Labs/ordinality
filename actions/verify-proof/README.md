# Ordinality `verify-proof` GitHub Action

Verifies portable Ordinality `.ocp` proof bundles offline in GitHub Actions using `ord proof verify`. By default, it downloads and verifies a prebuilt `ord` binary (verified against `SHA256SUMS` — with fallback to `SHA256SUMS.txt` for earlier `v0.1.0-preview.N` tags — and GitHub build provenance attestation via `gh attestation verify` on standard releases), and runs verification offline without compiling Rust crates. Set `build-from-source: "true"` to compile `pqvcs-cli` (`ord`) from this repository's own source (`cargo build --profile <build-profile> --locked -p pqvcs-cli --bin ord`, defaulting to `release` with optional `release-dist`) on forks or unreleased commits (the standard release download step also supports `--allow-fallback` to a source build when no matching prebuilt binary is available, while checksum or attestation mismatches always fail closed).

> **Early developer preview.** Default `ord` is local-first early developer preview software with zero hosted network calls, no background daemon, no hosted multi-tenant SaaS or multi-user landing service (an opt-in self-hosted single-tenant governance appliance is packaged separately under [`deploy/appliance/`](../../deploy/appliance/README.md)), no numbered stable release, and no GitHub Marketplace listings. Tagged releases and preview prereleases (`v0.1.0-preview.N`) ship checksummed (`SHA256SUMS`) binaries for Linux (`x86_64`, `aarch64`), macOS (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`; ad-hoc signed / unsigned, not Apple Developer notarized), and Windows (`x86_64`, `aarch64`), while file formats remain drafts and not frozen, Git author and committer identities remain unverified claims, and neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant. No FIPS-validated build or cryptographic certification is offered, and `ord` device keys are software keys, not hardware-backed keys.

**Availability.** Workflows in other repositories can reference `uses: Ordinality-Labs/ordinality/actions/verify-proof@9b762cca91083515fb0d4bd026b8cb899133de74 # main` because this repository is public. See the copy-pasteable starter workflow in [`examples/ci/verify-proofs.yml`](../../examples/ci/verify-proofs.yml) and the CLI reference in [`docs/guides/proofs-and-hosted.md`](../../docs/guides/proofs-and-hosted.md).

## Example pull-request workflow

```yaml
name: verify-proofs
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Verify .ocp proof bundles
        id: verify
        uses: Ordinality-Labs/ordinality/actions/verify-proof@9b762cca91083515fb0d4bd026b8cb899133de74 # main
        with:
          files: |
            proofs/**/*.ocp
          trust-anchors: |
            .ord/signers
      - name: Show verification status
        if: always()
        env:
          STATUS: ${{ steps.verify.outputs.status }}
          VERIFIED_COUNT: ${{ steps.verify.outputs.verified-count }}
        run: echo "status=$STATUS verified-count=$VERIFIED_COUNT"
```

Pin this action—and every external action in your workflow—to a full 40-character commit SHA.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `files` | (required) | Glob patterns or file paths of `.ocp` proof bundles, one per line, relative to the workspace. `**` matches any depth. Each pattern must match at least one regular file, or the step fails and names the pattern. |
| `repo` | empty | Optional read-only repository path passed to `ord proof verify --repo` (supplies `.ord/signers` trust anchors). At least one of `trust-anchors` or `repo` is required. |
| `trust-anchors` | empty | Optional trusted signer public key files or directories (such as `.ord/signers`), one per line, passed as repeatable `--trust-anchors` flags. At least one of `trust-anchors` or `repo` is required. |
| `object-roots` | empty | Optional read-only content-addressed object roots, one per line, passed as repeatable `--object-root` flags. |
| `witness-trust-anchors` | empty | Optional path to a pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`). |
| `evaluation-time` | empty | Optional logical evaluation time in milliseconds for warrant predicates (`--evaluation-time`). |
| `json` | `false` | `true` prints the raw `ord proof verify --json` output for each file to step logs; `false` prints a concise status line per file. |
| `version` | empty | Ordinality release tag to download (for example `v0.1.0` or `latest`). Empty uses this action's semver tag ref when present, else `latest`. |
| `build-from-source` | `false` | `true` compiles `ord` from this repository's source with the pinned Rust `1.100.1` toolchain instead of downloading a prebuilt GitHub Release binary (useful for forks or unreleased commits). |
| `build-profile` | `release` | Cargo build profile for source builds: `release` (thin LTO, default for fast CI/verification builds) or `release-dist` (fat LTO distribution compaction). |
| `verify-attestation` | `true` | `true` verifies the downloaded release archive's GitHub build provenance attestation via `gh attestation verify`. |
| `token` | `${{ github.token }}` | GitHub token used when verifying build provenance attestations via `gh`. |
| `cache` | `true` | `true` caches the compiled `ord` binary, Cargo `target/` dependencies (`deps`, `build`, `.fingerprint`), and (if not already installed) the pinned Rust toolchain using SHA-pinned `actions/cache` whenever a source build runs (either `build-from-source: "true"` or after a prebuilt download fallback via `--allow-fallback`). |

## Outputs

| Output | Meaning |
| --- | --- |
| `status` | Overall verification status: `accepted`, `refused`, `incomplete`, or `error`. |
| `verified-count` | Number of `.ocp` proof bundles that passed offline verification. |
| `results-json` | Compact JSON array containing one entry per checked file (`file`, `status`, `exit_code`, `result`, and optional `error`). |

The action also writes a Markdown summary table with per-file verification status and exit codes to `$GITHUB_STEP_SUMMARY`.

## What it does

1. Validates all inputs and required tools (`files`, `repo`, `trust-anchors`, `object-roots`, `witness-trust-anchors`, `evaluation-time`, `json`, `cache`, `build-from-source`, `build-profile`, `verify-attestation`, and `jq` on `PATH`) before downloading or building, failing immediately if any check fails or if neither `trust-anchors` nor `repo` is configured.
2. By default (`build-from-source: "false"`), downloads the matching `ord` archive from GitHub Releases (verifying against `SHA256SUMS`, with fallback to `SHA256SUMS.txt` for earlier `v0.1.0-preview.N` tags, and verifying GitHub build provenance attestation on standard releases), fails closed on any checksum or attestation mismatch, and extracts `ord` without invoking `cargo build`.
3. Whenever a source build runs—either `build-from-source: "true"` or after a prebuilt download fallback (`--allow-fallback`) when no prebuilt binary is available—restores the compiled `ord` binary (when `cache: "true"`, keyed by `runner.os`, `runner.arch`, `build-profile`, `rust-toolchain.toml`, `Cargo.lock`, and the `pqvcs-cli` transitive workspace crate source hashes), restores the `Cargo.lock`-keyed Cargo `target/` dependency cache (`deps`, `build`, `.fingerprint`) and pinned Rust toolchain on a binary cache miss, compiles `ord` (`cargo build --profile <build-profile> --locked -p pqvcs-cli --bin ord`), and saves the caches on `main` pushes or forks.
4. Runs `ord proof verify --json` (using the documented `ORD_LEGACY_PROOF_JSON=1` compatibility mode for `results-json`) offline against every matched `.ocp` file (without network access and without taking a repository write lock), records outputs and the step summary, and fails the step on exit codes `1` (refused/malformed or JSON I/O error), `3` (incomplete proof), `2`/`64` (usage error), or `74` (human-mode I/O error).

## Permissions

- `contents: read` is sufficient. No write permissions or signing secrets are required.

## Tested on

The composite action is tested end-to-end on Linux (`ubuntu-latest`) runners in CI. On Apple Silicon macOS (`macos-15`) runners, CI smoke-tests `actions/verify-proof/run.sh` with a prebuilt `ord` binary (`ORD_BIN`, requiring Bash 4+ and `jq`), not the full composite action. Windows runners are untested.
