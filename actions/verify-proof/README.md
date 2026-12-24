# Ordinality `verify-proof` GitHub Action

Verifies portable Ordinality `.ocp` proof bundles offline in GitHub Actions using `ord proof verify`. On `ubuntu-latest`, it downloads and SHA-256 verifies the matching `v0.1.0-preview.N` Linux binary before execution, and falls back to building `pqvcs-cli` (`ord`) from this repository's own source (`cargo build --release --locked -p pqvcs-cli --bin ord`) when running from an untagged commit, when no matching preview asset exists, or when `build-from-source: "true"` is set.

> **Early developer preview.** Ordinality is a local-first early developer preview with no server, no daemon, no multi-user landing service, no numbered stable release, and no GitHub Marketplace listings. Preview prereleases (`v0.1.0-preview.N`) ship checksummed Linux and Windows binaries, while file formats remain drafts and not frozen, Git author and committer identities remain unverified claims, and neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant. No FIPS-validated build, hardware-backed keys, or cryptographic certification is offered.

**Availability.** Workflows in other repositories can reference `uses: Ordinality-Labs/ordinality/actions/verify-proof@5d62bb20f79e1684a0ba036e278839660cfcf725 # v0.1.0-preview.1` because this repository is public. See the copy-pasteable starter workflow in [`examples/ci/verify-proofs.yml`](../../examples/ci/verify-proofs.yml) and the CLI reference in [`docs/guides/proofs-and-hosted.md`](../../docs/guides/proofs-and-hosted.md).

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
        uses: Ordinality-Labs/ordinality/actions/verify-proof@5d62bb20f79e1684a0ba036e278839660cfcf725 # v0.1.0-preview.1
        with:
          files: |
            proofs/**/*.ocp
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
| `repo` | empty | Optional read-only repository path passed to `ord proof verify --repo`. |
| `object-roots` | empty | Optional read-only content-addressed object roots, one per line, passed as repeatable `--object-root` flags. |
| `witness-trust-anchors` | empty | Optional path to a pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`). |
| `evaluation-time` | empty | Optional logical evaluation time in milliseconds for warrant predicates (`--evaluation-time`). |
| `json` | `false` | `true` prints the raw `ord proof verify --json` output for each file to step logs; `false` prints a concise status line per file. |
| `cache` | `true` | `true` caches the compiled `ord` release binary (and, if not already installed, the pinned Rust toolchain) using SHA-pinned `actions/cache` during source-build fallback. Set to `false` to disable caching during source builds. |
| `build-from-source` | `false` | `true` skips preview binary download and compiles `ord` from source with the pinned Rust `1.100.1` toolchain. |

## Outputs

| Output | Meaning |
| --- | --- |
| `status` | Overall verification status: `accepted`, `refused`, `incomplete`, or `error`. |
| `verified-count` | Number of `.ocp` proof bundles that passed offline verification. |
| `results-json` | Compact JSON array containing one entry per checked file (`file`, `status`, `exit_code`, `result`, and optional `error`). |

The action also writes a Markdown summary table with per-file verification status and exit codes to `$GITHUB_STEP_SUMMARY`.

## What it does

1. Validates all inputs (`files`, `repo`, `object-roots`, `witness-trust-anchors`, `evaluation-time`, `json`, `cache`, `build-from-source`) before downloading or building, failing immediately if any check fails.
2. On `ubuntu-latest`, when `build-from-source: "false"` (default) and a matching `v0.1.0-preview.N` prerelease asset exists, downloads the Linux archive and `SHA256SUMS.txt`, strictly verifies the SHA-256 digest before extraction (aborting immediately on any mismatch), and runs the verified `ord` binary without installing Rust.
3. When `build-from-source: "true"`, on an untagged commit, or when no matching preview asset exists, falls back to building `ord` (`cargo build --release --locked -p pqvcs-cli --bin ord`). When `cache: "true"` (default), restores and saves the compiled `ord` release binary and pinned Rust toolchain via SHA-pinned `actions/cache` so repeat fallback runs skip cold Rust compilation.
4. Runs `ord proof verify --json` offline against every matched `.ocp` file (without network access and without taking a repository write lock), records outputs and the step summary, and fails the step on exit codes `1` (refused/malformed), `2` (incomplete proof or usage error), or `74` (I/O error).

## Permissions

- `contents: read` is sufficient. No write permissions or signing secrets are required.

## Tested on

Linux runners only (`ubuntu-latest`). macOS and Windows runners are untested.
