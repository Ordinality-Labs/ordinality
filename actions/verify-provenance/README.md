# Ordinality `verify-provenance` GitHub Action

Verifies signed-history provenance offline in GitHub Actions using `ord provenance` with revset-scoped signer trust and revocation gating. By default, it downloads and verifies a prebuilt `ord` binary (verified against `SHA256SUMS` — with fallback to `SHA256SUMS.txt` for earlier `v0.1.0-preview.N` tags — and GitHub build provenance attestation via `gh attestation verify` on standard releases), and runs verification offline in read-only mode (without taking a repository write lock) with `--local-trust-only`. Set `build-from-source: "true"` to compile `pqvcs-cli` (`ord`) from this repository's own source.

> **Early developer preview.** Default `ord` is local-first early developer preview software with zero hosted network calls, no background daemon, no hosted multi-tenant SaaS or multi-user landing service (an opt-in self-hosted single-tenant governance appliance is packaged separately under [`deploy/appliance/`](../../deploy/appliance/README.md)), no numbered stable release, and no GitHub Marketplace listings. Tagged releases and preview prereleases (`v0.1.0-preview.N`) ship checksummed (`SHA256SUMS`) binaries for Linux (`x86_64`, `aarch64`), macOS (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`; ad-hoc signed / unsigned, not Apple Developer notarized), and Windows (`x86_64`, `aarch64`), while file formats remain drafts and not frozen, Git author and committer identities remain unverified claims, and neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant. No FIPS-validated build or cryptographic certification is offered, and `ord` device keys are software keys, not hardware-backed keys.

**Availability.** Workflows in other repositories can reference `uses: Ordinality-Labs/ordinality/actions/verify-provenance@9b762cca91083515fb0d4bd026b8cb899133de74 # main` (pinned to a commit SHA that includes this action). See the copy-pasteable starter workflow in [`examples/ci/verify-provenance.yml`](../../examples/ci/verify-provenance.yml).

## Example pull-request workflow

```yaml
name: verify-provenance
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - name: Verify signed-history provenance offline
        id: provenance
        uses: Ordinality-Labs/ordinality/actions/verify-provenance@9b762cca91083515fb0d4bd026b8cb899133de74 # main
        with:
          require-trusted: "true"
          local-trust-only: "true"
      - name: Show verification status
        if: always()
        env:
          STATUS: ${{ steps.provenance.outputs.status }}
        run: echo "status=$STATUS"
```

Pin this action—and every external action in your workflow—to a full 40-character commit SHA.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `revset` | empty | Ordinality revision or revset expression to verify (for example `main..@`). When empty on `pull_request` events, defaults to `<github.base_ref>..@`. |
| `repo` | `.` | Path to the Ordinality repository to verify, relative to the workspace. |
| `require-trusted` | `true` | `true` passes `--require-trusted` to `ord provenance`, failing closed if any human signer or agent delegator in the revset is untrusted or revoked. |
| `fail-on-revoked` | `false` | `true` passes `--fail-on-revoked` to `ord provenance`, failing closed on explicitly revoked signers or delegators while allowing unrevoked untrusted keys when `require-trusted` is `false`. |
| `local-trust-only` | `true` | `true` passes `--local-trust-only` so CI runners evaluate only the repository-local trust store without loading any user-global key store. |
| `json` | `false` | `true` prints the raw `ord provenance --format json` output to step logs; `false` prints a concise summary. |
| `version` | empty | Ordinality release tag to download (for example `v0.1.0` or `latest`). Empty uses this action's semver tag ref when present, else `latest`. |
| `build-from-source` | `false` | `true` compiles `ord` from this repository's source with the pinned Rust toolchain instead of downloading a prebuilt GitHub Release binary. |
| `build-profile` | `release` | Cargo build profile for source builds: `release` (thin LTO) or `release-dist` (fat LTO). |
| `verify-attestation` | `true` | `true` verifies the downloaded release archive's GitHub build provenance attestation via `gh attestation verify`. |
| `token` | `${{ github.token }}` | GitHub token used when verifying build provenance attestations via `gh`. |
| `cache` | `true` | `true` caches the compiled `ord` binary, Cargo `target/` dependencies, and pinned Rust toolchain via SHA-pinned `actions/cache` whenever a source build runs. |

## Outputs

| Output | Meaning |
| --- | --- |
| `status` | Machine-readable verdict: `verified`, `untrusted`, `revoked`, `verification_failed`, or `error`. |
| `result-json` | Compact `ordinality.cli.v1` JSON envelope emitted by `ord provenance --format json` (or a structured error object). |

The action also writes a Markdown summary table to `$GITHUB_STEP_SUMMARY`.

## Permissions

- `contents: read` is sufficient. No write permissions or signing secrets are required.

## Tested on

Designed for Linux (`ubuntu-latest`) and Apple Silicon macOS (`macos-15`) runners (using `shell: bash` and `jq`, matching `actions/verify-proof`). `ord provenance` is tested in CI on Linux (`ubuntu-latest`) and Apple Silicon macOS (`macos-15`); Windows runners are untested for this composite action.
