# pqvcs-sign GitHub Action

Signs release files and CI artifacts with post-quantum signatures, verifies every signature, and attaches the `.pqsig` files to the release. By default, it downloads and verifies a prebuilt `pqvcs-sign` binary (`v0.1.0-preview.N` preview archives verified against `SHA256SUMS.txt` or standard GitHub Release archives verified against `SHA256SUMS` and GitHub build provenance attestation via `gh attestation verify`) without invoking `cargo build` or `actions/cache`. Set `build-from-source: "true"` to compile from this repository's source (`cargo build --release --locked`) on forks or unreleased commits. See the [user guide](../../docs/onramp/README.md) for what a signature proves and what it doesn't.

**Availability.** Workflows in other repositories can reference `uses: Ordinality-Labs/ordinality/actions/sign@5d62bb20f79e1684a0ba036e278839660cfcf725 # v0.1.0-preview.1` because this repository is public. A copy-pasteable starter workflow is in [`examples/ci/sign-release.yml`](../../examples/ci/sign-release.yml). This remains an early developer preview with `v0.1.0-preview.N` prereleases, draft unfrozen file formats, no server, and no GitHub Marketplace listings.

## Setup

1. On your computer, with [GitHub CLI](https://cli.github.com) signed in: `pqvcs-sign setup-ci --repo owner/name`. This saves a new signing key as the Actions secret `PQVCS_SIGNING_KEY` and prints its Key_ID.
2. Publish the Key_ID in your README or `SECURITY.md`.
3. Add the Action to your release workflow (below).

## Example release workflow

```yaml
name: release
on:
  release:
    types: [published]
permissions:
  contents: read
jobs:
  sign:
    runs-on: ubuntu-latest
    permissions:
      contents: write          # attaching the .pqsig files needs it
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Build the release files
        run: make dist
      - name: Sign them
        id: sign
        uses: Ordinality-Labs/ordinality/actions/sign@5d62bb20f79e1684a0ba036e278839660cfcf725 # v0.1.0-preview.1
        with:
          files: |
            dist/*.tar.gz
            dist/*.zip
          key: ${{ secrets.PQVCS_SIGNING_KEY }}
      - name: Show the digests
        env:
          DIGESTS: ${{ steps.sign.outputs.digests }}
        run: printf '%s\n' "$DIGESTS"
```

On a `release` event the run's own release tag is used, and each `<file>.pqsig` is attached to that release. Pin the Action, like every action, to a full commit SHA.

If your repository has immutable releases turned on, assets can't be added after publishing: run this in the workflow that uploads assets to the draft release, before publishing it, with `tag:` set and `upload: release`.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `files` | (required) | Glob patterns, one per line, relative to the workspace. `**` matches any depth. Each pattern must match at least one regular file, or the step fails and names the pattern. |
| `key` | empty | The signing key's text, normally `${{ secrets.PQVCS_SIGNING_KEY }}`. Omit when using keyless GitHub OIDC (`permissions: id-token: write`). If provided and malformed (not valid `pqvcs-secret-key-v1:` lowercase hex), the step fails before building. |
| `profile` | `default` | Signing profile for ephemeral keys generated in keyless OIDC mode (`default` or `strict`). |
| `hash` | `sha384` | The artifact digest's hash: `sha384` or `sha512`. |
| `tag` | empty | The release tag. Empty means the release event's tag, or the pushed tag on a tag push. |
| `upload` | `auto` | `auto`: attach on a release event or a tag push, otherwise keep the files. `release`: always attach (fails before signing if no tag is found). `none`: never attach. |
| `overwrite` | `false` | `true` lets the upload replace existing release assets of the same name (`gh release upload --clobber`). |
| `dry-run` | `false` | `true` signs and verifies, prints the exact upload command, and runs no `gh` command. |
| `output-dir` | empty | Where to write the `.pqsig` files. Empty means next to each file. |
| `token` | `${{ github.token }}` | The token `gh` uses to attach files and verify build provenance attestations. |
| `version` | empty | Ordinality release tag to download (for example `v0.1.0` or `latest`). Empty uses this action's semver tag ref when present, else `latest`. |
| `build-from-source` | `false` | `true` compiles `pqvcs-sign` from this repository's source with the pinned Rust `1.100.1` toolchain instead of downloading a prebuilt GitHub Release binary (useful for forks or unreleased commits). |
| `verify-attestation` | `true` | `true` verifies the downloaded release archive's GitHub build provenance attestation via `gh attestation verify`. |
| `cache` | `false` | Opt-in Cargo registry and `pqvcs-sign` target caching via SHA-pinned `actions/cache` (only used when `build-from-source: "true"`). Leave `false` (default) for clean uncached builds; set `true` only on trusted runners where reusing cached build outputs is acceptable. |
| `timestamp-url` | empty | Optional RFC 3161 TSA URL for binding a timestamp token to OIDC attestations. |
| `binary-version` | empty | Optional pinned release tag for downloading a SHA-384 verified prebuilt `pqvcs-sign` binary instead of building from source. |
| `binary-sha384` | empty | Optional expected 96-hex SHA-384 digest for the prebuilt `pqvcs-sign` binary (otherwise looked up in `actions/sign/prebuilt-checksums.txt`). |
| `binary-url` | empty | Optional explicit download URL for the prebuilt `pqvcs-sign` binary. |

## Outputs

| Output | Meaning |
| --- | --- |
| `key-id` | The signing Key_ID. |
| `signatures` | The `.pqsig` paths, one per line. |
| `digests` | One line per signed file: `<Artifact_Digest>  <path>`, for example `sha384:<hex>  dist/app.tar.gz`. |
| `attestations` | The `.oidc.json` OIDC attestation paths, one per line (populated in keyless OIDC mode). |

## What it does

1. Validates all inputs and prerequisites (`key` format, `hash`, `upload`, `overwrite`, `dry-run`, `cache`, `build-from-source`, `verify-attestation`, any required release `tag`, `output-dir` path conflicts, `files` glob patterns, `jq` on `PATH`, and—when uploading with `dry-run: false`—`gh` on `PATH`, `GITHUB_REPOSITORY`, and `GH_TOKEN`) before downloading or building, failing at once if any check fails.
2. By default (`build-from-source: "false"`), downloads the matching `pqvcs-sign` archive from GitHub Releases (supporting `v0.1.0-preview.N` preview archives verified against `SHA256SUMS.txt` or standard release archives verified against `SHA256SUMS` and GitHub build provenance attestation), fails closed on any checksum or attestation mismatch, and extracts `pqvcs-sign` without invoking `cargo build` or `actions/cache`. `INPUT_KEY` and `PQVCS_SIGNING_KEY` are never present in the download or verification environment. If you opt in with `build-from-source: "true"`, it builds `pqvcs-sign` from `crates.io` and the lockfile with the pinned Rust `1.100.1` toolchain (still with `cache: "false"` by default, without `actions/cache` for either Cargo sources or build outputs, and keeping `INPUT_KEY` and `PQVCS_SIGNING_KEY` unset during cache restore, build, and cache save; only enable `cache: "true"` if your workflow's threat model trusts GitHub Actions cache entries for the signing binary).
3. Signs every file with these claims from the run: the repository URL, the commit, the tag, and the run URL. They are claims by the signer; GitHub doesn't vouch for them.
4. Verifies every signature against the key's own Key_ID.
5. Attaches the signatures, if `upload` says so, with `gh release upload --repo <repo> [--clobber] -- <tag> <files>`.

The key reaches only `pqvcs-sign sign` through its environment, and `actions/sign/run.sh` unsets it before reading `key_id` from the JSON output. It is never a command-line argument or a file, and every `gh` command runs with it removed from the environment. The Action runs no `gh` subcommand other than `release view` and `release upload`, so it never creates, edits or deletes a release or a tag.

**Tag pushes with no release yet.** With `upload: auto` on a tag push, the Action first checks for the release with `gh release view`. If there is none yet, it uploads nothing, keeps the `.pqsig` files (and any staged copies for `#`-bearing or duplicate-basename files) under workspace-relative paths, and prints a notice with a workspace-relative `gh release upload` command to run in a later step of the same job (or after preserving the files with `actions/upload-artifact` before the job ends). With `upload: release`, a failed upload fails the step with a message that names the tag and says to create the release before this step or to use `upload: none`.

## Permissions

- `contents: write` only when the Action attaches files to a release.
- `contents: read` is enough for `upload: none` or `dry-run: true`.

## Tested on

Linux runners only. macOS and Windows runners are untested.
