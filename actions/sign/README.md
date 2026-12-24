# pqvcs-sign GitHub Action

Signs release files and CI artifacts with post-quantum signatures, verifies every signature, and attaches the `.pqsig` files to the release. On `ubuntu-latest`, it downloads and SHA-256 verifies the matching `v0.1.0-preview.N` Linux binary before execution, and falls back to building `pqvcs-sign` from this repository's own source (`cargo build --release --locked`) when running from an untagged commit, when no matching preview asset exists, or when `build-from-source: "true"` is set. See the [user guide](../../docs/onramp/README.md) for what a signature proves and what it doesn't.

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
| `key` | (required) | The signing key's text, normally `${{ secrets.PQVCS_SIGNING_KEY }}`. If it is empty (for example, the secret is missing), the step fails before building. |
| `hash` | `sha384` | The artifact digest's hash: `sha384` or `sha512`. |
| `tag` | empty | The release tag. Empty means the release event's tag, or the pushed tag on a tag push. |
| `upload` | `auto` | `auto`: attach on a release event or a tag push, otherwise keep the files. `release`: always attach (fails before signing if no tag is found). `none`: never attach. |
| `overwrite` | `false` | `true` lets the upload replace existing release assets of the same name (`gh release upload --clobber`). |
| `dry-run` | `false` | `true` signs and verifies, prints the exact upload command, and runs no `gh` command. |
| `output-dir` | empty | Where to write the `.pqsig` files. Empty means next to each file. |
| `token` | `${{ github.token }}` | The token `gh` uses to attach the files. |
| `cache` | `false` | Opt-in Cargo registry and `pqvcs-sign` target caching via SHA-pinned `actions/cache` during source-build fallback. Leave `false` (default) for clean uncached source builds; set `true` only on trusted runners where reusing cached build outputs is acceptable. |
| `build-from-source` | `false` | `true` skips preview binary download and compiles `pqvcs-sign` from source with the pinned Rust `1.100.1` toolchain. |

## Outputs

| Output | Meaning |
| --- | --- |
| `key-id` | The signing Key_ID. |
| `signatures` | The `.pqsig` paths, one per line. |
| `digests` | One line per signed file: `<Artifact_Digest>  <path>`, for example `sha384:<hex>  dist/app.tar.gz`. |

## What it does

1. Validates all inputs (`key`, `hash`, `upload`, `overwrite`, `dry-run`, `cache`, `build-from-source`, any required release `tag`, and `files` glob patterns) before downloading or building, failing at once if any check fails.
2. On `ubuntu-latest`, when `build-from-source: "false"` (default) and a matching `v0.1.0-preview.N` prerelease asset exists, downloads the Linux archive and `SHA256SUMS.txt` with `INPUT_KEY` and `PQVCS_SIGNING_KEY` unset, strictly verifies the SHA-256 digest before extraction (aborting immediately on any mismatch), and executes the verified `pqvcs-sign` binary without installing Rust.
3. When `build-from-source: "true"`, on an untagged commit, or when no matching preview asset exists, falls back to building `pqvcs-sign` from `crates.io` and the lockfile with the pinned Rust `1.100.1` toolchain. By default (`cache: "false"`), no `actions/cache` is used so a poisoned or stale cache entry can't run with your key. `INPUT_KEY` and `PQVCS_SIGNING_KEY` remain unset during binary download, checksum verification, cache restore, build, and cache save.
4. Signs every file with these claims from the run: the repository URL, the commit, the tag, and the run URL. They are claims by the signer; GitHub doesn't vouch for them.
5. Verifies every signature against the key's own Key_ID.
6. Attaches the signatures, if `upload` says so, with `gh release upload --repo <repo> [--clobber] -- <tag> <files>`.

The key reaches only `pqvcs-sign sign` through its environment, and `actions/sign/run.sh` unsets it before reading `key_id` from the JSON output. It is never a command-line argument or a file, and every `gh` command runs with it removed from the environment. The Action runs no `gh` subcommand other than `release view` and `release upload`, so it never creates, edits or deletes a release or a tag.

**Tag pushes with no release yet.** With `upload: auto` on a tag push, the Action first checks for the release with `gh release view`. If there is none yet, it uploads nothing, keeps the `.pqsig` files (and any staged copies for `#`-bearing or duplicate-basename files) under workspace-relative paths, and prints a notice with a workspace-relative `gh release upload` command to run in a later step of the same job (or after preserving the files with `actions/upload-artifact` before the job ends). With `upload: release`, a failed upload fails the step with a message that names the tag and says to create the release before this step or to use `upload: none`.

## Permissions

- `contents: write` only when the Action attaches files to a release.
- `contents: read` is enough for `upload: none` or `dry-run: true`.

## Tested on

Linux runners only. macOS and Windows runners are untested.
