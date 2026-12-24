# pqvcs-sign GitHub Action

Signs release files and CI artifacts with post-quantum signatures, verifies every signature, and attaches the `.pqsig` files to the release. It builds `pqvcs-sign` from this repository's own source (`cargo build --release --locked`) and never downloads a binary. See the [user guide](../../docs/onramp/README.md) for what a signature proves and what it doesn't.

**Availability.** Workflows in other repositories can reference `uses: Ordinality-Labs/ordinality/actions/sign@<full commit SHA>` because this repository is public. A copy-pasteable starter workflow is in [`examples/ci/sign-release.yml`](../../examples/ci/sign-release.yml). This is a source-only early developer preview with no published release binaries, no release tags, and no GitHub Marketplace listings.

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
        uses: Ordinality-Labs/ordinality/actions/sign@<full commit SHA>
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
| `key` | (required) | The signing key's text, normally `${{ secrets.PQVCS_SIGNING_KEY }}`. If it is empty or malformed (for example, the secret is missing or not valid `pqvcs-secret-key-v1:` lowercase hex), the step fails before building. |
| `hash` | `sha384` | The artifact digest's hash: `sha384` or `sha512`. |
| `tag` | empty | The release tag. Empty means the release event's tag, or the pushed tag on a tag push. |
| `upload` | `auto` | `auto`: attach on a release event or a tag push, otherwise keep the files. `release`: always attach (fails before signing if no tag is found). `none`: never attach. |
| `overwrite` | `false` | `true` lets the upload replace existing release assets of the same name (`gh release upload --clobber`). |
| `dry-run` | `false` | `true` signs and verifies, prints the exact upload command, and runs no `gh` command. |
| `output-dir` | empty | Where to write the `.pqsig` files. Empty means next to each file. |
| `token` | `${{ github.token }}` | The token `gh` uses to attach the files. |
| `cache` | `false` | Opt-in Cargo registry and `pqvcs-sign` target caching via SHA-pinned `actions/cache`. Leave `false` (default) for clean uncached release builds; set `true` only on trusted runners where reusing cached build outputs is acceptable. |

## Outputs

| Output | Meaning |
| --- | --- |
| `key-id` | The signing Key_ID. |
| `signatures` | The `.pqsig` paths, one per line. |
| `digests` | One line per signed file: `<Artifact_Digest>  <path>`, for example `sha384:<hex>  dist/app.tar.gz`. |

## What it does

1. Validates all inputs and prerequisites (`key` format, `hash`, `upload`, `overwrite`, `dry-run`, `cache`, any required release `tag`, `output-dir` path conflicts, `files` glob patterns, `jq` on `PATH`, and—when uploading with `dry-run: false`—`gh` on `PATH`, `GITHUB_REPOSITORY`, and `GH_TOKEN`) before building, failing at once if any check fails.
2. By default (`cache: "false"`), builds `pqvcs-sign` from `crates.io` and the lockfile without `actions/cache` for either Cargo sources or build outputs, so a poisoned or stale cache entry can't run with your key. The key is not in the build's environment, and a clean uncached build takes a few minutes of runner time on every run. If you explicitly opt in with `cache: "true"`, the action restores and saves the Cargo registry and `pqvcs-sign` target directory via SHA-pinned `actions/cache` before the signing step receives `INPUT_KEY`, keeping `INPUT_KEY` and `PQVCS_SIGNING_KEY` unset during cache restore, build, and cache save. Only enable `cache: "true"` if your workflow's threat model trusts GitHub Actions cache entries for the signing binary; keep the default `cache: "false"` for clean uncached release builds.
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
