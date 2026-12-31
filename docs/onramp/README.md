# Signing release files with pqvcs-sign

`pqvcs-sign` signs release files and CI artifacts with post-quantum signatures, and checks them. Each signed file gets a small `.pqsig` file next to it. Someone who downloads the file checks it against the key ID the project publishes. There is no server and no account.

Two signature profiles are available:

| Profile | Signature | When to use it |
| --- | --- | --- |
| `default` | Composite ML-DSA-87 + ECDSA P-384 ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)), `id-MLDSA87-ECDSA-P384-SHA512` | Most projects. It stays secure if either algorithm is broken. |
| `strict` | ML-DSA-87 only | Projects that want a post-quantum algorithm only. |

The byte formats and sidecar verification contracts are in [format.md](format.md), with published JSON Schemas in [schemas/](https://github.com/Ordinality-Labs/ordinality/tree/main/docs/onramp/schemas). The GitHub Action is described in [actions/sign/README.md](https://github.com/Ordinality-Labs/ordinality/blob/main/actions/sign/README.md), with a copy-pasteable starter workflow in [examples/ci/sign-release.yml](https://github.com/Ordinality-Labs/ordinality/blob/main/examples/ci/sign-release.yml).

## Install

- **Prebuilt binaries (Linux `x86_64`/`aarch64`, macOS Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`, Windows `x86_64`/`aarch64`):** Download `pqvcs-sign-<tag>-<target>.tar.gz` (or `.zip` on Windows) and `SHA256SUMS` from the latest tagged release or `v0.1.0-preview.N` GitHub Prerelease on [`Ordinality-Labs/ordinality/releases`](https://github.com/Ordinality-Labs/ordinality/releases), verify the archive checksum with `sha256sum -c SHA256SUMS --ignore-missing` (or `shasum -a 256 -c SHA256SUMS --ignore-missing` on macOS, or `Get-FileHash` on Windows), and extract `pqvcs-sign`.
- **Homebrew (macOS Apple Silicon/Intel and Linux `x86_64`/ARM64, numbered stable releases only):** Run `brew tap Ordinality-Labs/tap && brew install ordinality` (installs `ord`, `ordinality`, and `pqvcs-sign`). `Ordinality-Labs/tap` is reserved for numbered stable releases published by `.github/workflows/release.yml` and is not populated for `v0.1.0-preview.N` prereleases; for the preview, use the prebuilt GitHub Release archives above, the GHCR container, or Cargo source builds.
- **Evaluation container (GHCR):** Run `docker run --rm -it ghcr.io/ordinality-labs/ordinality:preview` (no repository clone or local Rust toolchain required).
- **From source (default, offline-only for HTTPS):** `cargo install --locked --path crates/pqvcs-sign`.
- **From source with online HTTPS transport (opt-in):** `cargo install --locked --path crates/pqvcs-sign --features https-transport`.

Standard prebuilt release archives, preview binaries, Homebrew packages, the GHCR evaluation container, `actions/sign`, and `--from-source --with-sign` installers include `https-transport` out of the box (`"https_transport": true` in `pqvcs-sign --version --json`) for native cloud KMS, `--tlog-url` / `PQVCS_TLOG_URL`, `--tsa-url`, `PQVCS_KMS_ENDPOINT`, and online OIDC JWKS discovery. For air-gapped environments, download `pqvcs-sign-offline-<tag>-x86_64-unknown-linux-gnu.tar.gz`, build `Dockerfile` with `--build-arg ORD_OFFLINE_ONLY=true`, or compile with default features (`cargo install --locked --path crates/pqvcs-sign`) to stay strictly zero-network (`"https_transport": false`; pass `--oidc-jwks` or `--offline` for offline OIDC verification). Check whether a binary has HTTPS transport compiled in with `pqvcs-sign --version` (or the `https_transport` boolean in `pqvcs-sign --version --json`).

macOS prebuilt binaries (`aarch64-apple-darwin` and `x86_64-apple-darwin`) are ad-hoc signed / unsigned and not Apple Developer notarized, so Gatekeeper may require clearing quarantine attributes or allowing execution in Privacy & Security.

## Day one in GitHub Actions

1. On your own computer, with [GitHub CLI](https://cli.github.com) signed in, run:

   ```
   pqvcs-sign setup-ci --repo owner/name
   ```

   This creates a CI signing key and saves it as the Actions secret `PQVCS_SIGNING_KEY` of that repository. The key goes to `gh` on standard input only. It is never shown on screen or written to disk. The command prints the key's Key_ID and a line for your README. If the secret already exists, it stops and changes nothing (see "Changing keys").

   Without `gh`, run `pqvcs-sign setup-ci --repo owner/name --print-secret` and paste the printed line into the repository's secret settings yourself. The line is a private key: don't save it anywhere else.

2. Put the printed line in your README or `SECURITY.md`, for example:

   > Release files are signed by key `<Key_ID>`. Check one with: `pqvcs-sign verify <file> --key <Key_ID>`

3. Add the Action after the step that builds your release files:

   ```yaml
   on:
     release:
       types: [published]
   permissions:
     contents: read
   jobs:
     sign:
       runs-on: ubuntu-latest
       permissions:
         contents: write          # needed to attach the .pqsig files
       steps:
         - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
         - run: make dist
         - uses: Ordinality-Labs/ordinality/actions/sign@9b762cca91083515fb0d4bd026b8cb899133de74 # main
           with:
             files: dist/*
             key: ${{ secrets.PQVCS_SIGNING_KEY }}
   ```

   Every release then gets `<file>.pqsig` next to each file.

The `uses: Ordinality-Labs/ordinality/actions/sign@…` line works for other repositories because this repository is public.

**Immutable releases.** If your repository has GitHub's immutable releases turned on, assets can't be added after a release is published. Sign in the workflow that uploads assets to the draft release, before you publish it.

## Day one on a laptop

```
pqvcs-sign sign dist/app-1.0.tar.gz --tag v1.0
```

The first run creates a laptop key for you and prints its Key_ID once, with a note to publish it. Later runs use the same key. The tool writes `dist/app-1.0.tar.gz.pqsig`, prints the file's digest and the Key_ID, and prints the command that attaches the signature to the release:

```
gh release upload -- v1.0 dist/app-1.0.tar.gz.pqsig
```

Run that command, or upload the file by hand.

`pqvcs-sign key` shows the Key_ID and profile the tool would sign with.

**Where the laptop key lives.** In `$XDG_DATA_HOME/pqvcs-sign/signing-key`, or `~/.local/share/pqvcs-sign/signing-key` when `XDG_DATA_HOME` is unset, on Linux and macOS (Unix). In `%LOCALAPPDATA%\pqvcs-sign\signing-key` on Windows. Set `PQVCS_SIGN_KEY_DIR` to use another directory.

- On Linux and macOS (Unix), the directory is created with mode 0700 and the file with mode 0600. The tool refuses to use the key if either is readable or writable by anyone else, or is owned by a different user than your home directory.
- On Windows the file inherits the access rules of `%LOCALAPPDATA%` (normally you, SYSTEM and Administrators). The tool sets no access rules of its own there.
- The tool never replaces, renames or deletes the key file. If it is damaged, the tool says so and stops. If no release was ever signed with that key, delete the file and run again; otherwise restore it from a backup.
- A key's profile is fixed when the key is created. To sign with the other profile, make a key file with `pqvcs-sign keygen --out <file> --profile strict` and pass it with `--key-file <file>`.

## Day one in other CI systems

GitLab, Jenkins, a plain shell step: make a key once with `pqvcs-sign keygen --out ci-key`, store the file's one line in your CI system's secret store, delete the file, and pass the secret to the tool in the `PQVCS_SIGNING_KEY` environment variable:

```
PQVCS_SIGNING_KEY="$SECRET" pqvcs-sign sign -- dist/*
```

The tool chooses its key in this order: `--key-file`, then `PQVCS_SIGNING_KEY`, then the laptop key. If a source is given but empty or invalid, it stops; it never falls back to the next one. When the `CI` environment variable is set and no key is supplied, the tool refuses to make a laptop key, so a missing secret can't silently ship a release signed by a key nobody pinned.

## Day one for someone downloading

```
pqvcs-sign verify app-1.0.tar.gz --key <Key_ID>
```

Use the Key_ID the project publishes, never one you read from a `.pqsig` file. `pqvcs-sign inspect app-1.0.tar.gz.pqsig` shows what a signature file says, including the Key_ID it claims, without checking anything.

`verify` succeeds only if the file's bytes are exactly the signed ones, the signature is valid, and it was made by a key you pinned. On a single-file verification failure it prints `NOT VERIFIED:` and the reason on standard error; on a batch verification failure it prints `NOT VERIFIED <file>:` for each failed file followed by a summary line; on a setup error (such as an invalid `--key-file` or a missing or non-directory `--sig-dir`) it fails fast with `pqvcs-sign:` and the reason. `pqvcs-sign` exits with status `0` on success, `1` on runtime, setup, or verification failures, and `2` on CLI argument, flag-conflict, or usage errors.

- **Pin the digest and the Key_ID, not the `.pqsig` file.** Anyone can make a different valid `.pqsig` for the same signed statement, so the bytes of a signature file, or their hash, identify nothing. To lock a dependency to exact bytes, also pass the file's digest, as `sha384sum` prints it: `--digest sha384:<hex>`. A SHA-384 pin works even for a file signed with `--hash sha512`.
- **The file name is checked.** The signed name must equal the file's name. A genuine signature for `app-1.0.zip` therefore doesn't vouch for a file renamed to `app-2.0.zip`. If you renamed a file yourself, pass the signed name with `--name`.
- **The tag can be checked.** Pass `--tag v1.0` to require the signature to name that release tag. Use it, or the digest pin, to make sure a mirror didn't serve an older release as a newer one.
- **More than one key.** Pass `--key` once per Key_ID the project publishes. A project that signs in CI and on a laptop publishes two Key_IDs.

## Changing keys

A project changes its key by publishing a second Key_ID next to the first, signing new releases with the new key, and later removing the old Key_ID from its README.

For a CI key, `pqvcs-sign setup-ci --repo owner/name --replace` creates a new key and replaces the secret. Replacing the secret destroys the old key for good, and everyone who pinned the old Key_ID rejects new releases until they pin the new one. Without `--replace`, `setup-ci` refuses to touch an existing secret.

## CLI reference

### Exit codes

- `0`: success (including a clean exit if standard output is closed early, such as when piped to `head`).
- `1`: runtime, setup, or verification failure.
- `2`: CLI argument, flag-conflict, or usage error (reported by `clap` on standard error).

### Global flags and output modes

| Flag | Effect |
| --- | --- |
| `--json` | Global. Write one minified JSON envelope (`ordinality.sign.v1`) to standard output on success, or to standard error on runtime failures (exit `1`). Conflicts with `-q`/`--quiet` and `setup-ci --print-secret`. |
| `-q`, `--quiet` | Global. Suppress standard output on success. Conflicts with `--json` and `setup-ci --print-secret`. |
| `--color <WHEN>` | Global. When to emit ANSI color in human-readable output: `auto` (default, interactive terminals unless disabled by environment), `always` (still forced off for `--json`), or `never`. |
| `-V`, `--version` | Top-level only. Print the version, the build kind, the composite algorithm ID, and HTTPS transport status (`https_transport` boolean in `--json` mode). Cannot be combined with a subcommand. |
| `-h`, `--help` | Print help (`-h` for a summary, `--help` for full descriptions). |

### Subcommands and flags

All subcommands accept the global `--json`, `-q`/`--quiet`, and `--color <WHEN>` flags (except `setup-ci --print-secret`, which conflicts with `--json` and `-q`/`--quiet`).

#### `pqvcs-sign sign [OPTIONS] <FILES>...`

Signs one or more regular files and writes `<file>.pqsig` for each.

- `--out-dir <D>`: Write `.pqsig` files into `<D>` instead of next to each input file.
- `--hash <ALG>`: Artifact digest algorithm: `sha384` (default) or `sha512`.
- `--name <N>`: Artifact name to sign instead of the file's basename (one input file only).
- `--repo <R>`: Source repository claim.
- `--revision <V>`: Source revision claim.
- `--tag <T>`: Release tag claim (also prints the `gh release upload` command in human output).
- `--run <U>`: CI run claim.
- `-f`, `--force`: Replace existing `.pqsig` files.
- `--key-file <F>`: Load a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend: `software`, `os-keychain` (native macOS Keychain, Linux Secret Service, and Windows Credential Manager), `pkcs11` (opt-in native PKCS#11 module loading via `cryptoki` with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`), or `cloud-kms` (native HTTPS AWS KMS, GCP KMS, and Azure Key Vault signers or optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER` bridges; native HTTPS and `PQVCS_KMS_ENDPOINT` require `--features https-transport`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend (`keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager; `pkcs11:...` via opt-in native `cryptoki` module loading (`--features pkcs11`) or optional `PQVCS_PKCS11_HELPER`; or `awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...` via native HTTPS cloud KMS with `--features https-transport` or optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`).
- `--tlog-url <URL>`: Submit signed statements to this HTTPS transparency log and write `<FILE>.pqsig.tlog.json` (or set `PQVCS_TLOG_URL`; requires `--features https-transport`).
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
- `--bundle`: Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars.
- `--oidc-attestation <PATH>`: Optional OIDC attestation JSON file to embed when `--bundle` is set.
- `--revocation-file <PATH>`: Optional signed revocation manifest JSON file to embed when `--bundle` is set.
- `--timestamp-token <PATH>`: Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set.
- `--profile <P>`: Require the selected signing key to have profile `default` or `strict` (or create a new laptop key with that profile if none exists).

#### `pqvcs-sign verify [OPTIONS] <FILES>...`

Verifies one or more files against pinned public Key_IDs or OIDC-attested ephemeral keys. At least one of `--key`, `--key-file`, `--oidc-repo`, `--oidc-issuer`, or `--oidc-subject` is required.

- `--key <KEY_ID>`: Pin a 96-character hex Key_ID published by the project. Repeatable.
- `--key-file <PATH>`: Load **pinned public Key_IDs** from a UTF-8 file (one 96-character hex Key_ID per line; blank lines and `#` comments ignored; at least one Key_ID required; up to 64 KiB per file). Repeatable.
- `--oidc-issuer <URL>`: Verify an OIDC-attested ephemeral key issued by this issuer URL (default: `https://token.actions.githubusercontent.com`; online OIDC JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
- `--oidc-repo <OWNER/NAME>`: Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online OIDC JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds).
- `--oidc-subject <SUBJECT>`: Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim, requiring JSON boolean `email_verified: true`).
- `--oidc-jwks <PATH>`: Path to an offline OIDC JWKS JSON snapshot (or set `PQVCS_OIDC_JWKS_FILE`).
- `--oidc-attestation <PATH>`: Explicit OIDC attestation file (default: `<FILE>.pqsig.oidc.json` or `oidc-attestation.json`).
- `--offline`: Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit `--oidc-jwks` or cached JWKS.
- `--ca-bundle <PATH>`: Optional PEM CA bundle for HTTPS OIDC discovery (or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
- `--tlog-proof <PATH>`: Explicit transparency log proof file (requires `--tlog-key` or `--tlog-root`; default: `<FILE>.pqsig.tlog.json` when pinned; one input file only).
- `--tlog-key <KEY_ID>`: Require and pin this transparency log operator Key_ID (96 hex characters).
- `--tlog-root <HEX>`: Require and pin this transparency log checkpoint Merkle root hash (hex).
- `--tsa-cert <PATH>`: Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set `PQVCS_TSA_CERT_FILE`).
- `--revocation-file <PATH>`: Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline.
- `--revocation-authority <KEY_ID>`: Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex characters). Repeatable.
- `--sig <S>`: Path to the signature file (default: `<FILE>.pqsig`; one input file only; conflicts with `--sig-dir` and `--bundle`).
- `--sig-dir <D>`: Look for `<file>.pqsig` files in directory `<D>` instead of next to each input file (conflicts with `--sig` and `--bundle`).
- `--bundle <PATH>`: Single-file offline verification bundle (`<FILE>.pqbundle`; one input file only; conflicts with `--sig` and `--sig-dir`).
- `--digest <D>`: Also require an exact file digest as `sha384:<hex>` or `sha512:<hex>` (one input file only).
- `--profile <P>`: Require the signature to use profile `default` or `strict`.
- `--name <N>`: Signed artifact name to expect instead of the input's basename (one input file only).
- `--repo <R>`: Signed source repository claim to expect.
- `--revision <V>`: Signed source revision claim to expect.
- `--tag <T>`: Signed release tag claim to expect.
- `--run <U>`: Signed CI run claim to expect.

#### `pqvcs-sign inspect [OPTIONS] <FILE>`

Shows what a `.pqsig` file or `.pqbundle` bundle (artifact signature or DSSE attestation) contains without verifying its signature or trusting its claims. Accepts no subcommand-specific flags.

#### `pqvcs-sign attest [OPTIONS] <FILE>`

Wraps an in-toto Statement v1 payload (`https://in-toto.io/Statement/v1`) in a post-quantum signed DSSE v1 envelope and writes a single-file `.pqbundle` attestation (`ordinality.bundle.v1`).

- `--predicate-type <TYPE>`: Predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI; default: `slsa-provenance`).
- `--predicate <PATH>`: Path to a JSON predicate file (optional for `slsa-provenance`, required for other predicate types).
- `-o`, `--out <PATH>`: Output `.pqbundle` path (default: `<FILE>.intoto.pqbundle`).
- `--hash <ALG>`: Subject digest hash algorithm: `sha384` (default) or `sha512`.
- `--name <NAME>`: Subject name to record instead of the file's basename.
- `--repo <REPO>`: Optional source repository URI for synthesized SLSA provenance.
- `--revision <REV>`: Optional source revision for synthesized SLSA provenance.
- `--run <RUN>`: Optional CI run URI for synthesized SLSA provenance.
- `-f`, `--force`: Replace an existing output bundle file.
- `--oidc-attestation <PATH>`: Optional OIDC attestation JSON file to embed in the `.pqbundle`.
- `--tlog-proof <PATH>`: Optional transparency log proof JSON file to embed in the `.pqbundle`.
- `--revocation-file <PATH>`: Optional signed revocation manifest JSON file to embed in the `.pqbundle`.
- `--timestamp-token <PATH>`: Optional RFC 3161 DER timestamp token file to embed in the `.pqbundle`.
- `--key-file <F>`: Load a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11` via native `cryptoki` module loading with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`, or `cloud-kms`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend.
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS endpoints (requires `--features https-transport`).
- `--profile <P>`: Require the selected signing key to have profile `default` or `strict`.

#### `pqvcs-sign verify-attestation [OPTIONS] --bundle <PATH> <FILE>`

Verifies a post-quantum DSSE / in-toto Statement v1 `.pqbundle` attestation against pinned public Key_IDs or OIDC-attested ephemeral keys and checks that the statement subject digest matches `<FILE>`. At least one of `--key`, `--key-file`, `--oidc-repo`, `--oidc-issuer`, or `--oidc-subject` is required.

- `--bundle <PATH>`: Path to the `.pqbundle` attestation file (required).
- `--key <KEY_ID>`: Pin a 96-character hex Key_ID published by the project. Repeatable.
- `--key-file <PATH>`: Load **pinned public Key_IDs** from a UTF-8 file (one 96-character hex Key_ID per line; blank lines and `#` comments ignored). Repeatable.
- `--predicate-type <TYPE>`: Expected predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI).
- `--name <NAME>`: Expected subject name (if omitted, any subject matching the file digest is accepted).
- `--oidc-issuer <URL>`: Verify an OIDC-attested ephemeral key issued by this issuer URL.
- `--oidc-repo <OWNER/NAME>`: Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`).
- `--oidc-subject <SUBJECT>`: Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim).
- `--oidc-jwks <PATH>`: Path to an offline OIDC JWKS JSON snapshot (or set `PQVCS_OIDC_JWKS_FILE`).
- `--oidc-attestation <PATH>`: Explicit OIDC attestation file (otherwise uses embedded bundle material).
- `--offline`: Disable online HTTPS OIDC discovery; require `--oidc-jwks` or cached JWKS.
- `--ca-bundle <PATH>`: Optional PEM CA bundle for HTTPS OIDC discovery (requires `--features https-transport`).
- `--tsa-cert <PATH>`: Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens.
- `--tlog-key <KEY_ID>`: Require and pin this transparency log operator Key_ID (96 hex characters).
- `--tlog-root <HEX>`: Require and pin this transparency log checkpoint Merkle root hash (hex).
- `--revocation-file <PATH>`: Signed revocation manifest checked offline (in addition to any manifest embedded in the bundle).
- `--revocation-authority <KEY_ID>`: Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex characters). Repeatable.

#### `pqvcs-sign key [OPTIONS] [COMMAND]`

Shows the Key_ID, profile, and source that `pqvcs-sign` would sign with (creating a laptop key if none exists and `CI` is unset), or runs a key lifecycle subcommand (`rotate`, `revoke`, `attest-oidc`).

- `--key-file <F>`: Inspect a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend: `software`, `os-keychain` (native macOS Keychain, Linux Secret Service, and Windows Credential Manager), `pkcs11` (opt-in native PKCS#11 module loading via `cryptoki` with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`), or `cloud-kms` (native HTTPS AWS KMS, GCP KMS, and Azure Key Vault signers or optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER` bridges; native HTTPS and `PQVCS_KMS_ENDPOINT` require `--features https-transport`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend (`keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager; `pkcs11:...` via opt-in native `cryptoki` module loading (`--features pkcs11`) or optional `PQVCS_PKCS11_HELPER`; or `awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...` via native HTTPS cloud KMS with `--features https-transport` or optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`).
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints (or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
- `--profile <P>`: Require the selected key to have profile `default` or `strict`.

##### `pqvcs-sign key rotate [OPTIONS] --new-key-out <PATH> --manifest-out <PATH>`

Rotates a signing key, generating a replacement key and writing or updating a signed rotation/revocation manifest (`ordinality.revocation.v1`).

- `--new-key-out <PATH>`: Path to write the newly generated replacement key (required; must not already exist).
- `--manifest-out <PATH>`: Path to write or update the signed rotation/revocation manifest (required).
- `--reason <REASON>`: Human-readable rotation reason (default: `superseded`).
- `--key-file <F>`: Existing **private signing key file** to rotate instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11` via opt-in native `cryptoki` module loading with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`, or `cloud-kms`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend.
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints (requires `--features https-transport`).
- `--profile <P>`: Profile for the new replacement key (`default` or `strict`; defaults to the existing key's profile).

##### `pqvcs-sign key revoke [OPTIONS] --out <PATH>`

Revokes a signing key, emitting or updating a signed revocation manifest (`ordinality.revocation.v1`).

- `--out <PATH>`: Path to write or update the signed revocation manifest (required).
- `--target-key <KEY_ID>`: Key_ID to revoke (96 hex characters; defaults to the signing key's own Key_ID).
- `--replacement-key <KEY_ID>`: Optional replacement Key_ID (96 hex characters).
- `--reason <REASON>`: Human-readable revocation reason (default: `key_compromise`).
- `--key-file <F>`: Load a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11` via opt-in native `cryptoki` module loading with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`, or `cloud-kms`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend.
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints (requires `--features https-transport`).
- `--profile <P>`: Require the signing key to have profile `default` or `strict`.

##### `pqvcs-sign key attest-oidc [OPTIONS] --out <PATH>`

Binds an ephemeral signing key to a GitHub OIDC JWT (read from `PQVCS_OIDC_TOKEN`) and optional RFC 3161 timestamp token, writing a signed `ordinality.oidc-attestation.v1` JSON file.

- `--out <PATH>`: Path to write the signed OIDC attestation JSON file (required).
- `--timestamp-token <PATH>`: Optional path to a DER-encoded RFC 3161 timestamp response/token to bind (conflicts with `--tsa-url`).
- `--tsa-url <URL>`: Fetch an RFC 3161 timestamp token over HTTPS from this TSA URL (or set `PQVCS_TSA_URL`; conflicts with `--timestamp-token`).
- `--tsa-cert <PATH>`: Optional trusted RFC 3161 TSA certificate (PEM or DER) to verify the fetched or bound timestamp (or set `PQVCS_TSA_CERT_FILE`).
- `--interactive`: Run an interactive browser OIDC Authorization Code + PKCE (S256) login instead of reading `PQVCS_OIDC_TOKEN`.
- `--oidc-issuer <URL>`: OIDC issuer URL for interactive PKCE login (or set `PQVCS_OIDC_ISSUER`).
- `--oidc-client-id <ID>`: OIDC client ID for interactive PKCE login (or set `PQVCS_OIDC_CLIENT_ID`).
- `--oidc-redirect-port <PORT>`: Localhost callback port for interactive PKCE login (`0` selects an ephemeral port).
- `--no-browser`: Print the interactive OIDC login URL instead of automatically launching a browser.
- `--key-file <F>`: Load the ephemeral **private signing key file** instead of `PQVCS_SIGNING_KEY`.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11` via opt-in native `cryptoki` module loading with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`, or `cloud-kms`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend.
- `--ca-bundle <PATH>`: Optional PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints (or set `PQVCS_CA_BUNDLE`; requires `--features https-transport`).
- `--profile <P>`: Require the ephemeral key to have profile `default` or `strict`.

#### `pqvcs-sign setup-ci [OPTIONS] --repo <OWNER/NAME>`

Creates a CI signing key and stores it as a GitHub Actions secret via `gh`.

- `--repo <OWNER/NAME>`: Target GitHub repository (required).
- `--secret-name <N>`: Actions secret name (default: `PQVCS_SIGNING_KEY`).
- `--profile <P>`: New key's profile: `default` (default) or `strict`.
- `--replace`: Replace an existing secret of the same name (destroys the old key for good).
- `--print-secret`: Print the private key to standard output instead of invoking `gh` (conflicts with `--json` and `-q`/`--quiet`).

#### `pqvcs-sign keygen [OPTIONS] --output <PATH>`

Writes a new CI signing key to a new file (mode `0600` on Unix; never replaces an existing file).

- `-o`, `--output <PATH>` (alias `--out <PATH>`): Destination file path (required; must not already exist).
- `--profile <P>`: New key's profile: `default` (default) or `strict`.

#### `pqvcs-sign git-signer [OPTIONS] [FILES]...`

GPG-compatible `gpg.program` adapter for signing and verifying Git commits and tags with `pqvcs-sign` keys.

- `-b`, `--detach-sign`: Create a detached signature (Git passes `-b` / `-bsau`).
- `-s`, `--sign`: Make a signature (Git passes `-s` / `-bsau`).
- `-a`, `--armor`: Create ASCII-armored output (Git passes `-a` / `-bsau`).
- `-u`, `--local-user <USER>`: Signer user ID or key identifier (Git passes `-u <user>`).
- `--verify`: Verify a detached signature (`--verify <sig-file> [payload-file|-]`).
- `--status-fd <FD>`: File descriptor number for GPG `[GNUPG:]` status lines (for example `1` or `2`).
- `--keyid-format <FMT>`: Accepted for GPG compatibility (`--keyid-format=long`).
- `-o`, `--output <FILE>`: Write signature output to this file instead of standard output.
- `--batch`, `--no-tty`, `-v`/`--verbose`, `--yes`: Accepted for GPG compatibility.
- `--key-file <F>`: Load a **private signing key file** instead of `PQVCS_SIGNING_KEY` or the laptop key.
- `--signer-backend <BACKEND>`: Select a pluggable signer backend (`software`, `os-keychain`, `pkcs11` via opt-in native `cryptoki` module loading with `--features pkcs11` or optional external `PQVCS_PKCS11_HELPER`, or `cloud-kms`).
- `--key-uri <URI>`: Key URI for a pluggable signer backend.
- `--ca-bundle <PATH>`: Trusted PEM CA bundle for custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints (requires `--features https-transport`).
- `--profile <P>`: Require the signing key to have profile `default` or `strict`.
- `--pin <KEY_ID>`: Pinned Key_ID allowed when verifying (96 hex characters). Repeatable.
- `--pins-file <PATH>`: File containing allowed Key_IDs when verifying.
- `--revocation-file <PATH>`: Signed revocation manifest to check when verifying.
- `--revocation-authority <KEY_ID>`: Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex characters). Repeatable.
- `--format <FMT>`: Signature format (`pq`, `ssh`, or `dual`; or set `PQVCS_GIT_FORMAT`).
- `--ssh-key <PATH>`: OpenSSH Ed25519 private key file for `--format ssh|dual` (or set `PQVCS_GIT_SSH_KEY`).
- `--pqsig-dir <DIR>`: Directory to store companion `.pqsig` files in `--format dual` mode (or set `PQVCS_GIT_PQSIG_DIR`).

### `--key-file` meanings

`--key-file` has two different meanings depending on the subcommand:

- **`sign --key-file <F>`, `attest --key-file <F>`, `key --key-file <F>`, `key rotate|revoke|attest-oidc --key-file <F>`, and `git-signer --key-file <F>`** load a **private signing key file** (taking precedence over `PQVCS_SIGNING_KEY` and the laptop key).
- **`verify --key-file <PATH>` and `verify-attestation --key-file <PATH>`** load a **pinned public Key_ID list** (one 96-character hex Key_ID per line, ignoring blank lines and `#` comments, repeatable, up to 64 KiB per file).

### Environment variables

| Variable | Used by | Effect |
| --- | --- | --- |
| `PQVCS_SIGNING_KEY` | `sign`, `attest`, `key`, `key rotate`, `key revoke`, `key attest-oidc`, `git-signer` | Private signing key (`Secret_Key_Text`), used when `--key-file` is not passed. |
| `PQVCS_SIGNING_KEY_URI` | `sign`, `attest`, `key`, `key rotate`, `key revoke`, `key attest-oidc`, `git-signer` | Default key URI for a pluggable signer backend (`keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager; `pkcs11:...` via opt-in native `cryptoki` module loading (`--features pkcs11`) or external `PQVCS_PKCS11_HELPER`; or `awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...` via native HTTPS cloud KMS with `--features https-transport` or optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`) when `--key-uri` is not passed. |
| `PQVCS_SIGN_KEY_DIR` | `sign`, `attest`, `key`, `verify` (OIDC cache), `verify-attestation` (OIDC cache) | Override the default key-store and OIDC JWKS cache directory. |
| `PQVCS_TLOG_URL` | `sign` | Default HTTPS transparency log URL when `--tlog-url` is not passed. |
| `PQVCS_TLOG_PROTOCOL` | `sign` | Override the transparency log protocol (`ordinality` or `rekor`) when submitting statements via `--tlog-url` / `PQVCS_TLOG_URL`. |
| `PQVCS_OIDC_TOKEN` | `key attest-oidc` | Raw compact OIDC JWT bound to `pqvcs-sign:<ephemeral_key_id>`. |
| `PQVCS_OIDC_ISSUER` | `key attest-oidc` | Default OIDC issuer URL for `--interactive` PKCE login when `--oidc-issuer` is not passed. |
| `PQVCS_OIDC_CLIENT_ID` | `key attest-oidc` | Default OIDC client ID for `--interactive` PKCE login when `--oidc-client-id` is not passed. |
| `PQVCS_OIDC_JWKS_FILE` | `verify`, `verify-attestation` | Default offline OIDC JWKS JSON snapshot path when `--oidc-jwks` is not passed. |
| `PQVCS_TSA_URL` | `key attest-oidc` | Default HTTPS RFC 3161 Timestamp Authority URL when `--tsa-url` is not passed (requires `--features https-transport`). |
| `PQVCS_TSA_CERT_FILE` | `verify`, `verify-attestation`, `key attest-oidc` | Default trusted RFC 3161 TSA certificate path (PEM or DER) when `--tsa-cert` is not passed. |
| `PQVCS_CA_BUNDLE` | `sign`, `attest`, `verify`, `verify-attestation`, `key`, `git-signer` | Default PEM CA bundle for HTTPS transparency log, OIDC discovery, or custom HTTPS cloud KMS bridge (`PQVCS_KMS_ENDPOINT`) endpoints when `--ca-bundle` is not passed. |
| `PQVCS_GIT_ALLOWED_KEYS` | `git-signer` (`--verify`) | Whitespace- or comma-separated list of pinned 96-hex `Key_ID` values allowed when verifying Git signatures. |
| `PQVCS_GIT_ALLOWED_KEYS_FILE` | `git-signer` (`--verify`) | Path to a UTF-8 file of pinned public `Key_ID` values allowed when verifying Git signatures. |
| `PQVCS_REVOCATION_FILE` | `git-signer` (`--verify`) | Default signed revocation manifest path when `--revocation-file` is not passed. |
| `PQVCS_REVOCATION_AUTHORITIES` | `git-signer` (`--verify`) | Whitespace- or comma-separated list of pinned 96-hex revocation authority `Key_ID` values allowed to sign revocations for other keys. |
| `PQVCS_GIT_PROFILE` | `git-signer` | Default signing/verification profile (`default` or `strict`) when `--profile` is not passed. |
| `PQVCS_GIT_FORMAT` | `git-signer` | Default Git signature format (`pq`, `ssh`, or `dual`) when `--format` is not passed. |
| `PQVCS_GIT_SSH_KEY` | `git-signer` | Default OpenSSH Ed25519 private key path for `--format ssh\|dual` when `--ssh-key` is not passed. |
| `PQVCS_GIT_PQSIG_DIR` | `git-signer` | Default directory for companion `.pqsig` files in `--format dual` mode when `--pqsig-dir` is not passed. |

### Flag-conflict and single-input rules

Violating any of these rules exits with status `2`:

- `--json` cannot be combined with `-q`/`--quiet`.
- `setup-ci --print-secret` cannot be combined with `--json` or `-q`/`--quiet`.
- `-V`/`--version` cannot be combined with a subcommand.
- `verify --sig` cannot be combined with `--sig-dir` or `--bundle`, and `verify --sig-dir` cannot be combined with `--bundle`.
- `sign --name`, `verify --name`, `verify --sig`, `verify --bundle`, `verify --digest`, and `verify --tlog-proof` accept only a single input file.

## Default builds and interim builds

Standard prebuilt release archives, preview binaries, Homebrew packages, the GHCR evaluation container, `actions/sign`, and source builds with default features are **Default_Builds**: default-profile keys and signatures use the RFC 10073 algorithm ID `id-MLDSA87-ECDSA-P384-SHA512`. Standard prebuilt artifacts and `actions/sign` enable `https-transport` (`https-transport enabled`, `"https_transport": true`), whereas `pqvcs-sign-offline` archives, `ORD_OFFLINE_ONLY=true` container builds, and default `cargo install --locked --path crates/pqvcs-sign` source builds omit `https-transport` (`https-transport disabled`, `"https_transport": false`) so default Cargo builds remain strictly zero-network.

To enable online HTTPS transport (`--tlog-url` / `PQVCS_TLOG_URL`, `--tsa-url`, online OIDC JWKS discovery, native cloud KMS, and `PQVCS_KMS_ENDPOINT`) when installing directly from source, pass the opt-in feature:

```
cargo install --locked --path crates/pqvcs-sign --features https-transport
```

Building from source with `--no-default-features` gives an **Interim_Build**, which lacks the ML-DSA context-string support RFC 10073 needs. Its default-profile keys and signatures use the interim ID `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`. Default_Builds verify interim signatures. An Interim_Build can't load RFC-bound keys or verify RFC 10073 signatures, and says "unsupported in this build" instead of reporting a bad signature. Interim keys and RFC keys are different keys with different Key_IDs: moving from one to the other means a new key and a new published Key_ID.

## What a signature proves, and what it doesn't

A successful `verify` means: the holder of the pinned key signed a statement that names exactly this file's digest, length and name. These limits apply:

- **Optional transparency log and timestamps.** Signatures work offline without any external service. When signing with `--tlog-url <https://...>` (or `PQVCS_TLOG_URL`, included in standard prebuilt binaries and `--features https-transport` builds), `pqvcs-sign` records the canonical `.pqsig` statement in an HTTPS transparency log and writes `<FILE>.pqsig.tlog.json`. `verify` validates the post-quantum signed checkpoint and RFC 9162 Merkle inclusion proof offline (pinning `--tlog-key` and/or `--tlog-root`), and also supports verifying bound RFC 3161 TSA timestamps (`--tsa-cert`). Without a transparency log proof or verified TSA timestamp, a signature proves which key signed, not when it signed.
- **Signatures never expire.** An old release's file and its genuine signature still verify. The name check stops a renamed file; pinning the digest, or passing `--tag`, stops an old release being served as a new one.
- **Claims are only claims.** The signing time, repository, revision, tag and CI run in a signature are written by the signer. Neither GitHub nor anyone else attests to them unless backed by OIDC attestation or a transparency log. `verify` lists `name` (always) and any metadata flags you passed (`--repo`, `--revision`, `--tag`, `--run`) under "claims checked (matched against your inputs; not attested by a third-party log)" and lists the remaining claims and signing time under "unchecked signer claims (not checked by anyone)". `inspect` checks nothing and prints all claims under "claims made by the signer (not checked by anyone)".
- **Pluggable signer backends.** In addition to local software keys (`software`, `--key-file`, `PQVCS_SIGNING_KEY`), `pqvcs-sign` supports signer backends via `--signer-backend` and `--key-uri`: native OS keychain storage (`os-keychain`, `keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager), external PKCS#11 helper bridges (`pkcs11`, `pkcs11:...` via `PQVCS_PKCS11_HELPER`, included in default and prebuilt builds) plus opt-in native PKCS#11 module loading (`--features pkcs11`, which compiles `cryptoki` for direct HSM shared-library loading), and native HTTPS cloud KMS signers (`cloud-kms`, `awskms://...`, `gcpkms://...`, `azurekms://...` for AWS KMS SigV4, GCP KMS, and Azure Key Vault; included in standard prebuilt binaries and `--features https-transport` builds) plus custom HTTPS JSON proxy (`PQVCS_KMS_ENDPOINT`) or external helper (`PQVCS_KMS_HELPER`) bridges. Software keys are not hardware-backed; for software keys, the tool clears its own copies of key bytes from memory, while copies held by the operating system, CI system, or cryptography library are outside its control.
- **Online/offline OIDC verification and revocation.** `verify --oidc-repo` / `--oidc-issuer` supports bounded HTTPS OIDC discovery (`/.well-known/openid-configuration` -> `jwks_uri`, included in standard prebuilt binaries and `--features https-transport` builds) with atomic local caching and automatic refresh on `kid` rotation, as well as strictly offline verification (`--offline`, `--oidc-jwks`, `PQVCS_OIDC_JWKS_FILE`) which works in offline-only builds (`pqvcs-sign-offline`, `ORD_OFFLINE_ONLY=true`, and default `cargo build -p pqvcs-sign`). Signed revocation and rotation manifests (`pqvcs-sign key revoke` / `key rotate`) can be checked offline with `--revocation-file`.
- **File bytes only.** A signature says nothing about how a file was built (it is not build provenance), and nothing about the repository's Git history.
- **Compliance.** Neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant. The strict profile (ML-DSA-87 alone) is also out of line with BSI and ANSSI guidance, which asks for hybrid signatures. No FIPS-validated build or cryptographic certification is offered.
- **Supported platforms and tested runners.** Continuous CI tests `pqvcs-sign` on Linux (`x86_64`), Apple Silicon macOS (`macos-15`), and Windows (`x86_64`), and tests the GitHub Action on Linux runners only. Tagged releases and `v0.1.0-preview.N` prereleases publish checksummed (`SHA256SUMS`) `pqvcs-sign-<tag>-<target>` binaries for all 6 targets: Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), macOS (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`; ad-hoc signed / unsigned and not Apple Developer notarized), and Windows (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`).
- **Windows key file.** On Windows the laptop key file inherits the access rules of `%LOCALAPPDATA%`; the tool sets none of its own.

## Recording signatures in a transparency log

The signed statement inside each `.pqsig` file uses the same signed-record rules as the rest of Ordinality, so a transparency log records existing signature files as they are without re-signing. Pass `--tlog-url <https://...>` (or set `PQVCS_TLOG_URL`) to `pqvcs-sign sign` (included in standard prebuilt binaries and `--features https-transport` builds) to submit the canonical statement and save `<FILE>.pqsig.tlog.json` alongside `<FILE>.pqsig`. During `pqvcs-sign verify`, pass `--tlog-key <KEY_ID>` and/or `--tlog-root <HEX>` (and optionally `--tlog-proof <PATH>`) to require and verify the signed checkpoint and Merkle inclusion proof offline. When combined with `--oidc-repo` / `--oidc-issuer`, the witnessed `integrated_time_ms` proves signing occurred within the short-lived OIDC JWT validity window even after the JWT has expired.
