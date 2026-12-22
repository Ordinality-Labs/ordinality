# Ordinality

**Early developer preview.** Ordinality is under active development. This is a
source-only preview for developers who want to build, inspect, and evaluate the
implementation. It is not a numbered release, not a production-readiness claim,
and not a compatibility promise.

Ordinality is a local-first version-control system with a signed, append-only
operation history. Its trust kernel writes canonical objects and operations,
signs state transitions, and verifies the resulting history offline. The
current default signature profile combines ML-DSA-87 with ECDSA P-384 using the
RFC 10073 composite algorithm identifier; a strict ML-DSA-87-only profile is
also implemented. These are implementation facts, not cryptographic
certification or compliance claims.

Ordinality is also a Git-compatible working environment. A repository can keep
Ordinality's signed history in `.sor` next to an ordinary Git repository in
`.git`. The bridge imports Git-side commits and exports saved Ordinality
revisions as ordinary Git commits, so existing Git tools, IDEs, hooks, and
local workflows can inspect the same working copy. The default `ord` preview
has no daemon and no server component.

> The names `.sor`, `refs/sor/`, `sor-change`, and `pqvcs-*` are intentionally
> preserved format and compatibility identifiers from before the Ordinality
> rename. They are wire- or fixture-reserved names, not leftover branding.

## Implemented in this preview

- `ord`: local repository initialization, status, save, restore, undo,
  undo-by-run, agent-scoped attribution, history inspection, signer inspection,
  verification, version identification, and stable JSON output for selected
  commands.
- Git colocation: `ord git colocate`, import/export synchronization, drift
  handling, parked revisions, Git commit-to-Revision mapping, and verification
  of the signed bridge records.
- `pqvcs-sign`: generation and use of software signing keys, artifact signing,
  signature inspection, pinned-key verification, CI secret setup, and a
  source-available composite GitHub Action under `actions/sign`.
- `pqvcs-kernel`: canonical encodings, object IDs, chunking, signed records,
  operation logs, Merkle proofs, signature verification, and byte-exact golden
  vectors.
- `pqvcs-bench`: a benchmark harness used during kernel development.

The source tree also contains optional M7/M8 `pqvcs-hosted-service` service,
adapter, and daemon binaries (`pqvcs-m8-production-service`,
`pqvcs-m8-production-adapter`, `backup_custody`, `telemetry_server`, and
`witness_operator`) for synthetic, local-only hosted-transport qualification.
They are not part of the default `ord` preview or a production service;
G1 remains closed and no external tenant data is in scope.

## Important limitations

- The default `ord` preview has no server, network sync, multi-user landing
  service, or numbered release. The optional M7/M8 hosted-service binaries
  remain synthetic/local-only qualification artifacts, not a production
  service or release.
- The file formats are drafts and are not frozen; do not rely on forward or
  backward compatibility yet.
- Git author and committer identities are unverified claims inside Git commit
  bytes. Ordinality verification covers the signed Ordinality operations and
  the Git bridge mapping; it does not authenticate arbitrary Git metadata.
- Agent attribution is cooperative within the local user account. Device keys
  are software keys protected by filesystem permissions and disk encryption,
  not hardware-backed keys.
- `pqvcs-sign` signatures do not yet have a witnessed transparency log, trusted
  timestamp, revocation mechanism, or completeness proof.
- The default composite profile is not represented as CNSA 2.0 compliant, and
  no FIPS-validated build or cryptographic certification is offered.
- macOS is not a supported platform for native local CLI builds in this
  preview. Linux and Windows-specific behavior is implemented, and macOS
  evaluators can run the Linux CLI inside the evaluation container below, but
  this remains preview software.
- No binaries, release tags, packages, Marketplace listings, or production
  migration path are published as part of this source snapshot.

## Evaluate in a container

If you want to evaluate `ord` and `pqvcs-sign` on macOS, Linux, or Windows
without installing Rust 1.100.1 or MSVC Build Tools locally, build and run the
Linux evaluation container from the repository root. Native macOS CLI builds
remain unsupported; macOS evaluation runs inside this Linux container.

```console
docker build -t ordinality-eval .
docker run --rm ordinality-eval ord version --json
docker run --rm -it ordinality-eval
```

The container builds `pqvcs-cli` and `pqvcs-sign` with the pinned Rust 1.100.1
toolchain and includes `ord`, `ordinality`, `pqvcs-sign`, `git`, `bash`, and
`python3` ready for the disposable-repository quickstart. VS Code Dev
Containers and GitHub Codespaces users can also open the repository directly
using `.devcontainer/devcontainer.json`.

## Build from source

Prerequisites:

- A Rust toolchain managed by [rustup](https://rustup.rs/). The repository
  pins Rust 1.100.1 in `rust-toolchain.toml` and rustup uses that pin.
- Git 2.34 or newer for Git colocation.
- Python 3 (`python3`) for the Linux quickstart JSON parsing and validation
  checks.
- On Linux, Bash for the validation scripts.
- On native Windows, Visual Studio 2022 Build Tools with the **Desktop
  development with C++** workload, including the MSVC x64 compiler and linker,
  plus PowerShell 7 (`pwsh`) for `scripts/install-ord.ps1` and
  `scripts/check.ps1`.
- `cargo-deny` for the complete validation script. `cargo-nextest` is used
  when installed; the scripts fall back to `cargo test` when it is absent.

Build the two command-line tools:

```console
rustup toolchain install
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign
```

The binaries are then:

```text
target/release/ord              # Linux
target/release/pqvcs-sign       # Linux
target\release\ord.exe          # Windows
target\release\pqvcs-sign.exe   # Windows
```

`ord` is a short name that may already be used by unrelated software. Invoke
the freshly built binary by path, or use the collision-aware installer. The
installer never overwrites or shadows an unrelated `ord`; it can install only
the explicit `ordinality` invocation name:

On Linux / POSIX:

```console
scripts/install-ord.sh --alias-only
ordinality version --json
```

On native Windows (PowerShell 7):

```powershell
pwsh scripts/install-ord.ps1 -AliasOnly
ordinality version --json
```

`scripts/install-ord.ps1` installs into `%LOCALAPPDATA%\Ordinality\bin` by
default (override with `-Prefix DIR`), supports `-Bin PATH` and `-Upgrade`,
verifies binary identity through `ord version --json`, and refuses to overwrite
or shadow an unrelated `ord` on `PATH`. If `%LOCALAPPDATA%\Ordinality\bin` is
not yet on your `PATH`, add it or invoke the installed binary by its full path.

Run the complete local validation suite on Linux with:

```console
cargo install --locked cargo-deny --version 0.22.3      # once, if not already installed
cargo install --locked cargo-nextest --version 0.9.152   # optional but recommended
scripts/check.sh
```

On Windows, run:

```powershell
pwsh scripts/check.ps1
```

Add `-Quick` to the Windows command for a shorter validation loop.

Enable the repository's tracked Git hooks once per clone to run formatting,
build-firewall, Clippy, and `cargo-deny` checks on commit and the full
validation suite on push:

```console
scripts/install-hooks.sh        # Linux
```

```powershell
pwsh scripts/install-hooks.ps1  # Windows
```

## Disposable-repository quickstart

### Linux shell

The following Linux shell session uses a temporary directory, a temporary
Ordinality device key, and a disposable signing key. It does not write to your
normal Ordinality or signing key stores.

```bash
# Build first, from the repository root.
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign

ORD="$PWD/target/release/ord"
PQSIGN="$PWD/target/release/pqvcs-sign"
DEMO="$(mktemp -d)"
export PQVCS_KEY_DIR="$DEMO/ord-keys"

mkdir "$DEMO/repo"
cd "$DEMO/repo"
git init -q -b main
git config user.name "Preview Tester"
git config user.email "preview@example.invalid"

printf 'first draft\n' > notes.txt
"$ORD" init
"$ORD" status
"$ORD" save -m "first signed change"
"$ORD" verify

# The saved revision is visible as an ordinary Git commit.
git log --oneline -1

# A Git-side edit is imported into the signed history on the next sync.
printf 'edited through git\n' >> notes.txt
git add notes.txt
git commit -q -m "git-side edit"
"$ORD" git sync
"$ORD" git mapping --json

# Sign and verify a release-like file with a disposable key.
printf 'release bytes\n' > artifact.txt
KEY_ID="$("$PQSIGN" keygen --out preview-key --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["key_id"])')"
"$PQSIGN" sign --key-file preview-key --tag v0.0-preview artifact.txt
"$PQSIGN" verify artifact.txt --key "$KEY_ID" --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
cd /
rm -rf "$DEMO"
```

### Native Windows PowerShell

The following PowerShell 7 (`pwsh`) session uses a temporary directory and a
temporary Ordinality device key. It exercises `ord.exe` both standalone
(`--no-git`) and colocated with Git, then verifies the signed history. It does
not write to your normal Ordinality key store.

```powershell
# Build first, from the repository root.
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign

$RepoRoot = (Get-Location).Path
$Ord = Join-Path $RepoRoot 'target\release\ord.exe'
$PqSign = Join-Path $RepoRoot 'target\release\pqvcs-sign.exe'
$Demo = Join-Path $env:TEMP ("ord-preview-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Demo | Out-Null
$env:PQVCS_KEY_DIR = Join-Path $Demo 'ord-keys'

# Standalone evaluation without the Git bridge.
$Standalone = Join-Path $Demo 'standalone'
New-Item -ItemType Directory -Path $Standalone | Out-Null
Set-Location $Standalone
& $Ord init --no-git
Set-Content notes.txt "standalone draft`n"
& $Ord status
& $Ord save -m 'standalone signed change'
& $Ord verify

# Colocated evaluation beside a real Git repository.
$Repo = Join-Path $Demo 'repo'
New-Item -ItemType Directory -Path $Repo | Out-Null
Set-Location $Repo
git init -q -b main
git config user.name 'Preview Tester'
git config user.email 'preview@example.invalid'
& $Ord init
Set-Content notes.txt "first draft`n"
& $Ord status
& $Ord save -m 'first signed change'
& $Ord verify
git log --oneline -1

# Sign and verify a release-like file with a disposable key.
Set-Content artifact.txt "release bytes`n"
$KeyId = (& $PqSign keygen --out preview-key --json | ConvertFrom-Json).data.key_id
& $PqSign sign --key-file preview-key --tag v0.0-preview artifact.txt
& $PqSign verify artifact.txt --key $KeyId --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
Set-Location $env:TEMP
Remove-Item -Recurse -Force $Demo
Remove-Item Env:PQVCS_KEY_DIR
```

For installation-independent evaluation, prefer invoking binaries by their
full build paths as shown. If another `ord` exists on `PATH`, do not replace
it; use `ordinality` (via `scripts/install-ord.sh --alias-only` on POSIX or
`pwsh scripts/install-ord.ps1 -AliasOnly` on Windows) or the exact binary path.

## Technical documentation

- [Local CLI user guide](docs/m2/README.md)
- [Git colocation user guide](docs/m3/README.md)
- [Signing CLI user guide](docs/onramp/README.md)
- [Core file-format specification](docs/format-spec/README.md)
- [Local history formats](docs/m2/format.md)
- [Git bridge formats](docs/m3/format.md)
- [Signing artifact and key formats](docs/onramp/format.md)
- [GitHub Action source and usage](actions/sign/README.md)
- [Isolated Sentry telemetry sidecar](sidecars/sentry-telemetry/README.md)

The golden test vectors under `crates/pqvcs-kernel/vectors/` are part of the
format evidence. Private keys appearing in those vectors or fixtures are
published test keys only; never use them for real signatures.

## Repository layout

- `crates/pqvcs-kernel`: trust kernel and golden format vectors
- `crates/pqvcs-keystore`: software key-file storage rules
- `crates/pqvcs-cli`: the `ord` local CLI and Git bridge
- `crates/pqvcs-sign`: the signing CLI
- `crates/pqvcs-bench`: benchmark harness
- `docs`: public user and format documentation
- `actions/sign`: source-available composite GitHub Action
- `scripts`: build, validation, installation, and notice-maintenance scripts

## License and security reports

Ordinality is licensed under the Apache License, Version 2.0; see
[LICENSE](LICENSE). Third-party package notices are in [NOTICE](NOTICE).

Report vulnerabilities privately through the instructions in
[SECURITY.md](SECURITY.md). Do not open public issues, discussions, or pull
requests for vulnerability reports.

Project repository: <https://github.com/danielrwhitaker/ordinality>
