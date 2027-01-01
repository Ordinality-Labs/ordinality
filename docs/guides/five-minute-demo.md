# Five-minute Ordinality Proof demo

> **Early developer preview.** Ordinality is local-first preview software under
> active development with no server, no background daemon, and no multi-user
> landing service. File formats are drafts and not frozen, no FIPS-validated build
> is shipped and no CNSA 2.0 compliance claim is offered, Git author and committer
> identities remain unverified claims, and prebuilt binaries are published for
> Linux (`x86_64`, `aarch64`), macOS (Apple Silicon `aarch64-apple-darwin` and
> Intel `x86_64-apple-darwin`; ad-hoc signed / unsigned, not Apple Developer
> notarized), and Windows (`x86_64`, `aarch64`) with `SHA256SUMS` (see
> [repository overview](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md)).

This guide walks through the automated five-minute Ordinality Proof demo. In a
fresh temporary Git-colocated repository with disposable software keys, the
demo exercises:

1. an in-scope coding agent change that produces a portable `.ocp` proof
   receipt;
2. fresh-process verification of that receipt;
3. an out-of-scope agent change refused with `ERR_ACW_SCOPE` before
   authoritative history or Git moves; and
4. copied-bundle verification in a fresh process with network access actually
   removed.

## Overview and key terms

Ordinality lets a team run coding agents in parallel without giving up control
of Git. Each accepted change gets a portable receipt describing what changed,
what the agent was allowed to touch, which rules were applied, how the merge
came out, when the result was safely written, and where it landed in Git. If an
agent steps outside its approved scope, Ordinality refuses the change before
authoritative history or Git moves. Because Ordinality tracks each agent run
and its before/after state as signed operations, a bad agent run can be rolled
back in one command with `ord undo --run <run-prefix>`.

Key terms used in the walkthrough:

- **Proof bundle (receipt):** a portable `.ocp` file that lets another process
  or machine check why one exact change was accepted, without a network call, a
  hosted account, or the original checkout when all required evidence is inside
  the bundle.
- **Warrant:** a one-time `.acw` permission slip for one exact agent change. It
  names the repository, branch, agent run, approved paths, starting state,
  expected result, and expiry.
- **Policy:** the rules specifying which actor may change which paths and what
  evidence is required before acceptance.
- **Authoritative history (state):** the history the repository treats as
  accepted, rather than an unaccepted proposal or working-copy edit.
- **Offline verification:** checking a proof bundle with network access
  removed, without contacting a live service.
- **Durable:** safely written to storage, not merely printed to a terminal.
- **Publication:** where the accepted result landed, such as the Git branch and
  commit mapping.
- **Git mapping:** the signed record tying an Ordinality saved state to the
  exact Git commit and branch visible in ordinary Git tooling.

## Prerequisites

- A clean Linux, macOS (Apple Silicon `aarch64-apple-darwin` or Intel
  `x86_64-apple-darwin`), or native Windows checkout with Rust 1.100.1 (pinned
  in `rust-toolchain.toml`), Git 2.34 or newer, and Python 3 (`python3` or
  `python`), or a prebuilt release/preview binary (`ord-<tag>-<target>`)
  verified against `SHA256SUMS` and passed via `--ord <path>` (macOS binaries
  are ad-hoc signed / unsigned and not Apple Developer notarized, so Gatekeeper
  may require clearing quarantine attributes or allowing execution in Privacy &
  Security).
- On Linux, `unshare` is used automatically for network-isolated offline
  verification when available; you can also pass `--offline-runner` to select a
  site-approved isolation command.
- On macOS (Apple Silicon and Intel), there is no Linux `unshare` equivalent,
  so supply a network-isolated command via `--offline-runner` or
  `ORD_M5_OFFLINE_RUNNER`, or run the demo inside the Linux evaluation
  container (`--network=none`) documented in
  [README.md](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md#evaluate-in-a-container).
- On Windows, `scripts/m5-demo-contract.ps1` automatically configures
  `scripts/m7-offline.py run` (Windows Sandbox or a zero-network AppContainer)
  when neither `--offline-runner` nor `ORD_M5_OFFLINE_RUNNER` is provided. You
  can still override that default via `--offline-runner` or
  `ORD_M5_OFFLINE_RUNNER` with a command prefix that executes a command with
  network access actually removed (a proxy variable or loopback-only check is
  not sufficient).

## Running the demo

### 1. Build the `ord` CLI

From the repository root:

```sh
cargo build --locked -p pqvcs-cli
```

(You can also build with `--release`; the runner automatically detects
`target/release/ord` and falls back to `target/debug/ord`, or you can pass
`--ord <path>` explicitly.)

### 2. Run the automated five-minute demo

On Linux:

```sh
bash scripts/m5-demo-contract.sh --ord target/debug/ord
```

On native Windows PowerShell (`scripts/m5-demo-contract.ps1` automatically
configures `scripts/m7-offline.py run` for Step 6 unless `--offline-runner` or
`ORD_M5_OFFLINE_RUNNER` is provided):

```powershell
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe
```

Do not treat `--mode self-test` as proof that the compiled `ord` binary works:
`--mode self-test` exercises the harness with a simulated binary without running
the compiled `ord` binary.
If a run reports `ERR_M5_CAPABILITY_MISSING`, rebuild `pqvcs-cli` or check that
`--ord` points to the compiled binary.

### 3. Optional: archive the transcript and digests

To save the demo output for inspection, choose a fresh directory outside the
checkout and pass `--archive-dir`:

On Linux:

```sh
DEMO_ARCHIVE="$(mktemp -d)/m5-demo-archive"
bash scripts/m5-demo-contract.sh --ord target/debug/ord --archive-dir "$DEMO_ARCHIVE"
```

On Windows PowerShell:

```powershell
$DemoArchive = Join-Path $env:TEMP ("m5-demo-archive-" + [guid]::NewGuid())
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --archive-dir $DemoArchive
```

A passing run writes three files inside the archive directory:

- `m5-demo-transcript.txt` — the human-readable transcript printed to the
  terminal;
- `m5-demo-summary.json` — the machine-readable result envelope; and
- `m5-demo-digests.json` — the digests of the proof bundle, evidence package,
  transcript, and summary.

The runner refuses to overwrite an existing archive directory.

## Step-by-step walkthrough

The runner executes six fixed steps inside a 300-second budget using a fresh
temporary directory and disposable keys. It never modifies your checkout or
your normal key store.

### Step 1 — Fresh repository and disposable key store

- **What happens:** The runner creates `repo` under a fresh temporary root,
  initializes Git on `main` (`git init --quiet --template= -b main`), sets a
  demo-local Git identity, points `ORD_KEY_DIR` at a temporary directory,
  runs `ord init --git`, and reads the fresh repository ID.
- **What you see:** `1. Fresh repository and disposable key store: passed`,
  along with the fresh repository ID, starting authoritative state, and policy
  fingerprint. Git remains an ordinary `.git` repository with Ordinality
  colocated beside it, and all temporary keys are discarded when the temporary
  directory is cleaned up.

### Step 2 — Positive in-scope agent change

- **What happens:** The runner starts `ord agent --name demo -- <agent action>`,
  which writes `demo/allowed.txt` with
  `accepted Ordinality Proof demo change\n`.
- **What you see:** `2. Positive in-scope agent change: passed`. The agent
  edited a file inside its approved path scope within a delegated run whose
  authority can be verified later.

### Step 3 — Proof-producing save/sync flow

- **What happens:** Inside the same agent run, the action invokes
  `ord proof create --json`. The command writes the one-time `.acw` warrant
  under `.ord/proofs/warrants` and the `.ocp` proof bundle under `.ord/proofs`,
  recording the proof fingerprint, inner evidence-package fingerprint, durable
  receipt, Git mapping, and eight checked evidence areas: repository, proposal,
  policy, warrant, authorization, integration, durability, and publication.
- **What you see:** `3. Proof-producing save/sync flow: passed` and the proof
  fingerprint. Because the fingerprint is derived from the exact receipt bytes,
  altering any covered byte invalidates it.

### Step 4 — Fresh-process proof verification

- **What happens:** In a separate process, the runner invokes
  `ord proof verify <proof_path> --trust-anchors <repo>/.ord/signers --json` to
  verify the proof against the repository's public signer trust anchors without
  relying on in-memory state from the producer process.
- **What you see:** `4. Fresh-process proof verification: passed`. All eight
  evidence areas verify independently after the producing command exits.

### Step 5 — Negative out-of-scope agent change

- **What happens:** Inside the active agent run, the runner writes
  `demo/out-of-scope.txt` and invokes
  `ord proof create --json --warrant <positive warrant_path>`, intentionally
  reusing the narrow warrant from Step 3 for an unapproved path. Ordinality
  must refuse the change with `ERR_ACW_SCOPE`, name `demo/out-of-scope.txt`,
  and leave the authoritative Ordinality head, Git commits, proof acceptance,
  object publication, and Git publication unchanged.
- **What you see:**
  - `5. Out-of-scope refusal with zero mutations: passed`
  - `Refusal: ERR_ACW_SCOPE at demo/out-of-scope.txt`
  - `Durable acceptance mutations: none`
  - `Git publication mutations: none`

### Step 6 — Copied-bundle verification with network unavailable

- **What happens:** The runner copies the positive `.ocp` proof bundle to a
  separate verifier-only directory as `copied-proof.ocp` alongside the public
  signer trust anchors (`signers/`)—without copying private signing keys, object
  roots, repository configuration, or policy state—and runs
  `ord proof verify copied-proof.ocp --trust-anchors signers --json` in a fresh
  process with network access removed. The offline verdict must match Step 4.
- **What you see:**
  - `6. Copied-bundle verification with network unavailable: passed`
  - `Offline result identical to step 4: true`

## Manual disposable-repository walkthroughs

If you prefer to step through standalone `ord`, Git colocation, and
`pqvcs-sign` commands manually inside a temporary directory and disposable
`ORD_KEY_DIR` (without touching your normal key stores), use one of the
self-contained sessions below. For an automated runnable demo covering parallel
workspaces, reusable `agent.profile.<name>.*` guardrails, scope refusal, proof
verification, and `ord undo --run`, see
[`examples/parallel-agents-demo/`](https://github.com/Ordinality-Labs/ordinality/blob/main/examples/parallel-agents-demo/README.md).

### Linux shell

```bash
# Build first, from the repository root.
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign

ORD="$PWD/target/release-dist/ord"
PQSIGN="$PWD/target/release-dist/pqvcs-sign"
DEMO="$(mktemp -d)"
export ORD_KEY_DIR="$DEMO/ord-keys"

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
unset ORD_KEY_DIR
```

### Native Windows PowerShell

```powershell
# Build first, from the repository root.
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign

$RepoRoot = (Get-Location).Path
$Ord = Join-Path $RepoRoot 'target\release-dist\ord.exe'
$PqSign = Join-Path $RepoRoot 'target\release-dist\pqvcs-sign.exe'
$Demo = Join-Path $env:TEMP ("ord-preview-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Demo | Out-Null
$env:ORD_KEY_DIR = Join-Path $Demo 'ord-keys'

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
Remove-Item Env:ORD_KEY_DIR
```

## Preview limitations and scope

- **Early developer preview:** Ordinality is local-first preview software with
  no server, no background daemon, no multi-user landing service, and draft
  unfrozen file formats.
- **No compliance or certification claims:** No FIPS-validated build is shipped
  and no CNSA 2.0 compliance claim, hardware-backed key support, or public
  witness network is offered.
- **Complements existing Git workflows:** Ordinality does not replace GitHub,
  GitLab, CI, code review, or human judgment.
- **Scoped enforcement:** The demo proves and enforces the exact authorization
  path covered by the warrant and proof bundle. By default, `ord agent` enforces
  native OS sandboxing on Linux (Landlock, namespaces, or `bwrap`) and macOS
  (Seatbelt); Windows AppContainer containment remains in preview, and passing
  `--sandbox off` opts out to cooperative-only attribution and path scoping
  (not OS-level sandboxing).
- **Disposable inputs only:** Always run the demo against its fresh temporary
  repository and disposable keys rather than production repositories or real
  signing keys.

## Next steps

- Read the [Local proof bundles and offline hosted controls guide](proofs-and-hosted.md)
  for full `ord proof` flags, exit codes, and GitHub Actions verification.
- Read the [Local CLI user guide](../m2/README.md) for everyday `ord` commands,
  `ord agent`, and `ord undo --run`.
- Read the [Git colocation user guide](../m3/README.md) for `.git` bridge
  behavior, drift handling, and `ord git sync`.
