# Local proof bundles, signed change bundles, and offline hosted controls guide

This guide documents `ord proof` (creating, warranting, protecting, inspecting, and offline-verifying portable `.ocp` proof bundles), `ord bundle` (exporting, inspecting, and importing self-contained signed `.ordb` change bundles offline), and `ord hosted` (strictly local enrollment pins, publisher trust, and policy/sync controls).

> **Early developer preview — strictly local operation.** Ordinality is a local-first early developer preview with no server, no background daemon, and no multi-user landing service. **`ord hosted` commands operate strictly locally on repository metadata and never contact a server or remote host.** File formats are drafts and not frozen, no FIPS or CNSA 2.0 compliance claim is offered, and Git author/committer identities remain unverified claims.

---

## Proof bundles: `ord proof`

### `ord proof <create | warrant | verify | protect | show>`

`ord proof` creates, authorizes, composes, inspects, and verifies canonical `.ocp` proof-carrying change bundles offline.

#### `ord proof create [-m <message>] [--warrant <path>] [--output <path>] [--json]`

Creates a proof-carrying change bundle from the current working copy under an exclusive write lock (`LockMode::Write`), performing pre-mutation agent change warrant (ACW) validation before mutating repository state.

Flags:

- `-m <message>` / `--message <message>`: description for the saved change.
- `--warrant <path>`: path to an existing signed `.acw` agent change warrant (required when running inside an agent run).
- `--output <path>`: write the `.ocp` proof bundle to `<path>` instead of the default digest-named path.
- `--json`: emit a proof-domain JSON object on standard output:
  - `pqvcs/proof-create-result/v1` on success (exit status `0`);
  - `pqvcs/proof-refusal/v1` on pre-mutation refusal (exit status `1`).

#### `ord proof warrant --run <run-id> --output <path> [--json]`

Issues a device-signed `AgentChangeWarrant` (`.acw`) for an active agent run. Must be invoked **outside** the active agent run environment so the existing delegating device key signs the warrant. Opens the repository under a shared read lock (`LockMode::Read`).

Flags:

- `--run <run-id>`: the 32-digit hex `Run_ID` of the active agent run to authorize.
- `--output <path>`: destination path for the signed `.acw` warrant.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord proof verify <path> [--repo <path>] [--object-root <path>...] [--witness-trust-anchors <path>] [--evaluation-time <ms>] [--json]`

Verifies a portable `.ocp` proof bundle completely offline without network access and without taking a repository write lock.

Arguments and flags:

- `<path>`: path to the canonical `.ocp` proof bundle to verify.
- `--repo <path>`: optional read-only repository path used to resolve referenced objects.
- `--object-root <path>`: explicit read-only content-addressed object root (may be repeated).
- `--witness-trust-anchors <path>`: pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
- `--evaluation-time <ms>`: logical evaluation time in milliseconds for warrant predicates.
- `--json`: emit a dedicated proof-domain JSON object on standard output:
  - `pqvcs/proof-verify-result/v1` when accepted (exit status `0`);
  - `pqvcs/proof-refusal/v1` when refused or malformed (exit status `1`);
  - `pqvcs/proof-incomplete/v1` when required dependency objects or capsule sections are missing (exit status `2`).

Exit codes for `ord proof verify`:

- `0`: proof accepted.
- `1`: proof refused or malformed.
- `2`: usage error from argument parsing, or `IncompleteProof` (missing dependency objects or capsule sections).
- `74` (`EX_IOERR`): I/O error while reading the bundle or supporting input files.

#### `ord proof protect <proof> --descriptor <path> --reconciliation <path> --evaluation-time <ms> --output <path> [options]`

Composes an offline protected v2 proof bundle from a verified v1 proof and explicit local witness/reconciliation evidence without contacting any server.

Arguments and flags:

- `<proof>`: verified canonical v1 `.ocp` proof produced by `ord proof create`.
- `--descriptor <path>`: canonical witness evidence descriptor (`witnessevidence/v1`).
- `--reconciliation <path>`: canonical witness/intake reconciliation state.
- `--evaluation-time <ms>`: explicit logical evaluation time in milliseconds.
- `--output <path>`: output path for the protected v2 proof (must not already exist).
- `--object-root <path>`: content-addressed evidence object root (repeatable for disjoint roots).
- `--trust-anchors <path>`: explicit trusted signer public key file or directory (such as the repository's `signers/` directory; repeatable).
- `--repo <path>`: optional read-only repository path supplying signer trust anchors.
- `--witness-trust-anchors <path>`: pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
- `--non-strict-witness`: compose non-strict protected evidence when policy permits it.

#### `ord proof show <path> [--json]`

Prints an explicitly **diagnostic-only** view of a `.ocp` proof bundle's IDs and producer-reported claims without verifying cryptographic acceptance and without opening a repository.

Flags:

- `<path>`: canonical `.ocp` proof bundle to inspect.
- `--json`: emit an `ordinality.cli.v1` JSON envelope (with `"diagnosticOnly":true` and `"present_unverified"` evidence statuses).

Example workflow:

```console
# Create a local proof bundle from working-copy changes
ord proof create -m "add feature" --output /tmp/change.ocp --json

# Inspect bundle metadata without verifying acceptance
ord proof show /tmp/change.ocp --json

# Verify the bundle offline
ord proof verify /tmp/change.ocp --json
```

### Verifying proofs in GitHub Actions

To verify `.ocp` proof bundles automatically on pull requests using a cached source build of `ord`, use the [`actions/verify-proof`](../../actions/verify-proof/README.md) composite action and copy-pasteable starter workflow in [`examples/ci/verify-proofs.yml`](../../examples/ci/verify-proofs.yml). Pin the action to a full 40-character commit SHA from this repository (this preview is source-only with no published release binaries, release tags, or GitHub Marketplace listings, and the action is tested on Linux runners only).

---

## Signed change bundles: `ord bundle`

### `ord bundle <export | inspect | import>`

> **Draft format notice.** The `.ordb` (`pqvcs/change-bundle/v1`) container is an early-preview **draft** format with no compatibility guarantee across preview releases. All bundle operations run strictly offline on local files.

`ord bundle` packages, inspects, and imports self-contained signed change bundles (`.ordb`) carrying the full ancestor object closure, signed `LocalOperationRecord` provenance chains, `pqvcs/publickey/v1` signer keys, and agent-run `DelegationRecord` files needed to verify and attribute revisions offline in another repository.

#### `ord bundle export <revset> -o <path> [--json]`

Resolves `<revset>`, walks the full ancestor closure (`Change`, `Tree`, `Blob`, `Chunk`, `FileManifest`, `Conflict`, `MultiConflict`, and `GitLink` objects), collects the creating signed operation records, signer public keys, and agent delegations, and writes a `.ordb` bundle atomically under a shared read lock (`LockMode::Read`).

Flags:

- `<revset>`: revision or revset expression to export.
- `-o <path>` / `--output <path>`: destination `.ordb` file path.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord bundle inspect <path> [--json]`

Verifies a `.ordb` bundle offline without taking a repository write lock (and works outside any repository). Checks the SHA-384 transport integrity digest, object content hashes, canonical decoding, operation signatures and hash chains, and agent delegation signatures and path scopes. When run inside a repository, reports each signer's status against the merged `TrustStore`.

Flags:

- `<path>`: `.ordb` bundle file to inspect.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord bundle import <path> [--allow-untrusted] [--json]`

Runs full offline verification and checks all device signers and agent delegators against the repository's merged `TrustStore` **before** mutating `.ord`. Rejects untrusted signers or delegators unless `--allow-untrusted` is passed. On success, stores verified objects, signer keys, delegations, and the verified bundle archive under `.ord/bundles/`, creates a non-conflicting `bundle/<digest-prefix>` branch ref without modifying the working copy or existing branches/tags, and appends a single signed `BUNDLE_IMPORT` local operation that can be undone with `ord undo`.

Flags:

- `<path>`: `.ordb` bundle file to import.
- `--allow-untrusted`: import revisions signed or delegated by keys not yet present in the local `TrustStore`.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

Example workflow:

```console
# Export a revision and its full provenance closure
ord bundle export @ -o /tmp/change.ordb

# Verify and inspect the bundle offline before importing
ord bundle inspect /tmp/change.ordb --json

# Import into another repository (after trusting the signer key via `ord key trust`)
ord bundle import /tmp/change.ordb
```

---

## Offline hosted controls: `ord hosted`

### `ord hosted <preview | enroll | unenroll | status | trust-publisher | policy-import | disable-sync | enable-sync>`

**Important:** `ord hosted` commands are **strictly local** and **never contact a server or remote host**. They manage local enrollment pins, local trusted policy-publisher public keys, local signed policy release activation, and the local client transfer gate. No hosted server or multi-user landing service is part of this preview.

#### Lock modes

- Read-only (`LockMode::Read`): `preview`, `status`, and `policy-import --dry-run`.
- Exclusive write lock (`LockMode::Write`, no working-copy snapshot): `enroll`, `unenroll`, `trust-publisher`, `policy-import` (without `--dry-run`), `disable-sync`, and `enable-sync`.

#### Subcommands

- `ord hosted preview <enrollment flags> [--out <path>] [--json]`: renders the exact enrollment scope, grants, transfer choices, evidence classes, retention terms, and canonical pin digest without writing repository state. Optionally writes the canonical `EnrollmentPreview` artifact to `--out <path>`. Supports `--json` (`ordinality.cli.v1`).
  - Required enrollment flags: `--team <hex16>`, `--authority-journal <hex16>`, `--target-log <hex16>`, `--target <name>`, `--trusted-policy-publisher <hex48>`, `--witness-roster-digest <hex48>`, `--grant <grant>` (repeatable), `--transfer <kind>` (repeatable), `--evidence <class>` (repeatable), `--retention-ms <u64>`, `--cancellation-export-ms <u64>`.
- `ord hosted enroll (--from-preview <path> | <enrollment flags>) --approve-digest <hex48> [--replace]`: installs the canonical local enrollment pin only after `--approve-digest` matches the digest printed by `ord hosted preview`. Pass `--from-preview <path>` to load a preview file written by `ord hosted preview --out`, or provide the inline enrollment flags. Pass `--replace` to replace an existing different pin.
- `ord hosted unenroll (--yes | --confirm-digest <hex48>)`: removes the local enrollment pin while keeping local proofs and staged policies intact. Requires either `--yes` or `--confirm-digest` matching the pinned preview digest.
- `ord hosted status [--json]`: displays the currently installed local enrollment pin and local sync gate state. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted trust-publisher <key-file>`: validates and installs a `pqvcs/publickey/v1` policy publisher public key locally so signed policy releases from that publisher can be verified offline.
- `ord hosted policy-import <release> [--dry-run] [--json]`: verifies and activates a `pqvcs/storedrecord/v1` signed hosted policy release from a local file. Pass `--dry-run` to verify the signature, chain, and rule delta preview under a read lock without staging or activating. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted disable-sync`: disables the local client transfer gate without deleting proofs, altering local policy, rewriting the active policy pin, or relaxing offline verification.
- `ord hosted enable-sync`: re-enables the local transfer choices selected in the pinned enrollment.

Example (strictly local preview and status check):

```console
# Inspect current local enrollment and sync gate state
ord hosted status --json

# Verify a local signed policy release without activating it
ord hosted policy-import /path/to/policy-release.bin --dry-run --json
```
