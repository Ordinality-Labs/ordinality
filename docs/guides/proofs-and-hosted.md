# Local proof bundles and hosted controls guide

This guide documents `ord proof` (creating, warranting, protecting, inspecting, and offline-verifying portable `.ocp` proof bundles) and `ord hosted` (offline enrollment pins, publisher trust, and policy/sync controls by default, plus opt-in `--features hosted-client` TLS appliance sync).

> **Early developer preview — offline by default.** Ordinality is a local-first early developer preview with no shipped remote server, no background daemon, and no multi-user landing service. **Default `ord` builds keep `ord hosted` strictly offline and link no networking crates for `ord hosted`. Building `ord` with `--features hosted-client` opts into TLS appliance sync (`policy-pull`, `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches.** File formats are drafts and not frozen, neither the default composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant, no FIPS-validated build is shipped, and Git author/committer identities remain unverified claims.

---

## Proof bundles: `ord proof`

### `ord proof <create | warrant | verify | protect | show>`

`ord proof` creates, authorizes, composes, inspects, and verifies canonical `.ocp` proof-carrying change bundles offline.

#### `ord proof create [-m <message>] [--warrant <path>] [--output <path>] [--json]`

Creates a proof-carrying change bundle from the current working copy under an exclusive write lock, performing pre-mutation agent change warrant (ACW) validation before mutating repository state.

Flags:

- `-m <message>` / `--message <message>`: description for the saved change.
- `--warrant <path>`: path to an existing signed `.acw` agent change warrant (required when running inside an agent run).
- `--output <path>`: write the `.ocp` proof bundle to `<path>` instead of the default digest-named path.
- `--json`: emit a minified `ordinality.cli.v1` JSON envelope:
  - on success (exit status `0`), written to standard output with `ok: true` and the proof-create result under `data`;
  - on pre-mutation refusal (exit status `1`), written to standard error with `ok: false`, `error.kind = "proof_refused"`, and structured refusal fields under `error`.
  - set `ORD_LEGACY_PROOF_JSON=1` to opt into the legacy `pqvcs/proof-create-result/v1` and `pqvcs/proof-refusal/v1` stdout schemas.

#### `ord proof warrant --run <run-id> --output <path> [--json]`

Issues a device-signed `AgentChangeWarrant` (`.acw`) for an active agent run. Must be invoked **outside** the active agent run environment so the existing delegating device key signs the warrant. Opens the repository under a shared read lock.

Flags:

- `--run <run-id>`: the 32-digit hex `Run_ID` of the active agent run to authorize.
- `--output <path>`: destination path for the signed `.acw` warrant.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord proof verify <path> [--trust-anchors <path>...] [--repo <path>] [--object-root <path>...] [--witness-trust-anchors <path>] [--evaluation-time <ms>] [--json]`

Verifies a portable `.ocp` proof bundle completely offline without network access and without taking a repository write lock. At least one explicit signer trust-anchor source (`--trust-anchors` or `--repo`) is required; verification fails closed without ambient `.ord/signers` discovery.

Arguments and flags:

- `<path>`: path to the canonical `.ocp` proof bundle to verify.
- `--trust-anchors <path>`: explicit trusted signer public key file or directory (such as `.ord/signers`; repeatable). At least one of `--trust-anchors` or `--repo` is required for signer verification; omitting both fails closed with a refusal.
- `--repo <path>`: optional read-only repository path used to resolve referenced objects and `.ord/signers` trust anchors.
- `--object-root <path>`: explicit read-only content-addressed object root (may be repeated).
- `--witness-trust-anchors <path>`: pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
- `--evaluation-time <ms>`: logical evaluation time in milliseconds for warrant predicates. Required for warranted agent proofs; omitting it fails closed with `ERR_ACW_NOT_YET_VALID` (`warrant.notBefore`).
- `--json`: emit a minified `ordinality.cli.v1` JSON envelope:
  - when accepted (exit status `0`), written to standard output with `ok: true` and the verify result under `data`;
  - when refused or malformed (exit status `1`), written to standard error with `ok: false` and `error.kind = "proof_refused"`;
  - when required dependency objects or capsule sections are missing (exit status `3`), written to standard error with `ok: false` and `error.kind = "proof_incomplete"`;
  - on I/O errors (exit status `1`), written to standard error with `ok: false` and `error.kind = "io"`.
  - set `ORD_LEGACY_PROOF_JSON=1` to opt into the legacy `pqvcs/proof-verify-result/v1`, `pqvcs/proof-refusal/v1`, and `pqvcs/proof-incomplete/v1` stdout schemas (exit status `3` still signals incomplete proofs).

Exit codes for `ord proof verify`:

- `0`: proof accepted.
- `1`: proof refused or malformed, or I/O error in `--json` mode.
- `2` / `64`: usage error from argument parsing (`64` (`EX_USAGE`) for `ord proof verify` flag/argument errors; `2` for global CLI flag conflicts such as `--json` with `--quiet`).
- `3`: `IncompleteProof` (missing dependency objects or capsule sections).
- `74` (`EX_IOERR`): I/O error while reading the bundle or supporting input files in human (non-`--json`) mode.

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

# Verify the bundle offline against the repository's public signer trust anchors
# (for warranted agent proofs, also pass --evaluation-time <ms>)
ord proof verify /tmp/change.ocp --trust-anchors .ord/signers --json
```

### Verifying proofs in GitHub Actions

To verify `.ocp` proof bundles automatically on pull requests, use the [`actions/verify-proof`](../../actions/verify-proof/README.md) composite action and copy-pasteable starter workflow in [`examples/ci/verify-proofs.yml`](../../examples/ci/verify-proofs.yml). By default, the action downloads and verifies a prebuilt `ord` release or preview binary against `SHA256SUMS` (falling back to `SHA256SUMS.txt` for earlier `v0.1.0-preview.N` tags) and GitHub build provenance attestations, or builds from source when `build-from-source: "true"` is set. Pin the action to a full 40-character commit SHA from this repository (this remains an early developer preview with no numbered stable release or GitHub Marketplace listings; CI exercises the action on Linux and Apple Silicon macOS `macos-15` runners).

---

## Hosted appliance controls: `ord hosted`

### `ord hosted <preview | enroll | unenroll | status | trust-publisher | policy-import | disable-sync | enable-sync | login | policy-pull | proof-push | sync-status>`

**Offline-first by default:** All local `ord` commands run with **zero network calls** when a repository is unenrolled or when `ord hosted disable-sync` is active. Only the explicit online subcommands (`login`, `policy-pull`, `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches contact your customer-operated single-tenant appliance—and every `.ocp` proof remains independently verifiable offline via `ord proof verify`. No hosted service is operated by Ordinality in this preview.

- **Default release builds** include `hosted-client` so teams can enroll and authenticate with `ord hosted login` out of the box while keeping zero-network defaults when unenrolled.
- **Air-gapped offline-only builds** omit all networking crates completely: `cargo build --release -p pqvcs-cli --no-default-features --features mldsa-context`.
- **Self-hosted appliance deployment:** See [`deploy/appliance/README.md`](../../deploy/appliance/README.md) (Docker Compose) and [`deploy/helm/ordinality-appliance/README.md`](../../deploy/helm/ordinality-appliance/README.md) (Kubernetes Helm).

#### Lock modes

- Shared read lock (read-only): `preview`, `status`, `sync-status`, `proof-push`, and `policy-import --dry-run` / `policy-pull --dry-run`.
- Exclusive write lock (no working-copy snapshot): `enroll`, `unenroll`, `trust-publisher`, `policy-import` / `policy-pull` (without `--dry-run`), `login`, `disable-sync`, and `enable-sync`.

#### Offline subcommands (zero network I/O)

- `ord hosted preview (--from-bundle <path-or-https-url> [--bundle-ca <path>] | <enrollment flags>) [-o|--output <path>] [--json]`: renders the exact enrollment scope, grants, transfer choices, evidence classes, retention terms, and canonical pin digest without writing repository state. Local bundle paths work completely offline; HTTPS `--from-bundle` URLs (with optional `--bundle-ca <path>` DER root CA certificate) require `hosted-client`. Optionally writes the canonical `EnrollmentPreview` artifact to `-o`/`--output` (alias `--out`). Supports `--json` (`ordinality.cli.v1`).
  - Required inline enrollment flags (when `--from-bundle` is omitted): `--team <hex16>`, `--authority-journal <hex16>`, `--target-log <hex16>`, `--target <name>`, `--trusted-policy-publisher <hex48>`, `--witness-roster-digest <hex48>`, `--grant <grant>` (repeatable), `--transfer <kind>` (repeatable), `--evidence <class>` (repeatable), `--retention-ms <u64>`, `--cancellation-export-ms <u64>`.
- `ord hosted enroll (--from-preview <path> | --from-bundle <path-or-https-url> [--bundle-ca <path>] | <enrollment flags>) [--client-credentials <path>] --approve-digest <hex48> [--replace]`: installs the canonical local enrollment pin only after `--approve-digest` matches the digest printed by `ord hosted preview`. Pass `--client-credentials <path>` to save mTLS client credentials alongside the appliance transport profile, and `--replace` to replace an existing different pin.
- `ord hosted unenroll (--yes | --confirm-digest <hex48>)`: removes the local enrollment pin while keeping local proofs and staged policies intact. Requires either `--yes` or `--confirm-digest` matching the pinned preview digest.
- `ord hosted status [--json]`: displays the currently installed local enrollment pin and local sync gate state. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted trust-publisher <key-file>`: validates and installs a `pqvcs/publickey/v1` policy publisher public key locally so signed policy releases from that publisher can be verified offline.
- `ord hosted policy-import <release> [--dry-run] [--json]`: verifies and activates a `pqvcs/storedrecord/v1` signed hosted policy release from a local file. Pass `--dry-run` to verify the signature, chain, and rule delta preview under a read lock without staging or activating. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted disable-sync`: disables the offline local client transfer gate without contacting a host, deleting proofs, altering local policy, rewriting the active policy pin, or relaxing offline verification.
- `ord hosted enable-sync`: re-enables the offline local transfer gate for the pinned enrollment without contacting a host.

#### Online subcommands (optional self-hosted appliance, `hosted-client` feature)

- `ord hosted login [--id-token <JWT> | --id-token-env <VAR> | --device-authorization-endpoint <URL> --token-endpoint <URL> --client-id <ID>] [--endpoint <URL>] [--output <PATH>] [--json]`: authenticates against the appliance's TLS 1.3 OIDC token-exchange endpoint and writes short-lived per-user mTLS credentials (mode `0600`) bound to your OIDC subject, updating `.ord/hosted-transport`.
- `ord hosted policy-pull [--credentials <path>] [--dry-run] [--json]`: fetches, verifies, and activates the latest signed `HostedPolicyRelease` from the enrolled appliance over mTLS 1.3.
- `ord hosted proof-push <proof.ocp> [--credentials <path>] [--json]`: archives an `.ocp` change proof bundle to the enrolled appliance over mTLS 1.3.
- `ord hosted sync-status [--credentials <path>] [--json]`: queries the enrolled appliance's sync and policy status over mTLS 1.3.

Example (enrollment, per-user OIDC login, and policy pull):

```console
# Inspect current local enrollment and sync gate state (offline)
ord hosted status --json

# Exchange an OIDC ID token for short-lived per-user mTLS credentials
ord hosted login --id-token-env ORD_OIDC_ID_TOKEN

# Pull and activate the latest signed policy release
ord hosted policy-pull --json

# Push an offline-verifiable .ocp change proof to the appliance
ord hosted proof-push /tmp/change.ocp --json
```
