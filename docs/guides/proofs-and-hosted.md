# Proof bundles and hosted controls guide

This guide documents `ord proof` (creating, warranting, protecting, inspecting, and offline-verifying portable `.ocp` proof bundles) and `ord hosted` (offline-only local enrollment pins, publisher trust, and policy/sync controls in default builds, plus opt-in TLS governance appliance sync with `--features hosted-client`).

> **Early developer preview — zero-network default, opt-in appliance sync.** Default `ord` builds are local-first early developer preview software with zero hosted network calls, no background daemon, and no multi-user landing service or hosted SaaS. In default builds, `ord hosted` operates offline on local repository metadata; opt-in `--features hosted-client` builds add TLS sync (`login`, `policy-pull`, `proof-push`, `sync-status`) and HTTPS `--from-bundle` fetches against a self-hosted single-tenant governance appliance ([`deploy/appliance/README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/appliance/README.md)). File formats are drafts and not frozen, no FIPS-validated build is shipped, neither profile is represented as CNSA 2.0 compliant, and Git author/committer identities remain unverified claims.

---

## Proof bundles: `ord proof`

### `ord proof <create | warrant | verify | protect | show>`

`ord proof` creates, authorizes, composes, inspects, and verifies canonical `.ocp` proof-carrying change bundles offline.

#### `ord proof create [-m <message>] [--revision <rev> | --run <run-id>] [--warrant <path>] [--output <path>] [--json]`

Creates a proof-carrying change bundle from the current working copy under an exclusive write lock, performing pre-mutation agent change warrant (ACW) validation before mutating repository state, or exports a proof bundle read-only for an already-saved revision (`--revision`) or agent run (`--run`).

Flags:

- `-m <message>` / `--message <message>`: description for the saved change (conflicts with `--revision` and `--run`).
- `--revision <rev>`: export a proof bundle read-only for an already-saved revision (for example `@-`; conflicts with `--run`, `--message`, and `--warrant`).
- `--run <run-id>`: export a proof bundle read-only for the saved change from an agent run ID or prefix (conflicts with `--revision`, `--message`, and `--warrant`).
- `--warrant <path>`: path to an existing signed `.acw` agent change warrant (required when running inside an agent run; conflicts with `--revision` and `--run`).
- `-o <path>` / `--output <path>`: write the `.ocp` proof bundle to `<path>` instead of the default digest-named path.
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

#### `ord proof verify <path> [--trust-anchors <path>...] [--repo <path>] [--no-auto-repo] [--object-root <path>...] [--witness-trust-anchors <path>] [--evaluation-time <ms>] [--format <text|json|html>] [--json]`

Verifies a portable `.ocp` proof bundle completely offline without network access and without taking a repository write lock. When both `--trust-anchors` and `--repo` are omitted (and `--no-auto-repo` is not passed), `ord proof verify` automatically discovers a matching enclosing `.ord` repository whose repository ID matches the proof bundle and uses its read-only `.ord/signers` trust anchors and `.ord/objects` store. Outside a matching repository, or when `--no-auto-repo` is passed without `--trust-anchors` or `--repo`, verification fails closed with a refusal.

Arguments and flags:

- `<path>`: path to the canonical `.ocp` proof bundle to verify.
- `--trust-anchors <path>`: explicit trusted signer public key file or directory (such as `.ord/signers`; repeatable). Passing `--trust-anchors` skips automatic enclosing repository discovery; outside a matching enclosing `.ord` repository (or when `--no-auto-repo` is passed), at least one of `--trust-anchors` or `--repo` is required or verification fails closed with a refusal.
- `--repo <path>`: optional read-only repository path used to resolve referenced objects and `.ord/signers` trust anchors.
- `--no-auto-repo`: disable automatic enclosing `.ord` repository discovery when `--repo` and `--trust-anchors` are omitted, requiring explicit `--trust-anchors` or `--repo` for strict isolated verification.
- `--object-root <path>`: explicit read-only content-addressed object root (may be repeated).
- `--witness-trust-anchors <path>`: pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
- `--evaluation-time <ms>`: logical evaluation time in milliseconds for warrant predicates. Required for warranted agent proofs; omitting it fails closed with `ERR_ACW_NOT_YET_VALID` (`warrant.notBefore`).
- `--format <text|json|html>`: output format (default: `text`; conflicts with `--json`). `html` writes a self-contained offline HTML5 verification report to standard output while preserving exit codes (`0` accepted, `1` refused/malformed, `3` incomplete).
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

#### `ord proof protect <proof> --descriptor <path> --reconciliation <path> --evaluation-time <ms> --output <path> [options] [--json]`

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
- `--json`: emit a minified `ordinality.cli.v1` JSON envelope containing `output_path`, `bytes_written`, `evaluation_time`, and `strict_witness` on success (or a structured error envelope on standard error on failure).

#### `ord proof show <path> [--format <text|json|html>] [--json]`

Prints an explicitly **diagnostic-only** view of a `.ocp` proof bundle's IDs and producer-reported claims without verifying cryptographic acceptance and without opening a repository.

Flags:

- `<path>`: canonical `.ocp` proof bundle to inspect.
- `--format <text|json|html>`: output format (default: `text`; conflicts with `--json`). `html` writes a self-contained offline HTML5 diagnostic-only report to standard output (never claiming acceptance or verification).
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

To verify `.ocp` proof bundles automatically on pull requests, use the [`actions/verify-proof`](https://github.com/Ordinality-Labs/ordinality/blob/main/actions/verify-proof/README.md) composite action and copy-pasteable starter workflow in [`examples/ci/verify-proofs.yml`](https://github.com/Ordinality-Labs/ordinality/blob/main/examples/ci/verify-proofs.yml). By default, the action downloads and verifies a prebuilt `ord` release or preview binary against `SHA256SUMS` (falling back to `SHA256SUMS.txt` for earlier `v0.1.0-preview.N` tags) and GitHub build provenance attestations, or builds from source when `build-from-source: "true"` is set. Pin the action to a full 40-character commit SHA from this repository (this remains an early developer preview with no numbered stable release or GitHub Marketplace listings; CI exercises the action on Linux and Apple Silicon macOS `macos-15` runners).

---

## Signed history bundles: `ord bundle`

### `ord bundle <create | verify | list-refs | import>`

`ord bundle` exports, offline-verifies, inspects packaged refs in, and atomically imports self-contained signed history bundles (`.ordb`, format `ordinality-bundle/v2`, with backward-compatible verification and import of `ordinality-bundle/v1`; see the [Bundle Wire Format specification](../format-spec/bundle.md)) for transferring signed revision ranges, branches, and tags across air-gapped repositories and agent workflows without a network server or Git bridge.

#### `ord bundle create <REVSET> -o <PATH> [--no-refs] [--no-tags] [--json]`

Exports a signed, self-contained revision range to an `.ordb` bundle file (`ordinality-bundle/v2`) under a shared read lock. Resolves `<REVSET>`, computes prerequisite base `Change` IDs, packs the complete content-addressed object closure (`Change`, `Tree`, `Blob`, `FileManifest`, `Chunk`, `Conflict`, `GitLink`, non-base predecessors, and packaged `Tag` objects), includes canonical branch and tag ref tables for refs targeting exported revisions (unless omitted via `--no-refs` / `--no-tags`), embeds the canonical `StoredRecord` operation prefix chains, `PublicKeyFile` signers (including native PQ tag signers), and agent `DelegationRecord` files, and signs the payload with the exporter's active key using `ArtifactStatement` (`pqvcs/artifactsig/v1`) and `SignatureFile` (`pqvcs/artifactsigfile/v1`).

Arguments and flags:

- `<REVSET>`: revision range or revset expression to export (for example `main..feature`).
- `-o <PATH>` / `--output <PATH>`: destination path for the signed `.ordb` bundle file.
- `--no-refs`: omit packaged branch and tag ref tables from the bundle.
- `--no-tags`: omit packaged tags and annotated/signed `Tag` objects from the bundle.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord bundle verify <PATH> [--trusted-only] [--local-trust-only] [--json]`

Verifies a signed `.ordb` bundle (`ordinality-bundle/v2` or `ordinality-bundle/v1`) completely offline without modifying the repository (works inside a repository under a shared read lock or outside any repository). Validates container framing, object digests and internal references, packaged branch/tag ref tables and `Tag` objects (including native PQ tag signatures), the exporter's `ArtifactStatement` signature, embedded operation chains and agent delegations, and local `TrustStore` trust and revocation status. Exits non-zero on hash mismatch, invalid signature, malformed ref tables, or revoked signer (and untrusted signers when `--trusted-only` is passed).

Arguments and flags:

- `<PATH>`: path to the `.ordb` bundle file to verify.
- `--trusted-only`: fail if any verified signer or agent delegator is not locally trusted.
- `--local-trust-only`: evaluate only the repository-local trust store without loading the user-global key store.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord bundle list-refs <PATH> [--local-trust-only] [--json]`

Verifies and inspects the branches, tags (lightweight, annotated, and signed), and tips packaged inside a signed `.ordb` bundle completely offline without modifying the repository (works inside a repository under a shared read lock or outside any repository). Refuses corrupted bundles, invalid signatures, malformed ref tables, or revoked signers before listing refs.

Arguments and flags:

- `<PATH>`: path to the `.ordb` bundle file to inspect.
- `--local-trust-only`: evaluate only the repository-local trust store without loading the user-global key store.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

#### `ord bundle import <PATH> [--branch <NAME>] [--prefix <PREFIX>] [--no-tags] [-r <REV>] [-f|--force] [--allow-untrusted] [--local-trust-only] [--json]`

Runs full offline verification first, refuses corrupted objects, invalid signatures, malformed ref tables, or revoked signers (even with `--allow-untrusted`), requires `--allow-untrusted` when any verified signer is not yet trusted via `ord key import`, and verifies that all prerequisite base `Change` objects exist in the target repository before writing anything. For v2 bundles with packaged refs (when `--branch` is omitted), validates all branch fast-forward/hierarchy constraints and tag overwrite/hierarchy constraints upfront, stages the verified object closure atomically, updates all imported branches, tags, and `Tag` objects in a single atomic `View` operation, and writes a verified provenance receipt under `.ord/bundles/<digest_hex>.json` without polluting `.ord/oplog` with foreign operations. When `--branch <NAME>` is passed (or for v1 / ref-less bundles), updates a single local branch via `op_type::BRANCH`.

Arguments and flags:

- `<PATH>`: path to the `.ordb` bundle file to import.
- `--branch <NAME>`: local branch to create or advance to the imported bundle tip (single-branch mode; conflicts with `--prefix`).
- `--prefix <PREFIX>`: prefix to prepend to imported branch names in multi-ref mode (for example `incoming/`; conflicts with `--branch`).
- `--no-tags`: skip importing packaged tags.
- `-r <REV>` / `--revision <REV>`: specific revision ID or prefix inside the bundle to point `--branch` at when the bundle has multiple tips.
- `-f` / `--force`: allow moving an existing branch (non-fast-forward) or overwriting an existing tag.
- `--allow-untrusted`: allow importing when a verified signer is not yet trusted via `ord key import` (revoked signers are always refused).
- `--local-trust-only`: evaluate only the repository-local trust store without loading the user-global key store.
- `--json`: emit an `ordinality.cli.v1` JSON envelope.

---

## Hosted controls and opt-in appliance sync: `ord hosted`

### `ord hosted <preview | enroll | unenroll | logout | status | trust-publisher | policy-import | disable-sync | enable-sync | login | policy-pull | proof-push | sync-status>`

**Default vs. opt-in boundary:** Default `ord` builds exclude the `hosted-client` feature so `ord hosted` makes **zero network calls** and manages only local enrollment pins, local trusted policy-publisher public keys, local signed policy release activation, local hosted credential cleanup, and the local client transfer gate. To authenticate via OIDC, synchronize policies, or push `.ocp` proofs over mutual TLS 1.3 with a self-hosted single-tenant governance appliance (see [`deploy/appliance/README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/appliance/README.md) for Docker Compose and [`deploy/helm/ordinality-appliance/README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/helm/ordinality-appliance/README.md) for Kubernetes Helm), build `ord` with `--features hosted-client`. Every `.ocp` proof remains independently verifiable offline via `ord proof verify`. No multi-tenant hosted SaaS or production-certified service is offered.

#### Lock modes

- Shared read lock (read-only): `preview`, `status`, `policy-import --dry-run`, and (with `--features hosted-client`) `policy-pull --dry-run`, `proof-push`, and `sync-status`.
- Exclusive write lock (no working-copy snapshot): `enroll`, `unenroll`, `logout`, `trust-publisher`, `policy-import` (without `--dry-run`), `disable-sync`, `enable-sync`, and (with `--features hosted-client`) `login` and `policy-pull` (without `--dry-run`).

#### Subcommands (always available in default offline builds)

- `ord hosted preview (--from-bundle <path-or-url> [--bundle-ca <path>] | <enrollment flags>) [-o|--output <path>] [--json]`: renders the exact enrollment scope, grants, transfer choices, evidence classes, retention terms, and canonical pin digest without writing repository state. Optionally writes the canonical `EnrollmentPreview` artifact to `-o`/`--output` (alias `--out`). Supports `--json` (`ordinality.cli.v1`).
  - `--from-bundle <path>`: load and verify a signed enrollment bundle exported by an appliance. Default builds accept local file paths only (rejecting `https://` URLs with guidance to download locally or rebuild with `--features hosted-client`); `--features hosted-client` builds also accept `https://` URLs and expose `--bundle-ca <path>` to verify a custom DER root CA certificate.
  - Inline enrollment flags (mutually exclusive with `--from-bundle`): `--team <hex16>`, `--authority-journal <hex16>`, `--target-log <hex16>`, `--target <name>`, `--trusted-policy-publisher <hex48>`, `--witness-roster-digest <hex48>`, `--grant <grant>` (repeatable), `--transfer <kind>` (repeatable), `--evidence <class>` (repeatable), `--retention-ms <u64>`, `--cancellation-export-ms <u64>`.
- `ord hosted enroll (--from-preview <path> | --from-bundle <path-or-url> [--bundle-ca <path>] [--client-credentials <path>] | <enrollment flags>) --approve-digest <hex48> [--replace] [--json]`: installs the canonical local enrollment pin only after `--approve-digest` matches the digest printed by `ord hosted preview`. Pass `--from-preview <path>` to load a preview file written by `ord hosted preview --output` (alias `--out`), pass `--from-bundle <path>` to verify a signed appliance enrollment bundle and save its transport profile (plus optional `--client-credentials <path>` mTLS credentials for opt-in `hosted-client` sync; `--bundle-ca <path>` is available in `--features hosted-client` builds for HTTPS bundle URLs), or provide the inline enrollment flags. Pass `--replace` to replace an existing different pin. Supports `--json` (`ordinality.cli.v1`, reporting the pinned enrollment status fields plus `outcome`: `pinned`, `already_pinned`, or `replaced`).
- `ord hosted unenroll (--yes | --confirm-digest <hex48>) [--keep-credentials] [--json]`: removes the local enrollment pin while keeping local proofs and staged policies intact, and removes `.ord/hosted-credentials.conf` and `.ord/hosted-transport` by default unless `--keep-credentials` is passed. Requires either `--yes` or `--confirm-digest` matching the pinned preview digest. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted logout [--json]`: removes local hosted credentials (`.ord/hosted-credentials.conf`) and clears `credentials_path` from `.ord/hosted-transport` without contacting a host or removing the enrollment pin. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted status [--json]`: displays the currently installed local enrollment pin and local sync gate state. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted trust-publisher <key-file> [--json]`: validates and installs a `pqvcs/publickey/v1` policy publisher public key locally so signed policy releases from that publisher can be verified offline. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted policy-import <release> [--dry-run] [--json]`: verifies and activates a `pqvcs/storedrecord/v1` signed hosted policy release from a local file. Pass `--dry-run` to verify the signature, chain, and rule delta preview under a read lock without staging or activating. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted disable-sync [--json]`: disables the offline local client transfer gate without contacting a host, deleting proofs, altering local policy, rewriting the active policy pin, or relaxing offline verification. Supports `--json` (`ordinality.cli.v1`).
- `ord hosted enable-sync [--json]`: re-enables the offline local transfer choices selected in the pinned enrollment without contacting a host. Supports `--json` (`ordinality.cli.v1`).

#### Opt-in TLS appliance sync subcommands (`--features hosted-client`)

The following subcommands are compiled only when building `ord` with `--features hosted-client` (see [`deploy/appliance/README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/appliance/README.md) and [`deploy/helm/ordinality-appliance/README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/helm/ordinality-appliance/README.md) for appliance bootstrap and enrollment steps). Each checks the local sync gate (`disable-sync` and pinned transfer choices) before opening any socket:

- `ord hosted login [--id-token <JWT> | --id-token-env <VAR> | --device-authorization-endpoint <URL> --token-endpoint <URL> --client-id <ID>] [--endpoint <URL>] [--output <PATH>] [--json]`: authenticates against the appliance's TLS 1.3 OIDC token-exchange endpoint and writes short-lived per-user mTLS credentials (mode `0600`) bound to your OIDC subject, updating `.ord/hosted-transport`.
- `ord hosted policy-pull [--credentials <path>] [--timeout-ms <ms>] [--dry-run] [--json]`: fetches, verifies, and activates the latest signed policy release from the pinned appliance over mutual TLS 1.3. Pass `--dry-run` (`-n`) to verify without staging or activating locally.
- `ord hosted proof-push <proof> [--credentials <path>] [--timeout-ms <ms>] [--json]`: pushes a local `.ocp` change proof bundle to the pinned appliance over mutual TLS 1.3 for evidence retention.
- `ord hosted sync-status [--credentials <path>] [--timeout-ms <ms>] [--json]`: queries remote policy sync status from the pinned appliance over mutual TLS 1.3.

Example (offline local preview and opt-in appliance sync):

```console
# Inspect a local signed enrollment bundle without network I/O
ord hosted preview --from-bundle ./enrollment-bundle.txt --json

# Inspect current local enrollment and sync gate state (offline)
ord hosted status --json

# Exchange an OIDC ID token for short-lived per-user mTLS credentials
ord hosted login --id-token-env ORD_OIDC_ID_TOKEN

# Pull and activate the latest signed policy release
ord hosted policy-pull --json

# Push an offline-verifiable .ocp change proof to the appliance
ord hosted proof-push /tmp/change.ocp --json
```
