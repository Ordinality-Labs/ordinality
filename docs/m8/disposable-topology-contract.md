# M8 disposable topology and real-lane evidence contract

**Status:** Wave 0 registered overlay for task M8-0.2

**Case registry schema:** `pqvcs/m8-qualification-case-registry/v1`

**Case fragment schema:** `pqvcs/m8-case-fragment/v1`

**Evidence schema:** `pqvcs/m8-qualification-evidence/v1`

**Scope:** synthetic, local-only qualification in an explicitly authorized
disposable lab. This contract is not external G1 admission, a production
launch, tenant terms, a G3 rollout approval, a real operator service
commitment, or a 1.0 wire freeze. G1 remains closed, G2 is only the recorded
local-engineering Continue, G3 remains ineligible, and the 1.0 unit remains a
candidate unless Daniel separately approves an exact future packet.

M8-0.2 defines the real-lane case registry, common evidence overlay, fragment
checker and disposable topology contract required by `docs/m8/tasks.md`. It
does not implement the hosted transport, store, runner or service. Those rows
remain blocked until their owning tasks produce real evidence.

## 1. Artifact set

| Artifact | Required role |
| --- | --- |
| `docs/m8/qualification-case-registry.json` | Versioned M8 suite registry, prerequisite failure matrix, topology pins, fragment digests and evidence vocabulary. |
| `docs/m8/case-fragments/*.json` | Independent per-lane fragments that later workers can extend without concurrently editing one shared case list. |
| `docs/m8/qualification-evidence-schema.json` | JSON Schema 2020-12 envelope for future real evidence. |
| `docs/m8/disposable-topology-contract.md` | This normative human-readable boundary. |
| `scripts/m8-check.py` | Stdlib-only fragment checker plus audit, packet and decision evidence validators. |
| `docs/m8/test_qualification_cases.py` | Positive and negative contract tests. |

The immutable M7 manifest remains `docs/m7/qualification-case-manifest.json`.
The M8 registry pins its SHA-384 digest and preserves the original M7 suite IDs
and modes. It is an overlay, not an edit that turns old evidence green.
Diagnostic JSON is not canonical proof input and no registry entry is a signed
trust root. `inheritedM7Cases` is traceability to registered manifest cases only:
native mappings are one-to-one, the lifecycle/exit mappings reflect the actual
content of the four `M7Q-EXIT-*` cases, and `M7Q-INC-*` or `M7Q-SIG-*` entries
from the incident/operations contracts are not treated as manifest registrations.

## 2. Admission and synthetic boundary

Every case is synthetic-only. External tenant data is false by construction.
External admission is `closed-prohibited`; production deployment and real
result simulation are prohibited. A test signer, fixture credential, service
flag, report or inclusion in this repository never grants external admission,
rollout approval or freeze approval.

The runner must reject production targets, external routes, raw credentials,
secret-shaped output, simulated real evidence and contract-oracle substitution.
A missing prerequisite is recorded as blocked or failed evidence for that lane;
it is never replaced with a simulation. Missing remote review or founder
authority remains `PENDING-FOUNDER`, not a pass.

## 3. Disposable topology

Non-native real lanes use the operator-supplied nonsecret profile named by
`ORD_M7_TEST_PROFILE` (or the future runner's equivalent explicit option).
The profile environment remains the M7-compatible
`m7-disposable-qualification`; the M8 overlay marker is
`m8-disposable-local-lab`. The profile must already be authorized for the
exact local lab. The harness never provisions replacement infrastructure and
never prints raw profile secrets.

Required logical services are:

| Logical identity | Required independence |
| --- | --- |
| `SVC-HOSTED-01` | Independent operating-system process running the production adapter. |
| `STORE-PG-01` | Separately operated local PostgreSQL process over authenticated encryption; no embedded database, local directory, driver mock or process-local map. |
| `BACKUP-CUSTODY-01` | Separate encrypted custody, key control and failure domain. |
| `WITNESS-OP-01` through `WITNESS-OP-04` | Four independent witness operator processes and key-custody domains. |
| `TELEMETRY-01` | Separate observability sink; optional telemetry loss never changes proof or authorization verdicts. |

Endpoint hosts must resolve inside the authorized local lab using loopback,
private addresses or approved synthetic/internal names. Public routes,
userinfo, query or fragment data, unpinned identities, shared credential
references and cross-service credential reuse are invalid. A private address
alone does not prove independence. Process IDs alone do not prove distinct
administration, access or failure domains.

The native lane is different: it does not use `ORD_M7_TEST_PROFILE`. Linux
must use `linux-unshare-user-net`; Windows must use `windows-appcontainer`.
A proxy-only isolation result, emulator, prior host run or inherited evidence
cannot substitute for the actual current host.

## 4. Failed prerequisites and exact effects

The registry pins these prerequisites and exact effects. They are part of the
acceptance contract, not advisory examples.

| Prerequisite | Failure | Exact effect |
| --- | --- | --- |
| `PREREQ-SYNTHETIC-BOUNDARY` | External tenant data, production target, open-G1/G3 claim, or freeze/release claim appears. | Fail before payload access with zero cases executed, zero durable effects, no external connection and no approval relabeling. |
| `PREREQ-OPERATOR-PROFILE` | `ORD_M7_TEST_PROFILE` or explicit profile is absent, unreadable, malformed, secret-bearing or not operator supplied. | `BLOCKED-EXTERNAL` before name resolution or connection; zero cases execute and no provisioning, payload access or mutation occurs. |
| `PREREQ-LOCAL-APPROVAL` | Disposable-environment authorization, destruction authorization, scope or exact local-lab binding is absent or stale. | `BLOCKED-EXTERNAL` before connection; the runner does not provision a replacement or infer permission. |
| `PREREQ-RESOLUTION-ISOLATION` | Endpoint resolves outside the authorized lab, uses a public route, carries userinfo/query/fragment data or lacks an exact identity pin. | `BLOCKED-EXTERNAL` before the first connection; no application bytes are sent and no state is allocated. |
| `PREREQ-DISTINCT-CUSTODY` | Service, database, backup and witness administration, keys or failure domains are not distinct. | `BLOCKED-EXTERNAL` before execution; process IDs alone are not independence evidence. |
| `PREREQ-LIVE-SERVICES` | A required process is absent, embedded, mocked or not independently observable. | `BLOCKED-EXTERNAL` before execution; a contract oracle or simulator cannot substitute. |
| `PREREQ-CASE-REGISTRATION` | Empty selection, duplicate IDs, missing assertions or unregistered cases. | Fail closed with `ERR_M8_ZERO_CASES` or `ERR_M8_DUPLICATE_ID` before any adapter connects. |
| `PREREQ-ADAPTER-RUNNER` | Owning production adapter runner is absent, stale, mismatched or not independently executable. | `BLOCKED-EXTERNAL` after profile validation but before connection; the missing runner remains a failed prerequisite. |
| `PREREQ-CANDIDATE-PINS` | Source, lockfile, toolchain, binary, configuration, fixture, case or fragment digests are missing, dirty, stale or inconsistent. | `BLOCKED-EXTERNAL` before execution; evidence cannot transfer silently to a changed candidate. |
| `PREREQ-REAL-OBSERVABILITY` | Process, network, database/custody sequence, state, authoritative reread or durable effect observation is missing. | Fail or block without qualification credit; unobserved actions are never real results. |
| `PREREQ-SECRET-REDACTION` | Raw credentials, private keys, bearer material, embedded endpoint credentials or secret-shaped literals appear. | Fail before use or printing with redacted error output. |
| `PREREQ-NATIVE-ISOLATION` | Actual Linux namespace or Windows AppContainer control, read-only input, spaced path or exit propagation is unavailable. | `BLOCKED-EXTERNAL` on the affected native host only; no proxy-only, emulated or inherited result qualifies. |

## 5. Suite and native inventory

The registry enumerates exactly these twelve non-native real suites, in the
M8 verification order: `network`, `store`, `policy`, `review`, `witness`,
`protected`, `lifecycle`, `exit`, `backup`, `restore`, `incident`, and
`rollout`. Each preserves the same M7 suite ID and `real` mode and uses the
corresponding command:

```text
python scripts/m7-qualify.py <suite> --mode real
```

The native suite preserves M7 suite ID `native` and mode `real` but contains
two separately owned sets:

| Native set | Backend | M8 case IDs | Inherited M7 IDs | Owner |
| --- | --- | --- | --- | --- |
| Linux | `linux-unshare-user-net` | `M8Q-NATIVE-LINUX-001` through `M8Q-NATIVE-LINUX-004` | `M7Q-NATIVE-LINUX-001` through `M7Q-NATIVE-LINUX-004` | M8-4.3 |
| Windows | `windows-appcontainer` | `M8Q-NATIVE-WINDOWS-001` through `M8Q-NATIVE-WINDOWS-005` | `M7Q-NATIVE-WINDOWS-001` through `M7Q-NATIVE-WINDOWS-005` | M8-4.4 |

Each fragment case pins its exact positive effect, negative controls, required
observations, expected outcome, acceptance criteria, prerequisites, topology,
assertion IDs and evidence requirements. Negative effect accounting is exactly
`zero-new-durable-effects`; exact retry delta is exactly
`zero-additional-durable-effects`; uncertainty requires
`authoritative-reread-before-any-repeat`.

## 6. Fragment checker and evidence overlay

Run the fragment checker with:

```sh
python scripts/m8-check.py registry
```

The checker loads the registry, validates the M7 digest and suite-mode
preservation, validates every fragment byte-for-byte against its registered
SHA-384 digest, rejects empty suites, duplicate fragment paths, globally
duplicate case IDs, duplicate assertion IDs within a case, unknown prerequisites,
unknown topology services, unregistered inherited M7 IDs, missing negative
controls, missing observations and secrets. Assertion identifiers are scoped by
`caseId`; the exact pair `(caseId, assertionId)` is what later evidence must
reproduce.
It also validates the evidence schema and required artifact paths. Simulated,
mock, in-process or contract-oracle evidence is rejected structurally when
submitted as real evidence; legitimate drill text such as simulated notification
recipients is not confused with a simulated lane result.

Future run evidence uses `pqvcs/m8-qualification-evidence/v1` and distinguishes
exactly `PASS`, `FAIL`, `BLOCKED-EXTERNAL` and `PENDING-FOUNDER`. `nativeSet`
is null for every non-native lane and exactly `linux` or `windows` for native
evidence. The evidence task must be the registered owner of the selected lane.
Real evidence must bind the exact source revision, clean dirty flag, input,
configuration, lockfile, toolchain, case registry, binary and fragment digests;
the registry and selected lane fragment digests must equal the immutable local
artifacts byte-for-byte. It must carry the disposable topology, endpoint identity
pins, execution facts, independent service instances, network or isolation events
(including native zero-network probe observations), database/custody sequences,
state before/after, authoritative rereads, case outcomes, assertions, durable
effect counts, evidence references and a clean redaction scan. For a non-native
lane, profile and observed topology pins must agree exactly and, together with
independent service-instance evidence, cover exactly the union of services
referenced by the selected cases.

For non-native real lanes, `adapterKind` must be `production-adapter`; for the
native lane it must be `native-isolation-adapter`. `simulator`, `mock`,
`in-process`, `contract-oracle` and `evidence-review` are rejected with
`ERR_M8_SIMULATED_REAL_MODE` when presented as real evidence. A zero-case run
is invalid. Unless a future runner supplies an explicit immutable subselection,
submitted evidence for a lane must contain exactly the full registered case set
for that lane or native set—no missing, additional or renumbered cases. Passing
cases must match every registered assertion ID exactly, have actual outcome
equal to the frozen expected outcome and have zero unexpected results.

Evidence is validated only from the immutable local run directory selected by
`ORD_M8_EVIDENCE_DIR` or an explicit local path. Within `ORD_M8_EVIDENCE_DIR`
the canonical filenames are `audit-wire.json`, `audit-service.json`,
`freeze-packet.json` and `gate-decision.json`; command-specific environment
variables remain optional explicit local-path overrides. Network lookup is
prohibited. An evidence index never signs itself.

## 7. `scripts/m8-check.py` subcommand registry

The command registry is intentionally present in Wave 0:

```text
python scripts/m8-check.py registry
python scripts/m8-check.py matrix
python scripts/m8-check.py replay
python scripts/m8-check.py audit-wire
python scripts/m8-check.py audit-service
python scripts/m8-check.py packet
python scripts/m8-check.py decision
```

`matrix` is owned by M8-1.2 and `replay` by M8-2.2. In M8-0.2 both fail closed
with `ERR_M8_PREREQUISITE` rather than pretending to exist.

`audit-wire` and `audit-service` validate submitted independent-audit evidence
shape, reviewer independence claims, required coverage, finding dispositions,
post-fix rechecks, boundary claims and redaction. They cannot conduct review.
`packet` validates candidate completeness, required sections, independent
review references, gate positions, non-circular digests and founder-overridable
proposals. It cannot approve a freeze. `decision` validates a decision record
against the exact packet digest when a packet is supplied. In particular, a truthful pending
record can validate; unsupported approval, missing human-review evidence,
approval/packet mismatch, open G1/G3 or manufactured authority is rejected.

## 8. Verification

M8-0.2 requires:

```sh
python -m unittest docs/m8/test_qualification_cases.py
python scripts/m7-qualify.py fixtures --mode contract
cargo fmt --all -- --check
git diff --check
```

The `FIXTURES` command is the unchanged M7 harness boundary check. It passes
only the frozen M7 fixture oracle and is not evidence that any M8 real lane
has run. M8 real lanes remain blocked until live adapters, independent local
services, exact profiles and owning-row runners exist.
