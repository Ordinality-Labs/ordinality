# M7 service fixture and qualification harness contract

**Status:** Wave 0 frozen fixture oracle for task M7-0.4

**Case manifest schema:** `pqvcs/m7-qualification-cases/v1`

**Evidence schema:** `pqvcs/m7-qualification-evidence/v1`

**Scope:** synthetic service qualification in disposable, authorized environments.
This is not external G1 approval, G2 pilot disposition, G3 rollout authority,
production infrastructure selection, customer terms, a service-level promise,
or a 1.0 wire freeze.

M7-0.4 freezes the common service fixture dimensions and the fail-closed
qualification harness used by later M7 rows. It implements the `FIXTURES`
verification lane:

```sh
python scripts/m7-qualify.py fixtures --mode contract
```

The lane is passing only when the frozen manifest, common evidence schema,
profile validator, oracle cases, and output redaction checks all pass. The
`M7Q-FIX-*` cases qualify **this fixture freeze only**. They are harness
contract evidence and are not evidence for later hosted-service features;
they never qualify a hosted store, network transport, witness operator,
lifecycle worker, recovery implementation, incident control, or
external-admission decision. In short, M7Q-FIX cases qualify only this fixture freeze.

## 1. Artifact set

| Artifact | Required role |
| --- | --- |
| `scripts/m7-qualify.py` | Stdlib-only runner and validator for every registered M7 qualification suite/mode. |
| `docs/m7/qualification-case-manifest.json` | Frozen machine-readable service fixtures, limits, workload, backend identities, fault points, suite registry, and M7-0.4 oracle cases. |
| `docs/m7/qualification-evidence-schema.json` | JSON Schema 2020-12 envelope shared by contract, real, and evidence-review runs. |
| `docs/m7/service-fixture-contract.md` | This human-readable normative contract. |
| `docs/m7/test_m7_qualify.py` | Unit and executable contract tests for the manifest, schema, validator, negatives, and CLI. |

The manifest is diagnostic configuration, not canonical proof input and not a
signed trust root. Generated implementations must still generate per-run keys
and identifiers; no private keys, bearer tokens, cookies, raw credentials,
customer data, or host-specific secrets are committed in these artifacts.

## 2. Frozen topology and admission boundary

The fixture set is `M7-SERVICE-FIXTURE-0001`, revision 1. External admission
remains `closed-pending-g1-g2-g3`. A passing engineering fixture never admits
an external payload and never supplies tenant consent.

Exactly two synthetic tenants exist:

| Tenant | Clients | Administrator | Purpose |
| --- | --- | --- | --- |
| `TEAM-ALPHA` | `CLIENT-A1` on Linux and `CLIENT-A2` on Windows | `ADMIN-A` | Primary isolated tenant. |
| `TEAM-BETA` | `CLIENT-B1` on Linux and `CLIENT-B2` on Windows | `ADMIN-B` | Second isolated tenant with intentionally colliding human-readable labels. |

`REPO-ALPHA` and `REPO-BETA` both use collision label `shared-fixture-label`,
but their generated repository IDs, authority journals, target logs, targets,
 principals, keys, and scoped state must differ. Repository identity is pinned
as a generated 16-byte ID, SHA-384 hash identity, and signature profile
`pqvcs-profile-strict-v1`.

Roles are separable. A scoped administrator may change scoped retention
settings, revoke scoped grants, and read scoped audit metadata, but is not by
that office a policy signer, device signer, agent, publisher, writer,
reviewer, exporter, witness operator, backup reader, or restore approver.
Publisher, enrolled reader, witness submitter, evidence writer, reviewer,
exporter, auditor, witness operator, backup custodian, and restore owner are
separately pinned in the manifest. Cross-team use of any role is
`host-deny-scope` even when labels collide.

The alpha witness fixture names exactly four sorted operator aliases,
`WIT-A-01` through `WIT-A-04`, bound respectively to `WITNESS-OP-01` through
`WITNESS-OP-04`. Each operator alias represents a generated 16-byte operator
ID with two note verifier keys, one strict verifier key, and one monitor
verifier key. The quorum shape is exactly `n = 4`, `q = 3`, `f = 1`, so any
two well-formed quorums intersect in at least two distinct operators.
`POL-A-001` pins epoch-zero `ROSTER-A-000`; `POL-A-002` pins epoch-one
`ROSTER-A-001` with exactly one replacement `WIT-A-04` note key. `HF-WIT-07`
is mandatory. A second authorized replacement must be demonstrated by the
owning witness lane using exact vector-corpus bytes. `POL-A-003` is a new
epoch, never a rollback, and cannot reactivate an epoch-zero pointer, retired
key, or old roster pin. Retries, replicas, and replacement keys never count
as additional operators; the epoch-zero proof remains replayable after both
transitions. This manifest records the digest rule and fixture aliases, not
invented roster bytes or digests.

## 3. Controlled clocks and revocations

The clock table uses scalar logical milliseconds, never ambient wall-clock
service time. `SVC-T0` is `1,800,000,000,000`; all relative clock aliases
must equal their pinned base plus offset exactly. The table includes the
policy/witness/review sequence, the workload midpoint and end, cancellation,
the inclusive export cutoff, retention expiry, and deletion job.

The internal fixture terms remain the design-approved synthetic values:
14 logical days of retention, 7 days of post-cancellation export
availability, and 1 hour of deletion lag. Deadline equality is allowed when
otherwise authorized; deadline plus one millisecond is the first denial.
`MAIN-A`, `OPS-A`, `CXL-A`, and `RET-A` are independent lanes, so
cancellation cannot make the retention rows unreachable.

The frozen revocation matrix covers at least:

| Revocation | Required rechecks | Invariant |
| --- | --- | --- |
| `REV-A2-EXPORTER` | queued retry, download, resumed chunk | No partial alpha export or existence metadata after revocation. |
| `REV-B2-EXPORTER` | queued retry, download, resumed chunk | Beta revocation is independent and equally enforced. |
| `REV-WIT-A-04-NOTE-KEY` | epoch-one components, epoch-two replacement, historical epoch-zero replay | A retired key is never counted again, counted as another operator, or restored by rollback. |
| `REV-B1-READER` | active policy read, witness status poll, retained evidence read | Pages, queued jobs, retries, chunks, and downloads recheck the grant. |

## 4. Capacity edges and finite budgets

The manifest pins every exact boundary and its `limit + 1` counterpart.
Exact-at-limit input remains legal unless another predicate refuses it. One
item over the limit is rejected before length-guided allocation, staging,
inventory freeze, partial mutation, or partial success. The smaller of
caller, approved terms, fixture, and hard ceilings wins.

Frozen values include:

- 1 MiB transport frames;
- 16 MiB and 512 dependency objects per archive intake;
- 32 proofs, 64 MiB, 2,048 objects, and 4,096 entries per export/inventory;
- 50 rows per page;
- 128-byte request IDs;
- 256 review events per subject;
- 8 outstanding witness requests per repository target;
- 4 archive and 2 export outstanding jobs per team/repository; and
- the inherited 256 MiB / 65,536 framed-item hard proof ceilings.

Connection, idle, operation, retry, queue, archive, export, witness and
backup budgets must be finite. This fixture uses 5 second connection, 15
second idle, 30 second operation, and two bounded retries at 100/200 ms as
qualification-only values. They are not production SLAs or customer terms.

## 5. Workload and backend identity

The frozen workload uses two tenants with two clients each for exactly 30
minutes and at least 1,000 eligible operations. The planned operation mix is
1,000 operations across enrollment, policy, witness, archive, review, export,
download, lifecycle, and audit families. Deliberate fault windows and
expected negative cases are reported separately from the availability
denominator. Measurements sample every 15 seconds, report p50/p95/p99 by
phase and overall, warn at 80% of approved capacity, alert after two missing
samples, and clear only after two healthy windows plus owner review for
integrity events. Empty windows are unknown, never healthy.

The fixed `m7q-small-fixed` hardware class is part of the workload pin:
hosted service 4 vCPU/8,192 MiB, PostgreSQL 2 vCPU/4,096 MiB plus 20 GiB
storage, and each witness operator 1 vCPU/1,024 MiB. These are qualification
ceilings for comparability, not production sizing guidance.

The backend identity set is fixed logically as:

| Logical identity | Required boundary |
| --- | --- |
| `SVC-HOSTED-01` | Independent hosted-service operating-system process running the production adapter. |
| `STORE-PG-01` | separately operated PostgreSQL service over TLS 1.3; no local directory, embedded database, driver mock, or process-local map qualifies. |
| `BACKUP-CUSTODY-01` | Separate encrypted custody and failure domain. |
| `WITNESS-OP-01` through `WITNESS-OP-04` | Four independent witness operator processes and key-custody domains. |
| `TELEMETRY-01` | Separate observability sink; optional telemetry loss never changes proof or authorization verdicts. |

Concrete endpoints, service versions, certificate/key identity digests, and
credential references are supplied by the operator profile, then repeated by
digest in evidence. Version strings and digests must be exact; a successful
connection banner alone is not identity evidence.

## 6. Fault points

The manifest freezes network partition, before-commit failure,
after-commit/lost-response uncertainty, service crashes on both sides of
compare-and-publish, stale writers, restart during resynchronization,
mandatory-audit loss, optional telemetry loss, unknown/regressing service
time, witness lag, backup journal gaps, and capacity saturation. Every fault
has both an expected behavior and a prohibited behavior. In particular:

- before-commit failure is `host-unavailable` with zero durable mutation;
- after-commit lost response is `host-indeterminate` until authoritative
  reconciliation, and an exact retry is `host-inert-retry`;
- conflicting bytes for the same request or subject are `host-conflict`;
- stale writers never complete or delete another generation;
- mandatory audit durability loss blocks mutation;
- missing observability samples are unknown rather than healthy; and
- no fault permits a second publication, archive item, warrant use,
  cancellation, or review transition.

The M6 hosted outcome vocabulary is preserved exactly: `host-accepted`,
`host-inert-retry`, `host-conflict`, `host-deny-scope`, `host-incomplete`,
`host-indeterminate`, `host-unavailable`, and `host-retention-expired`.
Oracle tokens such as `oracle-passed` are harness-only and are never service
outcomes.

## 7. Operator test profile validation

`real` mode requires `--profile` or `ORD_M7_TEST_PROFILE`. The profile is
operator-supplied nonsecret JSON with schema `pqvcs/m7-test-profile/v1` and
must contain endpoint pins, fixture IDs, repository-relative runner paths,
and scoped credential **references**, never raw keys.

A profile is disposable only when all of the following hold:

1. `environment` is exactly `m7-disposable-qualification`;
2. `production` is exactly false;
3. `externalRoute` is exactly `none`;
4. `destructionAuthorized` is true and `authorizationRef` is present;
5. hosted service, PostgreSQL, backup custody, telemetry, and exactly the four
   frozen witness operator endpoints are present;
6. endpoints use their pinned schemes (`https` or `postgresql`), explicit
   ports, no userinfo, no query, no fragment, and no operation path on HTTPS
   endpoint pins;
7. endpoint hosts are loopback, RFC1918/unique-local/unscoped link-local
   addresses, localhost, or synthetic/internal names such as `.test`, `.invalid`,
   `.local`, `.internal`, `.lan`, `.home.arpa`, or a single-label `m7q-*`
   hostname (never a public `m7q-*` DNS domain); and
8. every endpoint carries a pinned SHA-384 identity digest and a scoped
   `secretref://m7q/...` credential reference.

The validator rejects production targets with `ERR_M7_PRODUCTION_TARGET`,
missing required services with `ERR_M7_MISSING_SERVICE`, non-disposable
endpoints with `ERR_M7_ENDPOINT_NOT_DISPOSABLE`, malformed profiles with
`ERR_M7_PROFILE`, and embedded or raw secret material with
`ERR_M7_SECRET_IN_OUTPUT`. Documentation/test-net public-looking addresses are not accepted as private
infrastructure merely because a parser classifies them non-globally. Endpoint
logical IDs, identity digests, endpoints, and scoped credential references
must be distinct across independent services; witness endpoints must map
exactly to `WITNESS-OP-01` through `WITNESS-OP-04`.

## 8. Common run evidence and redaction

`docs/m7/qualification-evidence-schema.json` is the common envelope for all
future lanes. It pins the exact source revision, dirty flag, input and
configuration digests, optional binary digests, fixture manifest digest,
tenants, clients, execution facts, case outcomes, assertions, state digests,
durable effect counts, evidence references, per-status summary counts
(including blocked cases), and redaction scanner output. Endpoint pins carry
service, logical backend identity, identity digest, and disposable host
class. The evidence task must be the registered owner of its suite, and in
evidence mode the evidence case set, frozen expected outcomes, and assertion
ID sequences must exactly match the immutable candidate case manifest.

A zero-case run is invalid: `ERR_M7_ZERO_CASES`. Every case must have at
least one evaluated assertion. Passing qualification evidence contains only
passing cases whose actual outcome equals the frozen expected outcome and
whose unexpected count is zero.

Real mode must prove real execution. `adapterKind` must be
`production-adapter`, independent processes and actual network events must be
true/present, at least one independent service instance must be evidenced,
and authoritative rereads must use fresh connections. `simulator`, `mock`,
`in-process`, simulated service instances, missing network evidence, and
missing authoritative rereads are rejected with
`ERR_M7_SIMULATED_REAL_MODE`. Real evidence is also bound to the disposable
environment and endpoint identity digests.

Every output object, profile, and evidence document is scanned before use or
printing. Secret-shaped keys, private-key blocks, bearer material, raw
password/token/API-key assignments, embedded endpoint credentials, and common
token formats fail with `ERR_M7_SECRET_IN_OUTPUT`. Scoped credential
references and digest fields are allowed only because they do not carry the
secret value.

## 9. Suite runner behavior

The runner registry exactly matches `docs/m7/tasks.md`:

- `fixtures`, `terms`, and `signals` are contract lanes;
- `store`, `network`, `policy`, `review`, `lifecycle`, `witness`, `backup`,
  `incident`, `protected`, `exit`, `restore`, `rollout`, and `native` are
  real lanes; and
- `audit-m6`, `audit-m7`, `dossier`, and `decision` are evidence lanes.

The runner's stdout is a small `pqvcs/m7-qualification-result/v1` execution
receipt containing the suite, mode, selected cases, assertion count, manifest
and schema digests, profile/evidence summaries when applicable, and the
explicit oracle boundary. It is a receipt for the harness invocation, not a
substitute for the common run-evidence object required from real or reviewed
service executions.

A suite invoked in the wrong mode fails with `ERR_M7_MODE`. A suite with no
registered cases fails with `ERR_M7_ZERO_CASES`; a harness self-test or an
empty selection can never pass a feature. Contract cases use status
`frozen-contract-oracle`, real cases `frozen-real-case`, and evidence records
`frozen-evidence-record`; the runner never mistakes one kind for another.
Missing real-mode prerequisites,
including the operator profile or an owning-row production-adapter runner,
fail closed with `ERR_M7_PREREQUISITE`. The harness never provisions
infrastructure and never falls back to simulation.

M7-0.4 registers the eight `M7Q-FIX-*` contract-oracle cases. M7-3.5
additionally binds lane-specific native real cases to
`scripts/m7-native-rehearsal.py`: `M7Q-NATIVE-LINUX-001` through
`M7Q-NATIVE-LINUX-004` for the `linux-unshare-user-net` lane and
`M7Q-NATIVE-WINDOWS-001` through `M7Q-NATIVE-WINDOWS-005` for the Windows
AppContainer lane. The harness refuses to relabel evidence across lanes or
platforms. Later owning rows must add their own cases, executable bindings,
exact expected assertions, and evidence without weakening the frozen
topology, limits, profile validation, outcome vocabulary, redaction scanner,
or real-mode boundary. Changing this manifest invalidates affected
qualification evidence.

## 10. Acceptance mapping

| Acceptance criterion | M7-0.4 contribution |
| --- | --- |
| AC-01 | External admission remains closed; production/non-disposable profiles are refused; no approval or external payload is generated. |
| AC-03 | Two isolated tenants with two clients each, role separation, colliding labels, endpoint identity, and revocation pins are frozen. |
| AC-04 | Exact/one-over capacity edges, finite budgets, durability fault points, retry/conflict expectations, and authoritative-reread evidence requirements are frozen. |
| AC-11 | Workload denominator, measurement windows, backend/telemetry identity, alert behavior, redaction, and secret scanning are frozen. |

AC-01, AC-03, AC-04, and AC-11 are not complete in M7-0.4. This task supplies
their shared fixture and harness prerequisites only; later implementation and
real/evidence lanes must produce the service evidence.

## 11. Verification

Required for this row:

```sh
python scripts/m7-qualify.py fixtures --mode contract
python -m unittest docs/m7/test_m7_qualify.py
git diff --check
git diff --cached --check
git status --short
```

The exact `FIXTURES` command must exit 0 and report eight cases with a
nonzero assertion count. The unit suite must pass positive and negative
validation for production targets, missing services, simulated real-mode
results, zero cases, and secrets in output.
