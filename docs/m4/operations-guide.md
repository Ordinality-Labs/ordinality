# M4 operations guide

Schema: `m4-operations-guide/v1`
Evidence schema: `m4-operations-guide-execution/v1`
Evidence lanes: AT-C21 and AT-13
Requirements: 2.6 and 14.3

This guide is the qualified operator procedure for four independent M4 server
walkthroughs: read-only restore, witness outage, bounded retry, and archive
handling. It does **not** introduce a new operations daemon, command, script,
or automation layer. Restore and export remain owned by the existing
operations-automation control plane; witness recovery remains owned by witness
and intake reconciliation; archive bytes remain owned by offline bundle I/O;
warm artifact semantics remain owned by the warm artifact verifier.

The current server implementation exposes these operations as sans-I/O control
planes plus explicit storage/time/floor seams. A deployment adapter supplies
real storage, clocks, network witnesses and floor witnesses. Operators must
therefore execute the procedures through the deployment's existing adapter
bindings; they must not bypass those bindings with direct object edits or an
ad-hoc script.

## Non-negotiable invariants

1. **Quiesced qualification window.** No unrelated writer may advance the
   floor or mutate the target account while a qualification walkthrough runs.
   In this window the certain floor observed before the walkthrough must equal
   the certain floor independently observed afterwards, byte for byte:
   `floor_fence`, pinned HWM, quorum operator count and intersection operator
   count. Exact equality is the floor-preservation evidence.
2. **Read-only preflight.** Restore/export preflight receives a read-only
   storage facade. Any attempted create, publish or sync is refused with
   `ERR_STORAGE_PERMISSION_DENIED` and must not reach live storage.
3. **Scratch isolation.** Dry runs receive scratch storage only. A dry run
   must materialize the exact plan in scratch and cause zero live-storage
   create/publish/sync mutations.
4. **Exact plan binding.** Live execution happens only after the preflight
   and scratch dry run report the same object count, receipt/byte count and
   plan/manifest/bundle digest.
5. **Fail-closed uncertainty.** Uncertain floor evidence, plan mismatch,
   malformed archive bytes, stale witness clocks, or incomplete witness
   evidence are terminal refusals. They are never affirmative partial success.
6. **Finite retry.** Only `OperationsProbeError::Unreachable` is retried.
   The canonical qualification policy is `max_attempts=3`, `base_ms=50`,
   `cap_ms=100`; exact waits are `[50, 100]`. Exhaustion returns
   `ERR_OPERATIONS_QUORUM_UNREACHABLE` and performs zero live and scratch
   mutations.
7. **No deletion or rollback repair.** An operator must not delete witness
   state, rewrite a floor pin, overwrite a backup head, splice archive bytes,
   or retry an irreversible write outside the owner control plane.

## 1. Read-only restore walkthrough

Purpose: prove that the operator can restore the controlled closure-backup
fixture without preflight or dry-run writes to live storage.

Procedure:

1. Establish a quiesced qualification window and record the certain floor
   before the operation.
2. Start restore through the existing operations-automation restore seam.
   Use the canonical controlled closure-backup fixture: exactly **2 objects**
   and **1 receipt**.
3. During preflight, verify that the live storage lane is read-only. An
   attempted mutation must return `ERR_STORAGE_PERMISSION_DENIED`; otherwise
   abort the walkthrough as adapter misconfiguration.
4. Require the preflight to validate the manifest, close tombstones, complete
   closure, bind the pinned HWM, and report exactly 2 objects and 1 receipt.
5. Require the scratch dry run to materialize the same exact plan digest and
   the same counts. Confirm that scratch mutation counts increase and live
   mutation counts remain unchanged through this stage.
6. Require floor probe success on the first attempt for this walkthrough
   (`attempts=1`, no retry waits). Retry behavior is separately qualified in
   section 3.
7. Only after exact dry-run agreement, execute the live restore. Confirm that
   the live restore head exists, scratch still contains its independent copy,
   and live mutation counts increase only at execution.
8. Independently record the certain floor after execution. It must exactly
   equal the before value.

Qualified fact shape: `read-only-restore`. Important exact facts are
`attempts=1`, empty `delaysMs`, zero preflight/dry-run live mutations,
nonzero scratch dry-run mutations, nonzero execution live mutations,
`objectCount=2`, `receiptCount=1`, exact plan digest match, materialization in
scratch and live storage, and `floorPreserved`.

Refusal handling:

- Any preflight write reaching live storage: stop; adapter/storage failure.
- Any digest, count or pinned-HWM mismatch: stop; do not execute live restore.
- Uncertain floor evidence: stop; the operation is not retryable merely
  because the evidence is uncertain.
- A failed execution may be retried only as the same exact operation through
  the owner control plane. Never hand-edit backup heads or bundle objects.

## 2. Witness outage walkthrough

Purpose: prove that retained witness history remains verifiable while new
protected writes fail closed when independent witness freshness evidence is
stale.

Canonical setup:

- roster operators: four operators in the roster;
- witness quorum `q=3`, fault bound `f=1`, required intersection `f+1=2`;
- controlled fixture establishes exactly three distinct operators;
- measured witness/check intersection while fresh is exactly 3;
- pair-clock maximum age is 100 ms and check-clock maximum age is 50 ms.

Procedure:

1. Establish independent witness gossip for the controlled head from three
   distinct operators. Do not reuse one operator's evidence as another's.
2. Record the pair-clock observation and monitor-check quorum independently.
   They are separate clocks; neither may substitute for the other.
3. Record an intake-ticket obligation and its exact coverage. Verify that a
   fully reconciled protected-write evaluation at fresh time
   `[1010, 1020]` is allowed.
4. Enter the controlled outage window. Do not inject new witness gossip or
   fresh pair/check observations.
5. Evaluate a protected write at `[1201, 1220]`. It must be refused and the
   refusal set must include both:
   - `PairClockStale`
   - `CheckClockStale`
6. In the same outage window, verify the exact retained historical head. This
   verification must succeed: historical evidence is retained even though new
   protected writes are closed.
7. Hash the durable reconciliation state before and after evaluation with
   SHA-384. The digests must be equal and evaluation mutation counts must be
   zero.
8. Do not delete or reconstruct reconciliation state to make the outage look
   successful. Recovery means waiting for fresh independent evidence and then
   recording it through the normal observer methods.

Qualified fact shape: `witness-outage`. The positive control is a write
allowed before outage; the negative control is refusal during outage while
historical verification remains true and durable state is unchanged.

## 3. Bounded retry walkthrough

Purpose: prove both useful transient recovery and finite terminal failure.
These are two independent runs; do not reuse one run as evidence for both.

Canonical policy:

```text
max_attempts = 3
base_ms      = 50
cap_ms       = 100
retryable    = OperationsProbeError::Unreachable only
```

### 3a. Transient success

1. Configure the floor probe to return `Unreachable`, `Unreachable`, then a
   certain floor.
2. Execute a canonical archive export through the operations-automation seam.
3. Require exactly 3 attempts and exactly two waits: `[50, 100]` milliseconds.
   The second delay is capped at 100 even though uncapped doubling would be
   larger for a longer sequence.
4. Require the output digest to exact-match the preflight bundle digest.
5. Record the before/after certain floor and require exact preservation.

### 3b. Terminal outage

1. In a fresh storage fixture, configure the floor probe to return
   `Unreachable` for every attempt.
2. Execute the same operation.
3. Require exactly 3 attempts, exact waits `[50, 100]`, and terminal error
   `ERR_OPERATIONS_QUORUM_UNREACHABLE`.
4. Require zero live mutations and zero scratch mutations. Because floor
   recovery occurs before scratch execution, no partial archive may exist.
5. Do not convert this terminal error into success by retrying forever. The
   operator may start a new, separately authorized operation after the floor
   outage is repaired.

Qualified fact shape: `bounded-retry`. Both the success and exhaustion rows
are required. A missing terminal error, a changed delay sequence, or any
mutation in the exhaustion run is incompleteness.

## 4. Archive walkthrough

Purpose: prove that archive bytes are complete local evidence, independently
reread, semantically verified as warm artifact evidence, and exact about the
first malformed byte.

The canonical archive is a kind-2 offline proof capsule containing the
controlled warm artifact fixture. It uses the default profile, exactly 12
sections, and one section-6 artifact preimage item. No network fetch is part
of archive verification.

Procedure:

1. Assemble the archive input from the existing warm artifact evidence:
   canonical manifest bytes plus exactly twelve ascending sections. Section 6
   carries the artifact preimage item; unused sections are empty.
2. Stream-encode the capsule with the existing offline bundle encoder. Record
   byte length, manifest hash and transport bundle digest.
3. Independently reread the complete encoded bytes with the strict offline
   capsule reader. Require:
   - exactly 12 framed sections;
   - exactly one section-6 item;
   - reread manifest hash equal to the encode-time hash;
   - reread transport digest equal to the encode-time digest;
   - no trailing bytes and no missing strict-profile evidence for the
     requested profile.
4. Verify the warm artifact evidence through the existing artifact-warm
   verifier. Require complete evidence, no missing dependencies, an exposed
   successor checkpoint, and an artifact digest exactly equal to the fixture.
5. Negative semantic control: substitute a different artifact digest. The
   verifier must refuse with:
   - code `ERR_WARM_ARTIFACT_INVALID_EVIDENCE`
   - field `artifactObject`
6. Negative byte control: flip the first archive tag byte and independently
   reread. The first refusal must be exact:
   - code `ERR_WIRE_UNKNOWN_RECORD`
   - field `tag`
   - byte position `0`
7. Require controlled floor preservation around the archive export operation.

Qualified fact shape: `archive-walkthrough`. The digest equality fields are
not decorative: they bind the streamed bytes to an independent reread. The
mutant fields bind intended corruption to exact machine-readable refusal
evidence.

## Operator evidence record

A qualification runner records one row for each canonical case:

| case | required independent execution evidence |
| --- | --- |
| `read-only-restore` | real closure-backup preflight/dry-run/execute, storage mutation counts, exact plan digest, floor before/after |
| `witness-outage` | real reconciliation observers and evaluator, quorum/intersection facts, exact refusal reasons, historical verification, durable-state digest |
| `bounded-retry` | transient success and terminal exhaustion as independent runs, exact attempts/waits/error, zero mutations on exhaustion |
| `archive-walkthrough` | encoded and independently reread kind-2 bytes, warm artifact verifier outcome, exact semantic and malformed-byte mutants |

The runner emits execution schema `m4-operations-guide-execution/v1` and the
closed comparator either accepts all four cases or returns
`ERR_OPERATIONS_GUIDE_QUALIFICATION_INCOMPLETE` classified by missing,
duplicate, mismatched, or invalid facts. Missing evidence is never success.

## Linux and Windows portability

The qualification logic is platform-independent Rust: deterministic in-memory
storage supplies the storage seam, explicit intervals supply time, and retry
waits are recorded through a test sleeper rather than wall-clock sleeps. Paths
in examples are logical `StoragePath` values, not host paths. Line endings,
path separators, file permissions and case-insensitive filesystem behavior are
outside the qualified evidence format.

On Linux run the repository validation with `scripts/check.sh`; on Windows use
`pwsh scripts/check.ps1` as documented in `AGENTS.md`. The integration test
binary is the same on both platforms. A local Linux pass does not by itself
claim Windows execution; Windows CI or an actual Windows run is required for
platform-specific confirmation.

## What operators must not do

- Do not install a new operations script as part of this guide.
- Do not edit or delete floor, backup, witness or archive objects directly.
- Do not treat uncertain evidence as a successful negative answer.
- Do not retry non-`Unreachable` probe failures.
- Do not continue after a plan/digest mismatch.
- Do not infer Windows or Linux behavior from the other platform; run the same
  portable qualification test in the target environment.
