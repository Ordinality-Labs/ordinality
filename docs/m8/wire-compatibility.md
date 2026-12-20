# M8 wire contract: the proposed 1.0 compatibility unit

**Status:** resolved defaults for implementation and review, not frozen bytes.
Daniel approved starting with the [M7 dossier](../m7/m8-wire-dossier.md),
not a new tag or a blanket approval of every design detail. The rules below
select one behavior where the dossier asks a question rather than naming a
default. **Founder-overridable before freeze:** each resolution, particularly
the package ceiling, checkpoint procedure, retention floor, cutover window
and evidence bar. Record any change, rationale, affected readers, new vectors
and requalification against a new candidate. No runtime override.

## 1. Decision register

| ID | Proposed 1.0 rule | Decisive test |
| --- | --- | --- |
| M8-Q1 | Keep strict native-head evidence policy-derived, not universal. Protected v2 requires witnesses; strict implies required. Check every affected strict head independently. | A non-strict authorized proof verifies; clearing either required bit against policy or omitting a required quorum cannot authorize a write. |
| M8-Q2 | Allow at most 64 transitions per verification path from an independently trusted anchor. Re-anchor before advancing past the bound; never discard history. | 64 succeeds when otherwise valid; element 65 fails `ERR_TRANSITION_CHAIN_BOUND` at index 64. A separately authorized checkpoint permits a new bounded path. |
| M8-Q3 | Adopt the two NUL-terminated v2 digest domains and exact exclusions in section 3. Retain other v1 domains. | Match preimage bytes and digests; using v1, zeroing rather than omitting field 14, or hashing Result fails. |
| M8-Q4 | In every protected v2 publication require exactly one canonical `witnessevidence/v1` in bytes field 13 and nonempty canonical reconciliation evidence in bytes field 15. No unprotected v2 writer. | A list, duplicate descriptor, empty reconciliation or a producer verdict in place of replay cannot pass semantic verification. |
| M8-Q5 | Permit either encoding per kind, with the mixed writer defaults and inclusive bounds in section 4. Descriptor always inside the PCC. | Mixed and self-contained closures replay; missing, conflicting, unused, duplicate, oversized and unknown entries do not pass. |
| M8-Q6 | Keep every verification dependency for the full life of each retained proof. Public history travels with the export; no private key retention requirement. | Replay after two rotations, key retirement, shutdown and service purge from an earlier permissible download. |
| M8-Q7 | Freeze `hosted-policy-release/v2`, `rostertransition/v1` and `change-proof/v2` together, with their descriptor, roster, receipt and state dependencies. No independent downgrade negotiation. | A peer missing one required capability cannot activate or write; old reads remain available. |
| M8-Q8 | Mixed live readers only during one bounded, pre-activation shadow window; no grace period after activation. Historical offline v1 readers can remain indefinitely. | A laggard stops activation; a legacy writer loses even across crash, retry and restore. |
| M8-Q9 | Include strict and composite/default as distinct profiles. No in-place profile switch in this unit. | Each verifies under its own pin; wrong profile, reordered or absent component and cross-profile rotation fail. |
| M8-Q10 | Require the complete evidence and explicit digest-bound founder decision in section 7. | A missing, stale, simulated, inconsistent or unreviewed input blocks freeze; a complete packet alone does not approve it. |

## 2. What 1.0 would cover

1. Preserve historical verification as specified by the [kernel formats](../format-spec/README.md),
   [local formats](../m2/format.md), [signing on-ramp](../onramp/format.md),
   [M3 formats](../m3/format.md), [approved M4 table](../m4/approved-wire-table.md),
   [M5 verifier](../m5/verifier-contract.md) and [M6 fixtures](../m6/hosted-fixture-contract.md).
   Inventory readers and writers separately. The label describes compatibility,
   not a change to any existing schema number, capability or signed byte.
2. Adopt the [M7 field table](../m7/candidate-wire-table.json) and
   [transition fragment](../m7/roster-transition-wire-table.json) by digest,
   with the explicit rules here. Cover roster bootstrap v1, hosted witness
   request and receipt v1, policy release v2, transition v1, witness state
   v2, evidence v1 and PCC v2. State is a storage compatibility obligation,
   not a new public trust root. No amendment of M4, private database layout
   guarantee, diagnostic JSON as wire input or activation of disabled tags.
3. Resolve the [kernel draft's open points](../format-spec/README.md#open-points-before-freezing)
   without inventing historical claims. Require independent log-to-key and
   authority pins for new protected use; a legacy certificate alone does not
   name a log. Verify identity position against authenticated log history
   and policy at the cut; inclusion alone does not prove honest selection.
   If the binding cannot be established, withhold the new protected claim.
   Preserve the pinned `fastcdc-2020` writer boundary vectors and document
   reproducible chunk boundaries; readers reconstruct and verify the signed
   manifest, never rechunk to decide validity. Inventory any remaining
   unframed values as internal inputs, not new portable containers.

## 3. Canonical preimages and dispatch

Use the [candidate encodings and field order](../m7/candidate-wire-table.md).
`N` and `U` are big-endian unsigned 32- and 64-bit integers; `B(x)` is
`N(len(x)) || x`; `D` and `K` are `B` of exactly 16 and 48 bytes.
`L` starts with `N(count)`. `tag(x)` is unframed ASCII `pqvcs/` plus x
and exactly one NUL. `H` below is SHA-384, not the repository's variable
hash. Preserve algorithm and width on typed native IDs. No sorting a
malformed input into validity, trailing data, unknown fields or padding.

Read the outer tag once and select exactly one parser. Require matching
Header field 1 (schema text without the terminal NUL), ordered eleven
records, unchanged twelve-section kind-2 capsule, canonical field types
and recomputation of every binding. The v2 PCC calculation is:

```text
field(i, type, value) = U(i) || U(type) || B(value)
record(k, F) = U(k) || B(N(count(F)) || concat(F in increasing field order))
P = record(9, publication fields 1..13 and 15)
publication[14] = H(tag(change-proof/publication-digest/v2) || P)
result[13] = publication[14]
prefix = tag(change-proof/v2) || N(11) || B(record1) || ... || B(record10)
result[6] = H(tag(change-proof/envelope-digest/v2) || prefix)
checksum = H(prefix)
PCC = prefix || B(record11) || B(checksum)
```

Values shown are field contents before field framing. Recompute the reduced
field count and length in `P`; do not include an outer `B(record9)` there.
Use the **complete** publication, including field 14, in `prefix`. Record
10 is Capsule; Result and checksum are outside both prefix hashes. The
checksum is transport integrity, not authorization. Publication fields
1-10 bind actual observations, 11 and 12 are canonical policy-derived
booleans, 13 and 15 are covered even when the descriptor refers outside
the envelope. Never sign the final proof into its own dependencies.

The signed transition payload and release use the exact `SH`, `CTX`,
signature wrapper `S` and field order in the pinned tables:

```text
T = tag(rostertransition/v1) || SH || CTX || D(team) || B(target)
    || D(publicationLog) || B(origin) || K(priorPolicyDigest)
    || U(fromEpoch) || K(fromRoster) || K(previousTransition)
    || U(toEpoch) || K(toRoster) || B(nextRosterBytes)
    || U(lastOldSize) || ID(lastOldRoot) || K(lastOldReceipt)
package = S(T) || B(authorityEvidence) || B(policyCommitEvidence)
transitionID = H(T)
toRoster = H(nextRosterBytes)
lastOldReceipt = H(exact final old receipt bytes)
policyDigest = H(tag(change-proof/policy-digest/v1) || policyBytes)
```

Sign the complete tagged payload including profile, component IDs and
context; never use signature bytes as the transition ID. Verify prior
authority and endorsements, then the successor policy commitment to ID,
roster and cut. `CTX` names the successor policy epoch; roster epoch advances
by checked one, not by comparing unrelated counters. A policy-only release
uses zero transition, activation digest and cut fields, retaining the
existing active roster. Never infer authorization from matching hashes.

## 4. Witness closure and limits

```text
descriptor = tag(witnessevidence/v1) || U(epoch) || K(rosterDigest)
             || K(transitionID) || K(policyDigest) || K(requestDigest)
             || K(receiptDigest) || L(entry)
entry = U(kind) || U(index) || K(contentID) || B(inline)
```

Recompute the canonical request and receipt digests from their original
v1 encodings, not transport metadata. `contentID = H(exact nonempty bytes)`.
Empty inline bytes mean resolve that ID only from the supplied read-only
closure, never a URL, cache or service. Verify supplied bytes before use.
Sort strictly by `(kind,index)` with contiguous zero-based indices per
kind. Reject aliases, cycles, unreferenced entries and conflicting copies.

| Kind | Required coverage when applicable | Mixed writer default |
| --- | --- | --- |
| 1 | One anchor, independently pinned | Inline |
| 2 | Complete authenticated policy chain in order | External |
| 3 | Every intervening transition package, none at genesis | External |
| 4 | Every required canonical roster | External |
| 5 | One exact request | External |
| 6 | One exact receipt | External |
| 7 | Native checkpoints and inclusion evidence | Inline |
| 8 | All required strict items by head | Inline |
| 9 | Every prior receipt link needed for continuity | External |
| 10 | Git mapping and publication evidence for Git claims | Inline |
| 11 | Recorded live-check inputs needed for reconciliation | Inline |

These defaults follow the [vector producer](../m7/wire_vector_generator.py).
No kind is intrinsically storage-bound. A writer may externalize before
construction to fit a limit or inline a complete small proof. Never rewrite
a finished proof on export. Compare each variant against its own original
digest and output, not another encoding's envelope digest.

| Inclusive bound | Value |
| --- | ---: |
| Verification path transitions | 64 |
| Descriptor entries | 1,024 |
| Descriptor bytes and bytes per evidence object, each | 1,048,576 |
| Canonical roster, transition payload and each authority/commit evidence component, bytes each | 262,144 |
| Complete transition package bytes in the 1.0 unit | 262,144 |
| V2 PCC bytes | 16,777,216 |
| Operators per roster | 64 |
| Origin / target / note verifier key / request ID bytes | 1,024 / 4,096 / 512 / 128 |
| Tracked heads / strict heads / gossip items per head | 32 / 32 / 128 |

**Package discrepancy (M8-Q5).** The combined candidate table caps
`signedTransitionPackageBytes` at 262,144. The fragment and
[standalone Rust decoder](../../crates/pqvcs-server-core/src/roster_transition.rs)
allow 1,048,576. Propose the smaller common bound for new 1.0 packages,
including wrappers, before signing or activation. Test 262,144, 262,145,
1,048,576 and 1,048,577 at both layers; preserve historical standalone
decoding under its own contract, never silently admit it to the narrower
unit. Record explicit ratification or a revised ceiling before freeze.

Enforce the smallest applicable nested, caller and service budget before
allocation or iteration. Apply [M5 work and size ceilings](../m5/verifier-contract.md#4-resource-budgets)
to aggregate verification including resolved objects, with checked arithmetic.
Do not multiply the object maximum by the entry maximum as an allowance.
A valid portable proof may exceed the separate 512-object archive intake
limit; refuse that transfer whole without changing the local verdict.

## 5. Trust, retention and migration

- Only epoch zero enters through legacy admission. Resolve the predecessor
  by digest. Require zero previous transition only from genesis and the
  actual prior ID thereafter. Preserve scope, log, origin, operator IDs,
  profile, `q` and `f`. The final old size is inclusive; the first greater
  size needs the successor and append-only continuity. See [rotation](design.md#3-policy-and-witness-continuity).
- Before another step would exceed 64, fence advancement, replay the bounded
  prefix, seal a checkpoint binding authority, scope, policy, roster, last
  transition, cut, quorum and continuity floor. Require independent authority
  verification and explicit local installation of that pin. Compare replay
  from both anchors at the overlap, export both paths and retain the prefix.
  Without a verified checkpoint stop; no reset, truncation or automatic
  trust in a supplied suffix. Test the roster reader's own `Malformed`
  chain location separately from the path-level index.
- Retain public keys, certificates, delegations, revocations, policies,
  rosters, transitions, notes, requests, receipts, links, checkpoints and
  evaluation inputs by digest for every dependent proof. Key loss alone
  is not retroactive revocation. Retire only by authorized cut. Service
  preservation lasts through its disclosed obligations, **not** forever:
  reject incompatible terms before intake, export a complete independent
  copy before expiry, then obey purge. Never retain private signing keys
  for replay.
- `pqvcs-profile-strict-v1` uses one ML-DSA-87 component;
  `pqvcs-profile-default-v1` requires ML-DSA-87 then ECDSA P-384, both
  valid. Preserve [algorithm IDs](../format-spec/03-keys-and-signatures.md)
  exactly. The composite candidate uses `id-MLDSA87-ECDSA-P384-SHA512`.
  Retain historical interim-ID verification, but never relabel an interim
  signature or retry an unsupported RFC context with an empty context.
  Profile selection is not the per-head strict policy bit. To
  migrate, preserve read-only history and establish a separately authorized
  new scope/genesis and fresh pins, with explicit operator and user
  acceptance. Never splice chains, reinterpret signatures, reuse warrants
  or switch an existing target in place.

## 6. Reader/writer and cutover matrix

Run each applicable cell for both profiles, including epochs 0, 1 and 2,
before and after restart. Record the exact writer and reader revisions.
Use an unchanged historical binary, candidate single-version parsers and
the dual dispatcher; do not infer a historical diagnostic from a new parser.

| Writer or input | Reader or target | Required result |
| --- | --- | --- |
| Original v1 | Legacy v1 and dual reader | Replay byte-exact under original policy, same verdict, JSON and exit. |
| Original v1 | V2-only parser | `ERR_PCC_SCHEMA_VERSION` at offset 0; no conversion. |
| Protected v2 | V1-only parser | `ERR_PCC_SCHEMA_VERSION` at offset 0 in the dossier oracle; historical consumer must refuse without writes. |
| Protected v2 | V2 and dual readers | Exact re-encoding; accept only after full evidence and policy replay. |
| Successor release, transition or state | Legacy or partial-capability peer | No activation or mutation; no implicit epoch-zero pin. |
| Valid transition package | Rust and independent reader | Same signed payload, ID, digest, cut, epoch and authority decision. |
| Historical interim composite / candidate RFC composite | Default and interim builds | Preserve interim replay. A build lacking the required context refuses the RFC ID; no fallback or false capability advertisement. |
| Unknown, mixed tag/header, stripped flags, profile swap or future version | Any supported dispatcher | Refuse at first failing binding, never retry another schema. |
| V1 writer or queued stale generation | Activated target | Storage fence refuses even a well-formed new request. Exact completed retry is read-only under current access. |
| New writer with old data | Before activation | Shadow reads only for the new unit; unchanged authorized old path continues. |
| Restored older binary or snapshot | After activation | Quarantine, retain floors, recover forward; never roll back acknowledged state. |

For M8-Q8 pin start and deadline before shadowing (one 30-minute window
in qualification). Inventory all active readers, writers, workers, recovery
images and operators. Upgrade readers first, verify backup and restore
capabilities, shadow without writes and compare to controls. If readiness
is incomplete by the deadline, abort the attempt, keep the previous floor
and require a new reviewed window. Do not extend by retry.

Drain or reconcile pending intents under a target fence. In one durable
compare-and-swap commit the authorized unit, minimum writer version,
generation, policy/roster pointers and cut. Fence legacy writers in that
commit, before the first new publication. Before commit, compatible binary
rollback may retain data and fences. **At or after commit**, even if the
reply was lost or no new proof exists, only forward recovery is permitted.
Resolve an uncertain commit by authoritative reread. Never downgrade because
a peer times out. Existing successor history already imposes this floor.

## 7. Freeze evidence and change control

Pin the [dossier JSON](../m7/m8-wire-dossier.json), [wire manifest](../m7/wire-vectors/manifest.json),
[transition manifest](../m7/roster-transition-vectors/manifest.json) and
all legacy pins from the dossier by SHA-384. Preserve the original 76
objects, 47 wire cases and 28 transition cases. Check bytes, lengths,
digests, transition IDs, re-encoding, outcome, field and byte offset or
path index as applicable. Do not merge distinct error vocabularies.

Keep M7 `decode-reencode-byte-exact` cases as codec controls: a legacy
template can carry an empty field 15. Add separate fully signed positive
journeys with real reconciliation and negative empty-field controls.
Require independent parsing and preimage construction, not a second wrapper
around the Rust decoder. Disclose shared signature primitives. Include
golden and mutated checks for every matrix row, threshold and digest domain.

The immutable review packet must bind the supported inventory, byte tables,
corpora, matrix results, upgrade and recovery transcripts, code and build
digests, all acceptance evidence, native and security checks, independent
audits and dispositions. Follow the [completion rules](tasks.md#5-completion-criteria).
Only a separate dated founder decision naming that digest and scope can
mark the unit frozen. Thereafter incompatible change requires a distinct
version, explicit migration and compatibility review, never reinterpretation
of accepted bytes. Freeze does not publish software or authorize a tenant.
