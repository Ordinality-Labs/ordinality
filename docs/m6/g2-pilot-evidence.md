# G2 pilot evidence: M6-4.2 internal/synthetic walkthrough

**Status: Pending founder G2 decision**
**Date:** 2026-12-18
**Pilot scope:** internal/synthetic only, under [g1-pilot-terms.md](g1-pilot-terms.md)
**Final founder sign-off:** **PENDING FOUNDER APPROVAL** — this document does
not approve G2, external tenant admission, or general release.

## Recommendation

**Recommended direction: CONTINUE, but only for another internal/synthetic
pilot iteration; do not admit external tenant data yet.**

Basis: the decisive G2 experiment — disconnected replay of the frozen export
without the host — worked cleanly. Both real `ord proof verify` replays exited
0 in Linux network-isolated, read-only processes, produced byte-identical JSON,
and wrote zero bytes. That is positive evidence for the exit-path thesis.

The continuation must remain internal/synthetic because the same run exposed
two integration gaps that must not be hidden:

1. the verifiable first colocated proof did not embed a post-export Git
   commit/tree/mapping-record binding; and
2. the durable hosted witness receipt was retained beside the proof in the
   export, but the `ord`-generated proof did not cryptographically embed that
   hosted witness receipt or witness results.

These are pilot findings, not reasons to stop the offline-exit line of
investigation. They are reasons not to interpret the run as production-ready
end-to-end evidence.

## Reproduction

The pilot is implemented as `m6_pilot` in
`crates/pqvcs-server-sim/tests/integration/m6_pilot.rs` and is wired into the
server-sim integration target. It uses a real `ord agent` subprocess in a
disposable colocated Git repository, synthetic hosted reducers, real proof
bytes, real refusal bytes, and real `ord proof verify` subprocesses. No hosted
account, daemon, production witness, external tenant data, or private key is
archived.

Direct reproduction command used for the recorded run:

```text
cargo test -q -p pqvcs-server-sim --test integration m6_pilot_internal_synthetic_walkthrough_records_g2_evidence -- --test-threads=1 --nocapture
exit code: 0
```

The test also writes a redacted machine-readable diagnostic bundle to
`target/m6-pilot-evidence.json`. That file is diagnostic evidence only; it is
not canonical proof input and is not committed.

Required verification results for this worktree:

| Verification command | Exit code |
| --- | ---: |
| `cargo fmt --all -- --check` | 0 |
| `bash scripts/check.sh --worker -p pqvcs-server-sim -E 'test(m6_pilot) &#124; test(m6_journey)'` | 0 |
| `cargo build --locked -p pqvcs-cli && bash scripts/m5-demo-contract.sh --ord target/debug/ord` | 0 |
| `git diff --check` | 0 |

The worker lane passed both targeted tests (`m6_pilot` and `m6_journey`) and
the 31-test M4 binding/retry/durability regression selection. The M5 demand
contract passed in implementation mode with production evidence.

## Exact pilot command outcomes

| Step | Command / action | Exit or outcome |
| --- | --- | --- |
| Initialize disposable repository | `ord init --git` | exit 0 |
| Run synthetic agent wrapper | `ord agent --name m6-pilot -- python agent_action.py <ord> <positive-capture> <negative-capture>` | exit 1, expected because the second child proof-create attempt is refused |
| Accepted in-scope proof | `ord proof create --json` inside the agent run | exit 0 |
| Refused out-of-scope proof attempt | `ord proof create --json --warrant <positive-warrant>` inside the same agent run | exit 1, `ERR_ACW_SCOPE` |
| Verify produced proof | `ord proof verify <proof> --json` from a fresh directory | exit 0 |
| Offline self-contained replay | `unshare --user --map-root-user --net ord proof verify change.ocp --json` | exit 0 |
| Offline object-root replay | `unshare --user --map-root-user --net ord proof verify change.ocp --object-root objects --json` | exit 0 |

The hosted operations are in-process synthetic reducer evaluations, not network
calls: policy publish/sync, enrollment, witness control, archive retention,
review ingestion/workflow, cancellation, export, post-cutoff denial, package
decode, inventory comparison, and read-only offline replay.

## Accepted-change explanation evidence

Observed redacted facts from the recorded run:

- changed path: `demo/allowed.txt`
- proof digest:
  `5804d5a2f8ceceefaed7bcd6ba8427eb46eb9dcd30f21a49a9cb97ab80161447d91624eac9be9856bc0e0fe3c6ee8923`
- policy id:
  `d820a1657d16a0549be374a86dfc82e05fa9028535715ace70df5ce5bca539a048e0346d85244d4bad57a5b0ced3c460`
- policy epoch/version: `0` / `1`
- policy digest and hosted release digest:
  `10f3d20d433b28320fc1b4d7e5937aa6fc66ae5d5d312af789034acff945c2480788953fd57869437bdccc449e80e2fa`
- warrant present: yes; warrant action/path scope bound the synthetic agent
  proposal to `demo/allowed.txt`
- hosted witness receipt: three counted synthetic operators; receipt retained
  as archive object `evidence/hosted-witness-receipt.bin`
- proof witness fields: `witness_required=false`, witness result count `0`
- Git publication reference: `refs/heads/main`
- ordinal head:
  `f355f0659990123e1c482d0e0ebaa055847f03d00e50beeb0c6ff1cae0ee59e1916338e4c058ae544a972f52effc6995`

### Binding caveats found by the pilot

- `after_git_commit`: empty
- `git_tree`: empty
- mapping record digest: 48 zero bytes
- post-export commit binding present: **false**
- mapping-record binding present: **false**

The proof still verified because this first colocated proof carries no complete
Git publication binding. A probe that forced a prior colocated revision made
subsequent proofs fail closed with `ERR_PCC_STALE_PREVIOUS`, confirming that a
partial/nonempty binding is not silently accepted as valid. This is unresolved
implementation/integration friction and is explicitly part of the pilot result.

The witness receipt is real reducer evidence, but it is adjacent evidence in
the export rather than witness evidence embedded in the `ord`-generated proof.
Therefore the run does not establish end-to-end cryptographic binding among
warrant, policy, witness quorum, and proof.

## Refused-path evidence

The same agent run then changed `demo/out-of-scope.txt` and reused the positive
warrant. Real `ord proof create` refused before mutation:

- schema: `pqvcs/proof-refusal/v1`
- accepted: `false`
- code: `ERR_ACW_SCOPE`
- field: `warrant.paths`
- path: `demo/out-of-scope.txt`
- expected scope: `["demo/allowed.txt"]`
- next action: reissue the warrant with the out-of-scope path covered, or
  remove that path from the proposal
- refusal exit code: `1`
- accepted proof path/digest in the refusal: absent
- report sha384:
  `90cd0565cccdd5d4586ccfde493eabc392616fa67f23926c3a30b47b1badd93d2151bfb2830fc85c9a2553582646ebd4`
- queue subject id:
  `8dbe7c915b244148a6ed9c66e350a3ca`
- queue accepted-artifact lookup: `NoAcceptedArtifact`

This confirms report-only handling: the refusal report was inspectable, but it
had no accepted artifact or proof digest.

## Review-handoff evidence

The shared exception queue ingested both the accepted proof and the refusal
report. For the refusal subject:

1. reviewer A claimed it at revision 0 -> revision 1;
2. reviewer A handed it to reviewer B -> revision 2;
3. reviewer A retried with stale revision 1 and was rejected with
   `RevisionConflict { expected_revision: 1, current_revision: 2 }`;
4. reviewer B marked it reviewed with current revision 2 -> revision 3.

The audit trace contains four events in order (`claim`, `handoff`,
`mark-reviewed` conflict, `mark-reviewed` success), with actor aliases,
assignee aliases, operation/result tokens, revisions, and logical service
times. No credentials or private keys are in that audit evidence.

## Cancellation, export, and disconnected replay evidence

The synthetic service cancelled at logical time `20000` ms. Under the G1
internal/synthetic terms, the seven-day post-cancellation export cutoff was
`604820000` ms.

- frozen export creation before cancellation: `host-accepted`
- new export creation after cancellation, including at the cutoff: `host-deny-scope`
- frozen export download exactly at cutoff: `host-inert-retry` with byte-identical export bytes
- export creation at cutoff + 1 ms: `host-deny-scope`
- export download at cutoff + 1 ms: `host-deny-scope`
- decoded export contained `change.ocp` and
  `evidence/hosted-witness-receipt.bin`
- inventory mismatches after materialization: none
- replay directory was made read-only before verification
- self-contained offline verifier exit: `0`
- object-root offline verifier exit: `0`
- network isolation: `linux-unshare-user-net`
- stdout sha384 for both verifier modes:
  `9e3848c3221e154ae272917576b3f6866c6851a7bf7101bff5dc1544d7bcd39a92ca50bba800514186732e5740f7a212`
- offline JSON exactly matched the original real verifier JSON: yes
- zero writes during offline verification: yes

This is the strongest positive G2 evidence: after cancellation and export, the
host was unnecessary for verification in the tested environment.

## Measured pilot metrics

| Metric | Observed value | Interpretation |
| --- | --- | --- |
| Extra local prompts | `0` | Requirement met for the automated pilot path. |
| Time to identify exception | `0.02263 ms` | Automated in-process queue projection lookup after ingestion; not a human reading-time estimate. |
| Setup burden | 5 `ord` invocations for init/proof/refusal/verification plus repository setup and in-process hosted composition | Reproducible, but not productized as a single hosted-pilot command. |
| Hosted account/daemon needed | no | Positive for testability, but not evidence about production operation. |
| Offline replay without host | worked cleanly | Positive evidence for exit-path viability. |
| End-to-end witness binding | not established | Receipt is adjacent evidence, not embedded in proof. |
| End-to-end Git publication binding | not established | First colocated proof lacks post-export commit/tree/mapping binding. |

## Open M6 deferred notes

From the owner's `ord-agent-runs/m6-deferred-notes.md` state record:

- SCRUM-252 (signed policy): independent re-audit passed cleanly.
- SCRUM-253 (witness receipts): three Medium re-audit findings were fixed, but
  the third post-fix read-only re-audit was skipped to proceed to Wave 3.
- SCRUM-254 (proof retention): durability fixes passed, but one Medium bug
  remains open: `prepare_proof_set` does not compare decoded proof repository
  identity against `input.scope.repository.repository_id` before archival
  (the beta/foreign-proof scope-check case).
- SCRUM-255 (export and replay): required checks passed, but an independent
  read-only re-audit was skipped to proceed to Wave 4; exact
  `ERR_PCC_WITNESS_MISMATCH` remains unreachable with locally producible
  proofs.
- SCRUM-256 (shared exception queue): required checks passed, but an
  independent read-only re-audit was skipped to proceed to Wave 4.

These items remain open follow-up/audit context. They were not closed by this
pilot.

## Redaction and custody statement

All repository content and identifiers in this document are synthetic or
test-generated. No external tenant data, private key material, credentials,
customer source, or production witness evidence is included. Digests are
redacted diagnostic references only. The hard gate in
[g1-pilot-terms.md](g1-pilot-terms.md) remains closed: formal external custody,
retention, export-window, service-limit, incident-owner, and permitted-claim
terms must be signed off before any external tenant data is admitted.
