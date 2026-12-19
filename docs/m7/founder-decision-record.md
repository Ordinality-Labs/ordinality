# M7 founder decision record — engineering readiness and separate release gates

**Status:** internal redacted founder-review record. This document records
engineering evidence and open decisions; it is not a founder approval, tenant
action, external admission, public release or format freeze.
**Candidate implementation merge:** `62ab439af3f376fdf954e4cf4a105336a2997fed`
**M8 dossier:** `docs/m7/m8-wire-dossier.md` / `.json`
**Dossier evidence digest:** `sha384:132d945aa98f7981d0bbe26cea2c28a1cf2328e9f1c9465ae83ba2978bf67c493c3d8a2c50710fe54f7f8637f4f5c635`
**Machine evidence index:** `docs/m7/decision-evidence-index.json`

## 1. Acceptance criteria AC-01 through AC-14

`PASS` below means the stated synthetic/internal engineering evidence exists;
it never means production qualification. `BLOCKED-EXTERNAL` means a real
platform/service/profile/custody dependency remains open.
`PENDING-FOUNDER` means Daniel's human decision/review is required.

| AC | Status | Scope | Evidence | Boundary |
| --- | --- | --- | --- | --- |
| AC-01 | **PASS** | synthetic/internal engineering boundary | external admission decision matrix, pending-G2 denial, signer/scope/expiry/revocation negatives, incident release gate | PASS means default-deny boundary evidence only; it is not external approval. |
| AC-02 | **BLOCKED-EXTERNAL** | native platform | native Linux lane passed on Linux; native Windows host lane passed at 3b58dea but final post-merge Windows confirmation is pending | Linux evidence never substitutes for Windows. |
| AC-03 | **BLOCKED-EXTERNAL** | production service | wrong identity/replay/scope negatives exist, but no TLS 1.3 production encrypted endpoint/real two-team service qualification exists | M7A-F-01/F-02 remain open. |
| AC-04 | **BLOCKED-EXTERNAL** | production durability | local CAS/fence/retry tests exist, but no live PostgreSQL two-writer/crash/capacity qualification exists | M7A-F-04 remains open. |
| AC-05 | **PASS** | synthetic/local control-plane | policy convergence, stale ACW, review restart, handoff, revision conflict and replacement-head tests pass | not production distribution evidence. |
| AC-06 | **PASS** | synthetic/local roster-witness | epoch 0→1→2 transition, strict/intersection/stale/mixed/crash negatives and vector agreement pass | real independent operator network evidence remains absent. |
| AC-07 | **PASS** | synthetic/local protected CLI | first/subsequent Git rereads, protected journey, missing evidence exit 2, ERR_PCC_WITNESS_MISMATCH exit 1 and stale previous refusal | strong local protected proof evidence. |
| AC-08 | **PASS** | M8 compatibility evidence | independent reader agreement, golden replay, exact refused offsets, legacy unchanged bytes, bounded chain/downgrade tests and this dossier | candidate only; no freeze. |
| AC-09 | **BLOCKED-EXTERNAL** | production custody/terms enforcement | terms/custody/exit reducer boundaries pass synthetically, but production service intake enforcement and real custody separation are absent | external admission remains closed. |
| AC-10 | **BLOCKED-EXTERNAL** | both-platform exit | Linux offline replay passes; Windows final clean isolated post-merge evidence is pending | no cross-platform substitution. |
| AC-11 | **PASS** | synthetic/contract observability | operations reducer, denominators, alerts, telemetry-loss behavior and secret-redaction contract tests pass | not deployed production observability evidence. |
| AC-12 | **BLOCKED-EXTERNAL** | production recovery | sealed backup/recovery unit evidence exists, but no timed real independent-custody restore qualification exists | M7A-F-04 remains open. |
| AC-13 | **PASS** | synthetic incident/rollout drill | severity routing, halt, write freeze, dual approval, canary abort, forward-only recovery and exit drill evidence passes | no real notification or external rollout. |
| AC-14 | **PENDING-FOUNDER** | final review and platform completion | audit ledgers, final evidence index and dossier are assembled; Daniel’s human founder review and final Windows confirmation remain pending | not an engineering pass or launch approval. |


## 2. Open external/production blockers

| ID | Status | Honest open item |
| --- | --- | --- |
| M7A-F-01 | BLOCKED-EXTERNAL | implemented hosted transport/service is not the TLS 1.3 production reference transport or production encrypted endpoint |
| M7A-F-02 | BLOCKED-EXTERNAL | no production-adapter runner and no operator-supplied ORD_M7_TEST_PROFILE are available; real lanes fail closed |
| M7A-F-03 | BLOCKED-EXTERNAL | external G1 admission reducer is not wired into production service intake/dispatch; external admission remains closed |
| M7A-F-04 | BLOCKED-EXTERNAL | no live PostgreSQL, independent custody, two-writer/crash/capacity or timed production restore qualification |
| M7A-F-05 | BLOCKED-EXTERNAL | post-merge final-commit Windows AppContainer confirmation has not executed on this Linux host |
| FULL-LINUX-CHECK | BLOCKED-EXTERNAL | prior full Linux scripts/check.sh run in the M7-4.2 audit exited 1 in existing no-default-backend exact-selector tests; final post-commit result must be recorded exactly |


`ORD_M7_TEST_PROFILE` is absent, the implemented hosted transport is not the
production TLS 1.3 reference endpoint, and no live PostgreSQL/independent
custody qualification exists. Real-mode production qualification is therefore
not claimed anywhere in this record.

## 3. Gate dispositions

- **G2 pilot disposition:** **PENDING-FOUNDER — Daniel has not recorded
  Continue, Revise or Stop.** The M6 document's recommendation is evidence,
  not approval.
- **External G1:** **CLOSED / external tenant data PROHIBITED.** The internal
  synthetic G1 record does not satisfy external terms.
- **Named-cohort G3:** **NOT ELIGIBLE.** There is no signed external G1, no G2
  continue decision, no production-engineering pass, no named cohort, no exact
  build authorization and no monitoring-window approval.
- **Abort owner:** **no accountable external abort owner is named.** The
  synthetic contract has a `release-owner` role and requires an abort owner,
  but no human/custody owner is authorized for a real cohort. Rollout is
  blocked until Daniel names and approves that owner in the exact G3 packet.
- **M8 freeze:** **candidate assembled, not frozen.** See section 6.

## 4. External G1 checklist disposition

| Required external item | Current state | Effect |
| --- | --- | --- |
| tenant data classes and exclusions | incomplete/unsigned for external use | external admission remains closed/prohibited |
| production custody and backup responsibilities | incomplete/unsigned for external use | external admission remains closed/prohibited |
| operator independence and failure-domain evidence | incomplete/unsigned for external use | external admission remains closed/prohibited |
| key lifecycle and backup custody | incomplete/unsigned for external use | external admission remains closed/prohibited |
| retention/deletion/purge/cancellation/export windows | incomplete/unsigned for external use | external admission remains closed/prohibited |
| service limits and abuse handling | incomplete/unsigned for external use | external admission remains closed/prohibited |
| accountable incident owner/contact/escalation | incomplete/unsigned for external use | external admission remains closed/prohibited |
| permitted product/marketing claims | incomplete/unsigned for external use | external admission remains closed/prohibited |
| legal/compliance review | incomplete/unsigned for external use | external admission remains closed/prohibited |
| continue/revise/stop criteria | incomplete/unsigned for external use | external admission remains closed/prohibited |
| tenant acknowledgement exact revision | incomplete/unsigned for external use | external admission remains closed/prohibited |
| independent founder/operations/legal signatures | incomplete/unsigned for external use | external admission remains closed/prohibited |


## 5. Proof of no external enablement

The following negative proof obligations are explicitly satisfied by the
artifact boundary and command history available to this record:

- no external tenant data was used or admitted;
- no founder, operations, legal or tenant approval was invented;
- no tenant action, production launch, public release or external rollout was
  performed;
- no format freeze or 1.0 label was created;
- no push, PR, merge to a public/default branch, or Jira mutation is part of
  this evidence record;
- synthetic control success is not represented as customer consent, production
  operator independence, legal approval or willingness to pay.

## 6. M8 wire-format freeze candidate status

The wire dossier assembles hashed golden inputs, exact preimages, Rust/Python
agreement, exact refused offsets, the reader/writer matrix, upgrade floor,
recovery constraints and unresolved questions. It is sufficient as an **M8
review input**. It is not sufficient as a freeze because Daniel has not answered
the format questions and because production/platform blockers remain open.

## 7. Exact founder questions for Daniel

| ID | Question requiring Daniel's decision |
| --- | --- |
| F-Q1 | G2: does Daniel record Continue, Revise or Stop for the M6/M7 synthetic pilot evidence? Until answered, G2 is pending. |
| F-Q2 | External G1: should any external tenant ever be admitted, and if so who signs founder/operations/legal terms covering every checklist item for the exact tenant/revision? |
| F-Q3 | G3: is any named cohort eligible after G1/G2 and production evidence, what exact cohort/build digest is authorized, and who is the accountable abort owner? |
| F-Q4 | M8: which of M8-Q1 through M8-Q10 in the wire dossier should be answered before any 1.0 freeze candidate is promoted? |
| F-Q5 | Does Daniel accept the current engineering outcome as synthetic/internal-only evidence while production TLS/PostgreSQL/custody/profile blockers remain open? |


## 8. Engineering readiness statement

Engineering evidence is ready for Daniel's review as a synthetic/internal
candidate with explicit external blockers. It is **not** a production
engineering pass, external admission packet, named-cohort rollout authorization
or wire-format freeze. The correct next action is human evidence review and
explicit founder decisions; absent those decisions every external gate remains
closed.
