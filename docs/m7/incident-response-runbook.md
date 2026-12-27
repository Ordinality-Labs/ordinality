# M7-2.6 incident response and rollout runbook

**Status:** engineering drill contract for synthetic, disposable scopes only.
This is not a customer SLA, external admission approval, production rollout
authorization, or permission to send real notifications. The machine pin is
`docs/m7/incident-contract.json`; the typed reducer is
`crates/pqvcs-server-hosted-ops/src/hosted_incident.rs`.

The control plane is fail-closed. Missing owners, missing or expired approvals,
missing evidence, active alerts, active write freezes, incomplete drills and any
external payload block release. A passing synthetic evaluation is only a manual
decision input; it never promotes a release or enables external admission.

## 1. Accountable roles and on-call schedule

The synthetic schedule uses scoped pseudonymous 16-byte aliases, never personal
names or contact endpoints. Each role has a primary and a distinct backup. Every
role must have contiguous weekly coverage from minute 0 through minute 10,080
with no overlap or gap. Missing coverage is `ERR_M7_INCIDENT_OWNER_MISSING` and
blocks both routing and release.

| Role | Accountability | Evidence capability ceiling |
| --- | --- | --- |
| Incident commander | severity declaration, containment order, escalation, closure coordination | metadata, audit checkpoint, redacted export |
| Operations responder | service triage, workload degradation, saturation and availability recovery | metadata, audit checkpoint |
| Security/custody owner | disclosure, key compromise, custody and preserved-evidence decisions | metadata, audit checkpoint, redacted export, sealed preserved evidence |
| Recovery owner | restore execution, journal reconciliation and routing-switch preparation | metadata, audit checkpoint |
| Communications owner | records the synthetic tenant-contact decision | metadata only |
| Post-incident reviewer | independent owner review, corrective-action and retest disposition | metadata, redacted export |

The schedule is rotation data, not a notification mechanism. The adapter must
bind the exact roster digest used in a drill or release evaluation.

## 2. Severity matrix and escalation clocks

These are engineering drill clocks. Signed external terms may be stricter, but
M7 engineering never weakens these rows.

| Severity | Trigger class | Immediate containment | Initial route | Escalation route | Acknowledgement | Notification decision |
| --- | --- | --- | --- | --- | --- | --- |
| SEV1 | possible disclosure, compromised signing identity, conflicting witnesses/equivocation, rollback, missing acknowledged state, suspected misdelivery | stop scoped mutation, freeze unsafe reads, preserve permitted evidence | incident commander + security/custody owner | operations responder + recovery owner | 5 minutes | 15 minutes |
| SEV2 | outage, sustained errors, witness backlog, backup/export deadline risk, failed restore | stop promotion; degrade or stop affected workload without changing proof outcomes | operations responder | incident commander + recovery owner | 15 minutes | 60 minutes |
| SEV3 | isolated degradation, capacity warning, lost telemetry | shed or queue nonessential work inside approved capacity | operations responder | incident commander | 60 minutes | 4 hours |

A late acknowledgement requires explicit escalation evidence. SEV1 clearance
also inherits the M7-1.6 operations rule: two healthy windows plus owner review.

Lost telemetry is SEV3. It must not manufacture a healthy sample, proof refusal,
proof success, mutation outcome or authorization verdict. Mandatory audit
durability remains a separate health gate; audit loss blocks mutation under the
M7-1.6 contract.

## 3. Detection and first response

1. Record the non-zero incident digest, scope digest, trigger and detection
   timestamp.
2. Classify the trigger only through the frozen severity matrix.
3. Resolve current primary and backup aliases for the initial route.
4. Prepare the fixed-shape simulated initial-page draft. Do not send it.
5. Apply containment before any release, promotion or resume decision.
6. Record acknowledgement, containment, evidence access, escalation,
   notification decision, recovery start, recovery completion, owner review and
   closure timestamps.

## 4. Containment controls

### Scoped write freeze

A freeze binds exactly one scope digest and one incident digest. It has a fixed
reason: `severity-integrity`, `operator-halt` or `recovery-quarantine`. A freeze
blocks writes only for the matching scope after its start time. An unrelated
scope is not blocked by that freeze. Unsafe reads are evaluated separately and
are frozen for SEV1 integrity-class events.

A freeze may be lifted once, only after dual recovery approval binds the same
incident, scope and exact recovery plan. A second lift is invalid. Freeze state
never changes proof, authorization or historical verification verdicts.

### Promotion halt

Promotion halts immediately on integrity failure, any active alert, missing
required evidence, failed required evidence or a missed target. SEV1 and SEV2
require halt even before evaluating later rollout stages. Halt state blocks the
release gate until explicitly reconciled.

## 5. Evidence access rules

Evidence access requires a scoped, pseudonymous, expiring permit with fixed
capabilities. One access covers at most 64 evidence items. Every grant must be
audited. Raw content, tenant names, paths, keys, tokens, payload bytes and
free-form exception text have no representation.

Only the security/custody owner may open sealed preserved evidence. That access
still means sealed evidence under custody control, not plaintext payload access.
Expired, wrong-scope, wrong-incident, excess-item or out-of-role access is
denied. Post-incident reviewers receive metadata and redacted exports, not
sealed preserved evidence.

## 6. Notification templates

All notifications are drafts inside the drill. **No real notification is sent.**
Templates are fixed-shape tuples of template kind, severity, incident digest,
scope digest, simulated recipient and creation timestamp. The templates are:

- initial page;
- escalation page;
- containment notice;
- notification-decision record;
- recovery-approval request; and
- closure review.

Simulated recipient families are incident-command bridge, operations bridge,
security/custody bridge, recovery-approval bridge, tenant-contact simulation and
post-incident review desk. They are not endpoints and carry no address,
credential, personal name or free-form message.

## 7. Recovery checklist and dual approval

Restore remains quarantined with client traffic disabled. The following steps
must complete in this exact order with monotonic timestamps and non-zero
evidence digests:

1. quarantine with no client traffic;
2. verify manifest;
3. verify keys;
4. verify continuity and coverage;
5. replay journal;
6. reapply terms, grants and tombstones;
7. rebuild derived indexes;
8. reconcile pending intents;
9. compare acknowledged subjects;
10. verify sample exports offline;
11. complete a fresh witness check; and
12. compare independent safety floors.

Missing keys, sequence gaps, corrupt manifests, failed items, absent evidence,
unfenced old writers or client traffic before approval block recovery. The old
writer must remain fenced; a restore never rolls back history.

A manual routing switch requires exactly two distinct, unexpired, unrevoked
approvals bound to the same incident, scope and recovery-plan digest: one from
the recovery owner and one from the security/custody owner. The same actor may
not supply both approvals. The reducer returns only a permit for a manual atomic
switch; it does not perform the switch.

## 8. Rollout and rollback controls

Rollout order is fixed:

1. readers first;
2. negotiated capability and schema-floor checks;
3. verified backup;
4. shadow reads without side effects;
5. one synthetic canary target;
6. qualification-window hold;
7. comparison against control;
8. exit rehearsal; then
9. manual activation review.

Even when every control is present, the reducer returns
`manual-approval-required`; automatic promotion is prohibited.

Before a successor commit, compatible binary rollback may be used only while
retaining data and writer fences. After a successor commit or rotation, legacy
writers must be fenced and recovery is forward-only with a compatible
reader/writer and new authorized pins. Destructive rollback or rewriting history
is always refused.

## 9. Incident closure and post-incident review

Closure requires ordered timestamped evidence for detection, acknowledgement,
containment, evidence access, notification decision, recovery or corrective
mitigation start/completion, owner review and closure. Late acknowledgement
requires escalation evidence. The notification decision must occur inside the
severity clock.

The post-incident review must carry non-zero digests for root cause, corrective
action and retest. It must name a non-zero corrective owner and an independent
reviewer; the same alias may not fill both roles. Missing owner review, missing
corrective ownership or missing retest evidence blocks closure.

## 10. Release gate

The release gate evaluates only synthetic controls in this task. An external
named cohort is blocked by this engineering contract even if evidence is
present. A synthetic control can pass only when:

- terms, pilot and cohort dispositions are all explicit `continue` decisions;
- founder, operations, legal and tenant acknowledgement approve the exact terms
  digest;
- release owner, operations and security approve the exact rollout digest;
- every approval is unexpired, unrevoked, independent and bound to its exact
  subject;
- abort owner and roster digest are present;
- all thirteen drill families completed: service outage, suspected misdelivery,
  key compromise, conflicting witnesses, failed restore, canary abort,
  compatible rollback, forward recovery after rotation, tenant cancellation and
  exit, lost telemetry, halt control, scoped write freeze and dual recovery
  approval;
- dual recovery approval validates;
- no alert, promotion halt or write freeze is active; and
- no external payload bytes are present.

The resulting object is a synthetic manual decision input only. It does not
authorize automatic promotion, external payload admission or external use.

## 11. Drill execution boundary

Rust `m7inc` tests and the Python contract oracle validate the control reducer
and frozen evidence requirements. They are necessary local qualification but are
not production-adapter evidence. The canonical command
`python scripts/m7-qualify.py incident --mode real` remains reserved for real
independent-process qualification. Do not label simulator, mock or in-process
output as real incident evidence.
