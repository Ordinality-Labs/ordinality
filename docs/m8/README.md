# M8: 1.0 wire stability and hosted proof qualification

**Status:** specification draft, 2026-12-18. Implementation baseline:
`78722bb0348794bec062ef55e02685144e2b1f81` (M7, #446). No 1.0 label,
production qualification, tenant admission or release is asserted here.

The test of 1.0 is whether an independent reader can explain the same
change after the writer upgrades, the witnesses rotate and the host is
gone. The team must be able to keep the evidence, not a subscription.

## Reading order

| Document | Use it to |
| --- | --- |
| [Requirements](requirements.md) | Determine scope, non-goals and the evidence needed for AC-01 through AC-14. |
| [Wire and compatibility decisions](wire-compatibility.md) | Implement M8-Q1 through M8-Q10, including the byte rules, reader/writer matrix and migration stops. |
| [Design](design.md) | Trace a protected change through authorization, storage, recovery and disconnected replay. |
| [Task DAG](tasks.md) | Assign one row per worker, expand wave dependencies and run the named checks. |
| [Linux selector reconciliation](linux-no-default-selector-reconciliation.md) | Read the M8-0.4 no-default backend failure cause, comparison evidence, and clean non-reproduction. |
| [M8-4.3 native Linux verification](linux-native-verification-m8-4-3.md) | Read the exact native Linux pass/blocked results and evidence digests for candidate `3872576c`. |

## Authority and limits

Daniel Whitaker approved **G2 Continue** on 2026-12-18: offline replay
works without the host; continue the hosted proof direction. He approved
using the [M7 dossier](../m7/m8-wire-dossier.md) defaults as the starting
proposal. This supersedes the pending G2 entry in the historical
[founder record](../m7/founder-decision-record.md), not its evidence gaps.
The ten resolutions are engineering defaults, not ten signed freeze votes.

**External G1 remains closed.** Only generated data and authorized,
disposable local environments are in scope. "Real" means the actual
adapter and independent processes under those constraints, not a public
endpoint, production data or simulated customer approval. Do not provision,
spend, contact tenants, roll out or publish. Formal external terms are
necessary but not sufficient for a later named G3 rollout.

The [format roadmap](../format-spec/README.md), [M6 exit evidence](../m6/g2-pilot-evidence.md),
[M7 requirements](../m7/requirements.md), [independent audit](../m7/independent-audit-m7.md)
and [M7 task plan](../m7/tasks.md) are inputs. Preserve their original
bytes and historical dispositions. For new work, requirements govern
outcomes, the wire document governs encoding and compatibility, and design
governs integration. A disagreement blocks the affected claim; a passing
test does not silently change a contract.
