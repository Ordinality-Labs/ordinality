# M8: 1.0 wire stability and hosted proof qualification

**Status:** implementation in progress through
`3872576c7e3d987f222432bfdd20c5d5cb5ebd5e` (`3872576c`), 2026-12-19.
Waves 0-2 completed integration and passed on
`22d4a6ab68b7bb0af17c7397348b936cfb358847` (`22d4a6ab`); the M8-3.1
compatibility matrix also passed on that wave-2 candidate with 15/15 rows.
That matrix evidence remains bound to `22d4a6ab`; it did not run on
`3872576c`. Wave 3 source integration, including five standalone
`pqvcs-hosted-service` binaries, landed at `3872576c`. M8-3.2 through
M8-3.6 `--mode real` and Wave 4 (`M8-4.1` through `M8-4.4`) remain in
progress. This document does not assert any W3 real-mode lane pass, Wave 4
pass, production qualification, tenant admission, 1.0 label or release.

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
necessary but not sufficient for a later named G3 rollout. G3 remains
ineligible. All current M8 qualification evidence is synthetic/local-only and
contains no external tenant data; no 1.0 wire freeze is claimed.

The [format roadmap](../format-spec/README.md), [M6 exit evidence](../m6/g2-pilot-evidence.md),
[M7 requirements](../m7/requirements.md), [independent audit](../m7/independent-audit-m7.md)
and [M7 task plan](../m7/tasks.md) are inputs. Preserve their original
bytes and historical dispositions. For new work, requirements govern
outcomes, the wire document governs encoding and compatibility, and design
governs integration. A disagreement blocks the affected claim; a passing
test does not silently change a contract.
