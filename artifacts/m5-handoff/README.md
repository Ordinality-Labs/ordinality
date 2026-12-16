# M4 task 8.2 M5 handoff artifacts

`m5-handoff-packet.schema.json` is the machine-readable coordination shape for
M5 performance/timing handoff evidence. A packet is immutable evidence about an
exact Git commit/tree. It belongs outside the source tree or in an immutable
evidence archive; it must not be committed back into the tree being pinned.

The packet binds together:

- exact freeze `commit` and `tree` object IDs supplied independently to the
  verifier;
- DF-07 matched clean-idle original/rerun timing pairs for Linux
  `time-to-first-saved-change` and `hot-main-1000-writers`. Both runs in each
  pair carry the exact NH-13 span names plus the workload span, medians and
  tails, right-censored counts in exact denominators, complete signing /
  verification / fsync / network / witness scope, exact host/input/executable/
  dependency/environment pins, and references to preserved original artifacts;
- the complete Experiment 1 matrix: `composite`, `ml-dsa-87`, and raw
  `ecdsa-p384` at writers `1,16,128,1024` and change sizes
  `500,2048,10240,51200`, with exactly 1,000 actions and batch size 100 in each
  configuration. Composite and ML-DSA rows carry verified log metrics; raw
  ECDSA P-384 remains a primitive and must not claim log metrics;
- hot-main qualification facts for exactly 1,000 writers, with the requirement
  15.5 pass/fail targets. The median-land statistic is the slower integer-floor
  millisecond median of the original and rerun `hot_main_end_to_end_land`
  spans, so a favorable single run cannot hide a matched-run regression; and
- the SHA-256 of the G-19 performance-ledger review artifact plus separate
  review evidence for branches, workspaces, and storage packing. Review rows
  include positive evidence, intended-mutant evidence with exact
  error/position, unchanged durable state, an accountable owner, and an
  explicit accepted/deferred/rejected disposition. Storage packing must state
  that garbage collection, unreachable-object reclamation, and history rewrite
  are outside this handoff. Garbage collection evidence is not a substitute.

The adapter validates evidence closure and exact-freeze binding. It does not
execute benchmarks, infer evidence from a successful process exit or artifact
presence, or authorize M5. Historical M1 output, estimates, simulator rows,
missing rows, duplicated rows, copied rerun output, mismatched host/input/
executable/dependency pins, renamed spans, hollow review evidence, or garbage-
collection substitution all fail closed. Windows timing rows are validated when
present, but this task's required DF-07 closure matrix is Linux; Windows rows
never substitute for missing Linux rows.

Validate a packet with:

```sh
scripts/m5-handoff.sh <packet.json> [commit-sha1 tree-sha1]
```

or directly:

```sh
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- \
  verify-m5-handoff --commit <commit-sha1> --tree <tree-sha1> <packet.json>
```

Exit status is `0` only for complete evidence closure, `1` for malformed,
wrong-tree, missing, mismatched, hollow, or out-of-scope evidence, and `2` for
command-line usage errors. A closed packet can still report
`hot_main_qualification: NotQualified` when exact pass/fail targets fail; that
is evidence, not success, and never implies M5 authorization.
