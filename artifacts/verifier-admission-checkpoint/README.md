# M4 verifier and admission checkpoint artifacts

`verifier-admission-packet.schema.json` is the machine-readable coordination
shape for the task 2.100 verifier/admission checkpoint evidence gate. A packet
is immutable evidence about an exact Git commit/tree. It belongs outside the
source tree or in an immutable evidence archive; it must not be committed back
into the tree being pinned.

The packet binds together:

- exact freeze `commit` and `tree` object IDs supplied independently to the
  verifier;
- one row for every canonical case in the compiled
  `m4-verifier-admission-inventory/v1` inventory covering exact pre-state
  replay, certificate lifecycle, deterministic merge, policy/hold/recovery
  predicates, and proof-role composition;
- positive execution rows with an exact nonempty selector, Linux execution
  platform, nonzero assertion count, `exact-pass` comparator attestation, and
  the SHA-256 of the raw archived transcript;
- every canonical intended-mutant row exactly once, with detection, equal
  expected/actual exact error tokens, equal expected/actual positions, equal
  before/after durable-refusal state SHA-256 digests, and the SHA-256 of the
  raw archived transcript; and
- for merge replay, DAG-base, exact merge, and conflict-resolution cases, a
  paired Linux/Windows comparison with distinct host transcript artifacts and
  identical output digests.

The adapter validates closure and exact-freeze binding. It does not manufacture
evidence from a successful process exit or artifact presence. Producers must
preserve raw transcripts and independently hash them before running this gate.
Unknown cases or mutant identifiers cannot widen coverage; missing canonical
rows, undetected mutants, inexact errors/positions, changed refusal state, and
cross-platform output mismatch all fail closed.

Validate a packet with:

```sh
scripts/verifier-admission-checkpoint.sh <packet.json> [commit-sha1 tree-sha1]
```

or directly:

```sh
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- \
  verify-verifier-admission --commit <commit-sha1> --tree <tree-sha1> <packet.json>
```

Exit status is `0` only for complete automated evidence closure, `1` for
malformed, wrong-tree, missing, hollow, inexact, changed-state, or inconsistent
evidence, and `2` for command-line usage errors.
