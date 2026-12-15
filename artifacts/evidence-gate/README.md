# M4 evidence-only gate artifacts

`platform-artifact.schema.json` is the machine-readable shape for the immutable
`linux.json` and `windows.json` host artifacts validated by
`pqvcs-evidence-gate-adapter`. Artifact files belong outside the source tree or
in an immutable object store because they must name the exact Git commit and
tree they evaluate; they must not be committed back into the tree being pinned.

Each host artifact records:

- exact freeze `commit` and `tree` object IDs;
- the six nextest selector lanes (`inventory`, `default`, `no-default-backend`,
  `e5`, `fault-injection`, `production-refusals`) with nonempty equal listed,
  executed and accepted counts, an `exact-pass` listed/executed comparator attestation, and the SHA-256 of the raw archived transcript;
- the fault-injection clippy command, exit status and transcript digest;
- nonzero production feature-refusal and startup-refusal counts with transcript
  digest;
- one compile/smoke row for every target inventoried by the M4 decoder corpus;
- the mutation outcome archive digest and one detected outcome row for every
  intended-mutant case inventoried in the E5 graph.

The adapter validates closure and exact-freeze binding. It does not manufacture
evidence from a successful process exit, so artifact producers must preserve raw
list/run transcripts and independently hash them before running this gate.
