# Contract and vector checkpoint packet

`contract-vector-checkpoint.schema.json` is the machine-readable packet schema
consumed by `pqvcs-evidence-gate-adapter verify-contract-vector` for M4 task
1.100. The packet is immutable runner evidence for one exact freeze tree; the
adapter validates shape only, and the sans-I/O checkpoint in
`pqvcs-server-qualification::contract_vector_checkpoint` evaluates closure predicates.

A closing packet binds all six evidence legs to the same commit/tree:

- the independent conformance manifest and exact supported contract inventory;
- the complete Ballot 1A positive/negative FD-15 wire corpus, generator pins,
  exact command, input/output/corpus/mutation/polarity hashes, every enabled
  record type, and every deterministic Req 16.3 family;
- locked dependency qualification, SBOM/provenance, offline source archive,
  sole aws-lc provider pins, and the substitute-source negative;
- the independent Windows reproducible artifact comparison;
- the exact error/position matrix for every negative vector, with a null
  position only for the `RunAlreadyConsumed` and `Incomplete` state/proof
  errors named by the approved wire table; and
- an independent human review of the producer/consumer split.

The schema permits `pending` or `refused` split-review decisions so incomplete
external evidence can be represented faithfully. The checkpoint still fails
closed unless the decision is exactly `approved` and all independence and
no-production-codec-reuse predicates are externally verified.
