# M4 task 7.5 independent acceptance artifacts

`independent-acceptance-packet.schema.json` is the machine-readable
coordination shape for private independent acceptance evidence. A packet is
immutable evidence about an exact Git commit/tree. It belongs outside the
source tree or in an immutable evidence archive; it must not be committed back
into the tree being pinned.

The packet binds together:

- exact freeze `commit` and `tree` object IDs supplied independently to the
  verifier;
- publication of a private acceptance guide for the exact audience
  `private-acceptance-reviewers`, with immutable artifact pinning, independent
  human authorship, exact-freeze scope, and no public release action;
- a private test dossier closing requirements `14.5` and `16.1` through
  `16.5`, itself immutable, exact-freeze-bound, privately distributed, and
  independently authored. Every requirement row carries at least one positive
  case and at least one failing intended-predicate mutant; exact error
  text/position and unchanged durable state must cover every mutant;
- independent corpus acceptance for the exact pinned Python FD-15 generator
  script, input manifest, command transcript, and key references; all twelve
  deterministic Req 16.3 vector families, native-A/native-B header positive
  and cross-role refusal coverage, conformance-manifest and registry
  validation digests, complete byte lengths, exact error positions,
  mutation-manifest rows, polarity checks, and DF-09 full-verifier evidence;
- prerequisite evidence rows for tasks `6.11`, `7.1`, `7.2`, `7.3`, and `7.4`,
  each bound to the same exact freeze;
- independently produced Linux and Windows acceptance runs with exact
  list/execute comparison, identical positive/mutant counts, exact error
  positions, unchanged-durable-state checks, and verification that no
  test-only adapter is present in production;
- exact design/spec change detection comparing approved and current
  requirements, design, and tasks digests. When changed, the closed impact
  matrix must cover `M-ID`, `M-ORD`, `M-LAND`, `M-POL`, and
  `independent-review`; every affected row must be reopened or revalidated by
  an independent human reviewer, and stale evidence invalidation must be
  externally verified; and
- explicit release abstention: publication rights are exactly `none-implied`,
  distribution is `private`, public release action is `none`, the public
  artifact count is zero, and non-invocation of the public release gate is
  externally verified.

The adapter validates evidence closure and exact-freeze binding. It does not
execute acceptance tests, infer evidence from process success or artifact
presence, publish the private dossier, reopen Jira/model artifacts, or grant
publication rights. Missing, duplicated, orphan, hollow, wrong-tree,
mismatched, self-labeled, or public-release evidence fails closed.

Validate a packet with:

```sh
scripts/independent-acceptance.sh <packet.json> [commit-sha1 tree-sha1]
```

or directly:

```sh
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- \
  verify-independent-acceptance --commit <commit-sha1> --tree <tree-sha1> \
  <packet.json>
```

Exit status is `0` only for complete evidence closure, `1` for malformed,
wrong-tree, missing, mismatched, hollow, or public-release-substituting
evidence, and `2` for command-line usage errors. Closure is evidence for
private independent acceptance only; it is not a public release authorization.
