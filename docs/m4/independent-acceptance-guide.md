# M4 independent acceptance guide and test dossier

This document is the private guide/test-dossier definition for M4 task 7.5.
It tells independent acceptance reviewers what evidence must be produced and
how the fail-closed checker evaluates it. It is a coordination and review
artifact only. It is not a public release, an activation statement, a support
or compatibility promise, or authorization to publish any artifact.

## Scope and exact freeze

Every evidence artifact must name the exact Git commit and tree under review.
The verifier also receives those object IDs independently; agreement inside
the packet alone is not evidence. Packets are immutable evidence about that
freeze and must live outside the pinned source tree or in an immutable
evidence archive.

The acceptance scope is requirements `14.5` and `16.1` through `16.5`, with
prerequisite evidence composed from tasks `6.11`, `7.1`, `7.2`, `7.3`, and
`7.4`.

The immutable guide artifact must expose these stable section identifiers:
`scope-and-exact-freeze`, `private-distribution`, `prerequisite-evidence`,
`independent-corpus`, `platform-matrix`, `positive-and-mutant-proof`,
`design-change-reopen`, and `public-release-abstention`. Additional explanatory
sections are permitted but never substitute for a required identifier.

## Private distribution

The guide and dossier are for `private-acceptance-reviewers` only and use the
`private` distribution mode. Publication rights are exactly `none-implied`.
The acceptance packet must record:

- `public_release_action: none`;
- `public_artifact_count: 0`;
- external verification that no public release action occurred; and
- external verification that the public release gate was not invoked.

A clean verifier exit, a successful test process, a private artifact upload,
or the presence of this document never grants publication rights.

## Prerequisite evidence

For each prerequisite task, archive one immutable evidence row bound to the
same exact freeze and containing the task artifact digest, the
permit/checkpoint/report digest, positive cases, failing intended-predicate
mutants, exact error/position coverage for every mutant, and
unchanged-durable-state verification for refusal cases. Missing,
duplicated, orphan, hollow, or wrong-tree rows refuse closure.

## Independent corpus dossier

The corpus dossier must use the exact pinned independent Python generator
`python-independent/fd15-vectors` version `2.0.0`, with exact implementation,
input-manifest, command-transcript, and key-reference SHA-256 pins.
Independence, no production parser reuse, and no production encoder reuse must
be externally verified; self-labels are not accepted.

The dossier itself must be immutably published to the same private audience
by an externally verified independent author. The dossier closes these
evidence rows:

1. conformance-manifest and registry-validation artifact digests, with row
   and supported-tag counts matching the in-repo registries;
2. all twelve deterministic Req 16.3 vector families:
   `hdr-a-hwm-h48-h64`, `authority-event-v1`, `genesis-container`,
   `logkeycert-rootdigest`, `strict-hss`, `envelope-action`, `merge-triples`,
   `land-receipt-issuance-seal`, `stop-floor-intake-contexts`,
   `monitor-fork-evidence`, `reserved-names-capsule`, and `locator`;
3. positive, negative, single-field mutation, and valid-prefix/truncation
   coverage for every family;
4. native-A and native-B positive rows, negative rows, cross-role refusals,
   and CRC/truncation corruption rows;
5. complete byte lengths, exact error positions, mutation-manifest rows, and
   independent polarity checks; and
6. DF-09 independent full-verifier evidence.

Aggregate positive, negative, and mutation counts must reconcile exactly with
the family rows. This prevents a hollow total from hiding an empty family.

## Platform matrix

Produce independent Linux and Windows acceptance runs for the same exact
guide, dossier, and corpus digests. Each run must record positive cases,
failing intended mutants, exact error/position coverage, unchanged durable
state on refusal, exact list/execute comparison, and absence of a test-only
adapter in production. The positive and mutant counts must match across Linux
and Windows. Windows evidence never substitutes for Linux evidence, and vice
versa.

## Positive and mutant proof

Every requirement row in the test dossier must include at least one positive
case and at least one failing intended-predicate mutant. For every mutant,
the evidence must archive the exact error and exact position and verify that
refusal leaves durable state unchanged. The checker compares counts rather
than accepting prose claims.

The same rule applies to prerequisite rows and both platform rows. An
undetected mutant, missing position, or state mutation on refusal is a
fail-closed acceptance refusal.

## Design-change reopen rule

The impact assessment compares exact SHA-256 digests for approved versus
current requirements, design, and tasks. The declared `design_changed` value
must match that comparison. The closed impact matrix always covers:

- `M-ID`;
- `M-ORD`;
- `M-LAND`;
- `M-POL`; and
- `independent-review`.

If there is no design/spec change, every row must be `not-affected` and the
unchanged scope must be externally verified. If there is a change, at least
one affected artifact must be identified; every affected artifact must be
`reopened` or `revalidated` by an independent human reviewer; and stale
evidence invalidation must be externally verified. An artifact marked
unaffected must not silently carry a reopen action, and an affected artifact
must not remain `not-affected`.

## Public-release abstention

Task 7.5 performs no public release action. It does not close or invoke the
public-release evidence gate, does not create a public candidate, does not
change naming or distribution state, and does not imply permission to publish
implementation, guide, dossier, vectors, or review artifacts. Any nonzero
public artifact count, non-`none` release action, non-private distribution, or
unverified release-gate non-invocation refuses independent acceptance.

## Validation

The machine-readable packet shape is
`artifacts/independent-acceptance/independent-acceptance-packet.schema.json`.
Validate an immutable packet with:

```sh
scripts/independent-acceptance.sh <packet.json> [commit-sha1 tree-sha1]
```

Windows operators use:

```powershell
pwsh scripts/independent-acceptance.ps1 <packet.json> [commit-sha1 tree-sha1]
```

Exit `0` means only that independent acceptance evidence is closed for the
exact freeze. It is not M5 authorization and not public-release authorization.
