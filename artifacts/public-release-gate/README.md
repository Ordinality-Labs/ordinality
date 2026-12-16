# M4 public release gate artifacts

`public-release-packet.schema.json` is the machine-readable coordination shape
for the task 8.4 public release evidence gate. A packet is immutable release
evidence about an exact Git commit/tree. It belongs outside the source tree or
in an immutable evidence archive; it must not be committed back into the tree
being pinned.

The packet binds together:

- exact freeze `commit` and `tree` object IDs supplied independently to the
  verifier;
- one Linux and one Windows platform-provenance row, with distinct producer
  identities, distinct producer key IDs, distinct immutable artifacts, the same
  source archive digest, the paired task 8.1 evidence-gate report digest, and
  the shared task 8.3 DF-09 vector manifest and deterministic verifier report
  digests;
- nonzero upstream positive and negative evidence counts for the evidence gate
  and independent full verifier;
- a complete clean source-sanitization report with zero skipped bytes and zero
  tier-one/tier-two findings for the same source archive;
- exactly one `legal-counsel` and one `release-clearance` sign-off row; and
- exactly one naming-hold disposition.

`pending` sign-offs and an `active` naming hold are explicit valid evidence
states. They are not missing fields and they are never treated as approval.
They fail closed with a distinct pending classification. `refused` and malformed
or unverified approval facts also fail closed. This repository does not contain
real counsel, clearance, or naming-lift approvals; synthetic approved values
appear only in tests.

Approval and naming-lift rows carry externally verified facts such as
`human_signer_verified`, `exact_scope_verified`, and independence flags. The
adapter does not infer those facts from file presence, signer labels, or process
success. A packet producer must establish them outside the automated gate and
preserve the immutable decision bytes whose SHA-256 digests are recorded here.
Counsel and clearance must be separate from each other and from the release
producers. A naming lift must reference the approved legal-counsel decision
digest for the same exact freeze and evidence manifest.

Validate a packet with:

```sh
scripts/public-release-gate.sh <packet.json> [commit-sha1 tree-sha1]
```

or directly:

```sh
cargo run -q --locked -p pqvcs-evidence-gate-adapter -- \
  verify-public-release --commit <commit-sha1> --tree <tree-sha1> <packet.json>
```

Exit status is:

- `0`: automated evidence closure only;
- `1`: malformed, mismatched, non-independent, incomplete, dirty, refused, or
  otherwise invalid evidence;
- `2`: command-line usage error;
- `7`: the machine-checkable evidence is otherwise closed but required external
  sign-off or naming-hold disposition is explicitly pending.

Exit status `0` is **not** publication authorization. It means only that the
automated evidence packet may be presented to the separate explicit publication
authority. The packet schema requires `publication_rights` to be `none-implied`;
this gate never publishes anything and never grants or implies publication
rights.
