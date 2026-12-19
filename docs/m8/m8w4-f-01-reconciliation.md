# M8W4-F-01 replay-integration reconciliation

**Status:** implementation reconciliation record for the post-audit replay
repair present in `2c47a07d6def759907ab74fc423f51d5b793a953`. The boundary is
synthetic/local-only: G1 closed, G2 Continue (2026-12-18), G3 ineligible, and
no external tenant data. This is not an independent audit closure, a Wave 4
acceptance claim, production qualification, external-admission decision, or
1.0 wire-freeze claim.

## Historical finding

`docs/m8/independent-audit-wire.md` and `docs/m8/audit-wire.json` are a
non-author audit record bound to `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e`.
At that audited candidate, finding **M8W4-F-01** truthfully recorded that
`python3 scripts/m8-check.py replay` exited 1 with `ERR_M8_PREREQUISITE`
because the acceptance command had not been wired to the registered
`scripts/m8_replay.py` runner. The finding was fail-closed evidence of an
integration gap, not a waived or falsified pass.

The historical wire-audit envelope remains byte-for-byte unchanged with
digest `sha384:937f890c4a1806ac8ac4e887d151d93f8eee64303989d1f3fe12c32a432cc166636e59155f6f8b616c56ddc005fad263`.
The historical service-audit envelope likewise remains byte-for-byte unchanged
with digest `sha384:be6d8c32a4a7e1b5b1a409ea03ab4655d51ee2d4dabf5350bfebd3271ad31d2d7b29c1cd988da1e9bba75933224bab7f`.
Both still identify `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e` as their
audited source revision. Those digests must not be represented as
`2c47a07d` or final-merged-candidate acceptance evidence.

## Repair present in the post-audit integration

Commit `387ac7b18720e7aabf039aba1735fa2a4c2d6f10` (`m8: wire replay
acceptance runner`) is the direct child of the audited candidate and is an
ancestor of `2c47a07d6def759907ab74fc423f51d5b793a953` through merge
`ba8b3626b520839289c65f6087eb03397a2e14ca`. Inspection of that commit shows
that it:

- registers `scripts/m8_replay.py` as the replay runner in the M8 case
  registry;
- implements the registered `python3 scripts/m8-check.py replay` acceptance
  path in `scripts/m8-check.py`;
- builds the real local `ord` binary rather than substituting a mock or
  simulator;
- generates protected-proof exports with that real CLI binary;
- exercises both object-root and self-contained disconnected replay forms;
  and
- requires missing-object and altered-object negative controls to refuse
  without filesystem mutation.

## Local verification in this track

In this Track 3 worktree, the exact command
`python3 scripts/m8-check.py replay` completed with exit 0 and status
`passed`. The captured stdout was 14,109 bytes with digest
`sha384:a24ac595a5f659c41d06dfc586976d957134ec1cbb7f7397f24ae143493a7afe4feb433e1959b915e167b78322947ad8`.
It recorded:

- generated at milliseconds since epoch: `1797718145450`;
- host state: `stopped`;
- locally built `ord`: 60,909,136 bytes, digest
  `sha384:b8d0263e4cf0758abe3abcc24d13f22b5a772c687b70e90d7da6c7a01c631c6349466aab44a3067a1918922b070d062f`;
- `external-export`: four rows covering `object-root-command`,
  `self-contained-command`, `missing-dependency`, and
  `altered-inventory-entry`; and
- `inline-export`: one `self-contained-command` row.

The output boundary remained: synthetic local compatibility evidence only;
G1 closed; no external tenant data; no 1.0 freeze claim. This was implementer
verification in the orchestrated worktree, not clean-candidate qualification
evidence.

## Disposition boundary

This record establishes that the integration repair is present and that the
registered replay command passed in this local track. It does **not** close
M8W4-F-01 in the independent audit. The historical envelope honestly remains
open at `3872576c`. In this track, the exact command
`python3 scripts/m8-check.py audit-wire --evidence docs/m8/audit-wire.json`
was rechecked and still exited 1 with `ERR_M8_EVIDENCE` at
`$.findings[].status` because the envelope contains that open finding.

The accurate next disposition is a fresh non-author M8-4.1 audit on the
final merged candidate, with M8-4.2 also refreshed against that same final
candidate. Until those audits are rerun and their new evidence digests are
recorded, Wave 4 wire/offline compatibility remains pending rather than
accepted, and no production qualification, external admission, G3
eligibility, or 1.0 wire freeze is claimed.
