# M9 replay and benchmark corpus

Pinned inputs for M9a rehearsal, simulation and repair-wave tests (R9, SCRUM-329).
Every input is pinned by object ID and SHA-384 in `manifest.json`
(`pqvcs/m9-corpus-manifest/v1`, schema in `docs/m9/schemas/`).

| Part | What | Source |
| --- | --- | --- |
| Trail snapshot | 40 PR heads (#472, #474, #486 to #523) on base `eb40fc0f` | Recovered from PR timelines (`gh api .../timeline`): last head event at or before 2026-12-20T21:58:32Z |
| Current snapshot | Open PRs on `origin/main` the day it was taken | `gh pr list`, pinned with base, heads and listing SHA-384 |
| Synthetic | 16 cases: renames, deletions, modes, binary, symlinks, submodules, criss-cross, order effect, divergent clean trees, missing blob | Seed 329, Git plumbing only, fixed identity and dates |

`thin.bundle` holds the objects of parts 1 and 2. Prerequisites: `eb40fc0f` and the
current-snapshot base. Synthetic objects are regenerated, not stored.

## Result

All 40 Trail heads were recovered. Replayed with `git merge-tree`, the totals match
the published ones: 40 clean alone, 780 pairs, 72 sharing a path, 29 conflicting,
43 clean overlaps, 27 PRs in a conflict, 4 versus 8 greedy groups. No differences.

## Commands

Run from the repository root:

```text
python docs/m9/corpus_tool.py check                       # verify pins, digests, bundle, generator
python docs/m9/corpus_tool.py replay                      # oracle adapter over synthetic cases
python docs/m9/corpus_tool.py replay --adapter rehearsal  # needs a built ord (ORD_BIN)
python docs/m9/corpus_tool.py replay --adapter rehearsal --corpus trail  # 780 Trail pairs
python -m unittest discover -s docs/m9 -p 'test_corpus_manifest.py'
```

`recover`, `snapshot` and `build` need network and a scratch bare repository whose
`objects/info/alternates` points at a checkout that has `eb40fc0f`.

## Adding an adapter

Add a class with `name` and `pair(repo, base, a, b) -> "clean" | "conflict" | "unavailable"`
to `ADAPTERS` in `docs/m9/corpus_tool.py`. `RehearsalAdapter` runs `ord rehearse pairs` (SCRUM-325).

## Limits

- The Trail export is flagged possibly partial. The recovered heads reproduced the
  published totals, so nothing was substituted.
- Results show textual merge behavior only, not compilation or semantics.
- Gitleaks on the bundled commits reports two dummy test keys in
  `crates/pqvcs-evidence-gate-adapter/tests/cli_smoke.rs` (PR head content, public).
  The privacy guard passes. Both results are in `manifest.json` under `bundle.scans`.

## Rehearsal versus the oracle

`ord rehearse pairs` is compared with `git merge-tree`. Known disagreements, with the
reason, are pinned in `KNOWN_DISAGREEMENTS` and `TRAIL_REHEARSAL_PIN` in `corpus_tool.py`:

- Synthetic: `rename-vs-edit`, `rename-rename-divergent` (ord has no rename detection),
  `mode-vs-edit` (ord conflicts on a mode change plus an edit), `criss-cross` (no single base).
- Trail: 780 pairs as published. 46 conflict (Git: 29) and 73 share a path (Git: 72).
  17 pairs conflict in ord and merge in Git: 16 on `crates/pqvcs-hosted-service/src/lib.rs`
  and 1 modify/delete on `m8_adapter/protected.rs`. The extra shared path is a Git rename
  that `diff --name-only` lists under its new name only.
