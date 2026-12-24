# Ordinality 1280px Web & Core Workflow Prototypes

Zero-clutter 1280px HTML prototypes for Ordinality, standardized on the flat Ordinality Engineering Workbench token system:

- Flat `#F8FAFC` canvas with opaque `#FFFFFF` panels
- Crisp `1px #E2E8F0` hairline borders (zero gradients, drop shadows, blur overlays, or pulsing animations)
- High-contrast `#0F172A` ink and `#2151DA` primary accent
- Post-migration `ord` CLI naming matching `crates/pqvcs-cli/src/main.rs` (`ord init`, `ord status`, `ord save`, `ord undo --run 8f2a`, `ord log`, `ord proof verify <bundle>`, `ord git sync`)

## Home File-Diff Workbench & Onboarding Screens

- `Home.html` (`home-fixtures.js`, `home-workbench.js`): Coupled 1280px direct-manipulation workspace with Top Command Bar (`$ ord status --json`), 300px auto-snapshot Working Copy (no Git staging index), 940px inline unified diff with per-hunk `Revert Hunk` / `Restore Hunk` actions and live `ord` verb toolbar, and a clickable/scrubbable 1280px Action Graph & Timeline.
- `HowItWorks.html`, `TryIt.html`: Static 1280px zero-clutter screens for architecture walkthrough and quickstart commands.

## Core Workflow Prototype Suite (`index.html`) — Covered Core Views (10/10)

Self-contained, zero-dependency desktop interactive prototype suite (`index.html`, `styles.css`, `fixtures.js`, `app.js`) covering all ten `ord` CLI workflow families:

1. **Action Log (`#action-log`)**: Chronological `ord log -n 20` history with actor and delegation-tree filtering (`Human`, `Agent Runs`, `Git Bridge`), interactive touched-path tabs (`+N -M`) with wrapped inline unified diff preview and `Open in Conflict Resolver` jump links, proof jump links, and two-step `ord undo --dry-run --op <opId>` / `Confirm ord undo` execution.
2. **Conflict Resolver (`#conflict-resolver`)**: 3-way `ord resolve --show` workbench with conflict queue (`220px`), split `Base | Ours | Theirs` comparison, per-hunk `Keep Ours` (`ord resolve --take ours`) / `Keep Theirs` (`ord resolve --take theirs`) / `Combine Both` (`ord resolve --mark-resolved`) actions, editable `Resolved Output Preview`, and inline `ord proof verify <bundle>` receipt pane (`340px`).
3. **Offline Proofs (`#offline-proofs`)**: Dedicated `ord proof verify <bundle> --json` and `ord proof show --json` inspector for local `.ocp` PCC proof bundles, composite ML-DSA-87 + ECDSA P-384 signatures, SHA-384 tree hashes, and local ACW warrant scopes.
4. **Git Bridge (`#git-bridge`)**: Colocated `.ord <-> .git` drift inspector (`260px` sync rail, `560px` parked/diverged revisions table via `ord log --all`, `420px` side-by-side `.git tree` vs `.ord tree` inspector with `ord git mapping`, `ord diff -r <rev>`, and `ord git sync`).
5. **Rehearsal Matrix (`#rehearsal-matrix`)**: Read-only multi-candidate integration rehearsal (`ord rehearse inventory --json`, `ord rehearse pairs --base <rev> --json`) with a `220px` candidate rail (`pqvcs/rehearsal-inventory/v1`), central pairwise merge matrix (`pqvcs/rehearsal/v1`), right-hand conflict path and overlay-cap inspector, and bottom `ordinality.cli.v1` JSON strip.
6. **Agent Guardrails (`#agent-guardrails`)**: Agent run lifecycle and guardrail audit (`ord agent list`, `ord agent show --stat`, `ord agent diff`, `ord agent policy`, `ord agent close`) with status filters (`active`, `ended`, `closed`, `dead`), unified diff / file-stat toggle, layered scope and deny-path policy inspector, and dead-run close action.
7. **Op Diff & Evolog (`#op-diff-evolog`)**: Read-only operation history and change evolution (`ord op log`, `ord op show --stat`, `ord op diff --from --to --stat`, `ord evolog --stat`, `ord redo`) with cross-operation branch and working-copy path deltas, redo simulation, and predecessor evolution timeline.
8. **Key Trust & Blame (`#key-trust-blame`)**: Local signer trust store, line attribution, and offline provenance (`ord key list`, `ord key trust`, `ord key untrust`, `ord blame`, `ord provenance --format json`) with `--local` trust toggling, per-line signer blame table, and advisory Git metadata notice.
9. **Hosted Policy Gates (`#hosted-policy-gates`)**: Strictly local enrollment pins, signed policy import, and offline transfer gate (`ord hosted status`, `ord hosted preview`, `ord hosted policy-import --dry-run`, `ord hosted enable-sync`, `ord hosted disable-sync`).
10. **Interactive CLI Command Drawer**: Live log of `ord` commands and `ordinality.cli.v1` JSON envelopes emitted by direct-manipulation actions across all views, with full Reset Fixtures support.

## Running Locally

Open `docs/prototypes/index.html` directly in a browser or serve locally:

```sh
python3 -m http.server 8765 --directory docs/prototypes
```

## Validation

Run the automated zero-clutter, CLI naming, and core workflow coverage audit gate:

```sh
python3 docs/prototypes/prototype_audit.py
python3 docs/prototypes/prototype_audit.py --json
python3 -m unittest docs/prototypes/test_prototype_audit.py
```

The gate asserts `TOTAL: clutter=0, legacy_naming=0` and `10/10` (`100.0%`) core view coverage, failing with a non-zero exit code if decorative clutter, legacy CLI naming, missing workflow panels, or unshipped/unverified claims are reintroduced.

## Local-First Preview Scope

These prototypes run against realistic static JSON fixtures (`fixtures.js`) modeled on `ord` CLI output so they remain inspectable offline without a daemon or server. File formats are early developer preview drafts; offline verification reflects local-first cryptographic checks and makes no certification claims.
