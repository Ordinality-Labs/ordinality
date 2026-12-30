# Ordinality 1280px Web & Core Workflow Prototypes

Zero-clutter 1280px HTML prototypes for Ordinality, standardized on the flat Ordinality Engineering Workbench token system:

- Flat `#F8FAFC` canvas with opaque `#FFFFFF` panels
- Crisp `1px #E2E8F0` hairline borders (zero gradients, drop shadows, blur overlays, or pulsing animations)
- High-contrast `#0F172A` ink and `#2151DA` primary accent
- Post-migration `ord` CLI naming matching `crates/pqvcs-cli/src/main.rs` (`ord init`, `ord status`, `ord save`, `ord undo --run 8f2a`, `ord log`, `ord proof verify <bundle> --trust-anchors .ord/signers`, `ord git sync`)

## Home File-Diff Workbench & Onboarding Screens

- `Home.html`: Minimal zero-delay redirect to `index.html#working-copy` (which hosts the coupled 1280px Working Copy direct-manipulation workspace via `home-fixtures.js` and `home-workbench.js`).
- `HowItWorks.html`, `TryIt.html`: Static 1280px zero-clutter screens for architecture walkthrough and quickstart commands.

## Unified 1280px Offline Shell (`index.html`) — Covered Core Views (12/12)

Self-contained, zero-dependency, 100% offline desktop workbench (`index.html`, `tokens.css`, `styles.css`, `workbench-layout.css`, `walkthrough-chrome.css`, `pr-workbench.css`, `home-fixtures.js`, `hunk-selection.js`, `home-workbench.js`, `pr-fixtures.js`, `fixtures.js`, `app.js`, `pr-workbench.js`) consolidating Working Copy and all core `ord` CLI workflows under one persistent two-row navigation shell with URL hash routing (`#<view>?repo=<repo>&rev=<rev>`):

0. **Working Copy (`#working-copy`, default)**: Coupled 1280px direct-manipulation workspace with Top Command Bar (`$ ord status --json`), interactive CLI command drawer (`ord status`, `ord log`, `ord undo`, `ord proof verify <bundle> --trust-anchors .ord/signers`, replay/copy/filter/clear), 300px auto-snapshot Working Copy (no Git staging index), 940px inline unified diff with per-hunk selection (`ord save -p`, `ord split -p`, `ord squash -p`), `Revert Hunk` / `Restore Hunk` actions, live `ord` verb toolbar, and a clickable/scrubbable 1280px Action Graph & Timeline.
1. **Action Log (`#action-log`)**: Interactive three-column Action Log workbench (replaces the retired standalone `action-log-workbench/` shell) with Delegation Tree filtering, inline `ord undo --run 8f2a --dry-run` preview & confirmation controls, and a 3-tab inspector (`File Diffs`, `Offline Proof`, `Warrant Scope`).
2. **Conflict Resolver (`#conflict-resolver`)**: 3-way `ord resolve --show` workbench with conflict queue (`220px`), split `Base | Ours | Theirs` comparison, per-hunk `Keep Ours` (`ord resolve --take ours`) / `Keep Theirs` (`ord resolve --take theirs`) / `Combine Both` (`ord resolve --mark-resolved`) actions, editable `Resolved Output Preview`, and inline `ord proof verify <bundle> --trust-anchors .ord/signers` receipt pane (`340px`).
3. **Offline Proofs (`#offline-proofs`)**: Dedicated `ord proof verify <bundle> --trust-anchors .ord/signers --json` and `ord proof show <bundle> --json` inspector for local `.ocp` PCC proof bundles, composite ML-DSA-87 + ECDSA P-384 signatures, SHA-384 tree hashes, and local ACW warrant scopes.
4. **Git Bridge (`#git-bridge`)**: Colocated `.ord <-> .git` drift inspector (`260px` sync rail with `ord git sync`, `ord clone <url>`, and `ord pull` previews, `560px` parked/diverged revisions table via `ord log --all`, `420px` side-by-side `.git tree` vs `.ord tree` inspector with `ord git mapping`, `ord diff -r <rev>`, and `ord git sync`).
5. **Pull Requests (`#pr-workbench`)**: Dedicated 1280px multi-forge stacked PR/MR workbench (`ord pr list`, `ord pr view`, `ord pr create --stack --attach-proof --proof <path>`, `ord pr review`, `ord pr merge`, and read-only `ord rehearse inventory --json`) supporting GitHub (`gh`) and GitLab (`glab`) forge switching, `.ocp` proof bundle display, and live JSON CLI output.
5. **Rehearsal Matrix (`#rehearsal-matrix`)**: Read-only multi-candidate integration rehearsal (`ord rehearse inventory --json`, `ord rehearse pairs --base <rev> --json`) with a `220px` candidate rail (`pqvcs/rehearsal-inventory/v1`), central pairwise merge matrix (`pqvcs/rehearsal/v1`), right-hand conflict path and overlay-cap inspector, and bottom `ordinality.cli.v1` JSON strip.
6. **Agent Guardrails (`#agent-guardrails`)**: Agent run lifecycle and guardrail audit (`ord agent list`, `ord agent show <run> --stat`, `ord agent diff <run>`, `ord agent policy`, `ord agent close`) with status filters (`active`, `ended`, `closed`, `dead`), unified diff / file-stat toggle, layered scope and deny-path policy inspector, and dead-run close action.
7. **Op Diff & Evolog (`#op-diff-evolog`)**: Read-only operation history and change evolution (`ord op log`, `ord op show <op> --stat`, `ord op diff --from <op1> --to <op2> --stat`, `ord evolog --stat`, `ord redo`) with cross-operation branch and working-copy path deltas, redo simulation, and predecessor evolution timeline.
8. **Key Trust & Blame (`#key-trust-blame`)**: Local signer trust store, line attribution, and offline provenance (`ord key list`, `ord key trust <key-id>`, `ord key untrust <key-id>`, `ord blame <path>`, `ord provenance <revset> --format json`) with `--local` trust toggling, per-line signer blame table, and advisory Git metadata notice.
9. **Hosted Policy Gates (`#hosted-policy-gates`)**: Strictly local enrollment pins, signed policy import, and offline transfer gate (`ord hosted status`, `ord hosted preview`, `ord hosted policy-import <path> --dry-run`, `ord hosted enable-sync`, `ord hosted disable-sync`).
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

The gate asserts `TOTAL: clutter=0, legacy_naming=0`, `12/12` (`100.0%`) core view coverage, and `cli_family_prototype_coverage` backed by `load_ord_cli_schema()` with zero uncategorized multi-subcommand CLI families, failing with a non-zero exit code if decorative clutter, legacy CLI naming, missing workflow panels, uncategorized CLI families, external CDN assets, or unshipped/unverified claims are reintroduced.

## Local-First Preview Scope

These prototypes run against realistic static JSON fixtures (`fixtures.js`) modeled on `ord` CLI output so they remain inspectable offline without a daemon or server. File formats are early developer preview drafts; offline verification reflects local-first cryptographic checks and makes no certification claims.
