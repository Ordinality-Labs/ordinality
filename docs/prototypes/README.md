# Ordinality 1280px Web & Core Workflow Prototypes

Zero-clutter 1280px HTML prototypes for Ordinality, standardized on the flat Ordinality Engineering Workbench token system:

- Flat `#F8FAFC` canvas with opaque `#FFFFFF` panels
- Crisp `1px #E2E8F0` hairline borders (zero gradients, drop shadows, blur overlays, or pulsing animations)
- High-contrast `#0F172A` ink and `#2151DA` primary accent
- Post-migration `ord` CLI naming matching `crates/pqvcs-cli/src/main.rs` (`ord init`, `ord status`, `ord save`, `ord undo --run`, `ord log`, `ord proof verify`, `ord git sync`)

## Home File-Diff Workbench & Onboarding Screens

- `Home.html` (`home-fixtures.js`, `home-workbench.js`): Coupled 1280px direct-manipulation workspace with Top Command Bar (`$ ord status --json`), 300px Working Copy with staging checkboxes, 940px inline unified diff with per-hunk `Stage Hunk` / `Revert Hunk` actions and live `ord` verb toolbar, and a clickable/scrubbable 1280px Action Graph & Timeline.
- `HowItWorks.html`, `TryIt.html`: Static 1280px zero-clutter screens for architecture walkthrough and quickstart commands.

## Core Workflow Prototype Suite (`index.html`) — Covered Core Views (5/5)

Self-contained, zero-dependency desktop interactive prototype suite (`index.html`, `styles.css`, `fixtures.js`, `app.js`) covering core `ord` CLI workflows:

1. **Action Log (`#action-log`)**: Chronological `ord log` history with actor filtering (`Human`, `Agent Runs`, `Git Bridge`), touched-path inspection, proof jump links, and `ord undo --dry-run` preview.
2. **Conflict Resolver (`#conflict-resolver`)**: 3-way `ord resolve --3way` workbench with conflict queue (`220px`), split `Base | Ours | Theirs` comparison, per-hunk `Keep Ours` / `Keep Theirs` / `Combine Both` actions, editable `Resolved Output Preview`, and inline `ord proof verify --offline` receipt pane (`340px`).
3. **Offline Proofs (`#offline-proofs`)**: Dedicated `ord proof verify --offline` and `ord proof show --json` inspector for local `.ocp` PCC proof bundles, Ed25519 signatures, BLAKE3 tree hashes, and local ACW warrant scopes.
4. **Git Bridge (`#git-bridge`)**: Colocated `.ord <-> .git` drift inspector (`260px` sync rail, `560px` parked/diverged revisions table, `420px` side-by-side `.git tree` vs `.ord tree` inspector and `ord git sync --dry-run` preview).
5. **Interactive CLI Command Drawer**: Live log of `ord` commands emitted by direct-manipulation actions across all views.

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

The gate asserts `TOTAL: clutter=0, legacy_sor=0` and `5/5` (`100.0%`) core view coverage, failing with a non-zero exit code if decorative clutter, legacy CLI naming, or unshipped/unverified claims are reintroduced.

## Local-First Preview Scope

These prototypes run against realistic static JSON fixtures (`fixtures.js`) modeled on `ord` CLI output so they remain inspectable offline without a daemon or server. File formats are early developer preview drafts; offline verification reflects local-first cryptographic checks and makes no certification claims.
