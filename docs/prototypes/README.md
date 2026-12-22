# Ordinality 1280px Core Workflow Prototype Suite

Self-contained, zero-dependency desktop interactive prototypes for core `ord` CLI workflows, built on the flat Ordinality Engineering Workbench token system (`#F8FAFC` canvas, `#FFFFFF` panels, `1px #E2E8F0` hairlines, `#0F172A` ink, `#2151DA` active accents).

## Covered Core Views (5/5)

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

Run the static prototype hygiene and coverage audit:

```sh
python3 docs/prototypes/prototype_audit.py
```

## Local-First Preview Scope

These prototypes run against realistic static JSON fixtures (`fixtures.js`) modeled on `ord` CLI output so they remain inspectable offline without a daemon or server. File formats are early developer preview drafts; offline verification reflects local-first cryptographic checks and makes no certification claims.
