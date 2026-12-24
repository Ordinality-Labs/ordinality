# Three-Column 1280px Action Log Workbench Prototype

A flat, high-density 1280px desktop workbench prototype mapping directly to Ordinality's `ord undo --run <prefix>` and `ord proof verify` workflows.

## Structure

- `index.html`: Three-column workbench shell (240px Left Rail, 460px Center Action Stream, 520px+ Right Detail Inspector).
- `styles.css`: Dependency-free flat styling (`#F8FAFC` canvas, `#FFFFFF` panels, 1px `#E2E8F0` borders, `#0F172A` ink, `#2151DA` cobalt accents; zero blur, drop shadows, or pulsing animations).
- `workbench.js`: Vanilla JS store synchronizing actor filter pills, interactive Delegation Tree filtering, selectable Action Log cards, inline `Preview Undo Run #8f2a` dry-run confirmation, unified monospace diff viewer, and structured Offline Proof verification.
- `prototype_audit.py`: Verifies zero forbidden decorative classes, zero legacy naming, and a direct-manipulation control ratio >= 80%.
- `test_workbench.py`: Playwright verification at `1280x800`.

## Running Checks

```sh
python3 docs/prototypes/action-log-workbench/prototype_audit.py
python3 docs/prototypes/action-log-workbench/test_workbench.py
```

To inspect locally in a browser:

```sh
python3 -m http.server 8000 --directory docs/prototypes/action-log-workbench
```
