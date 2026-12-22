# 1280px Web Prototypes

Zero-clutter 1280px HTML prototypes for Ordinality (`Home.html`, `HowItWorks.html`, `TryIt.html`), standardized on:

- Flat `#F8FAFC` canvas with opaque `#FFFFFF` panels
- Crisp 1px `#E2E8F0` hairline borders (zero `backdrop-blur*`, `animate-pulse-dot`, `bg-hero-aura`, or `shadow-2xl`)
- High-contrast `#0F172A` ink and `#2151DA` primary accent
- Post-migration `ord` CLI naming matching `crates/pqvcs-cli/src/main.rs` (`ord init`, `ord status`, `ord save`, `ord undo --run`, `ord log`, `ord proof verify`, `ord git sync`)

## Validation

Run the automated zero-clutter and CLI naming gate:

```sh
python3 docs/prototypes/prototype_audit.py
python3 -m unittest docs/prototypes/test_prototype_audit.py
```

The gate asserts `TOTAL: clutter=0, legacy_sor=0` and fails with a non-zero exit code if decorative clutter, legacy `sor` commands, or unshipped/unverified claims are reintroduced.
