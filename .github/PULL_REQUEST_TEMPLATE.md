## Summary

<!-- Briefly describe what changed, why, and link any related issue or discussion. -->

## Validation

- [ ] Ran `scripts/check.sh` (Linux/POSIX) or `pwsh scripts/check.ps1` (Windows), or noted below why a scoped check was used for non-Rust changes
- [ ] Formatting and whitespace checks pass (`cargo fmt --all -- --check`, `git diff --check`)
- [ ] Policy and hygiene checks pass (`pqvcs-build-firewall`, Clippy, `cargo deny`, `python3 scripts/privacy-guard.py`, `python3 scripts/naming-guard.py --strict-baseline`, `python3 scripts/check-action-pins.py`)
- [ ] Existing checks, Git hooks, and GitHub Actions SHA pins were preserved without weakening or skipping

## Preview honesty and naming

- [ ] Preserves preview honesty (local-first early developer preview; no server, daemon, or multi-user landing service; draft unfrozen file formats; no FIPS, CNSA 2.0, hardware-backed key, or cryptographic certification claims)
- [ ] Uses post-migration naming (`ord`, `Ordinality`, `.ord`, `refs/ord/`, `ord-change`) in new docs and templates
- [ ] Contains no vulnerability disclosures (use `SECURITY.md` / GitHub Security Advisories instead)
