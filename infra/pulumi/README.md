# Ordinality Pulumi Setup Checklist

Everything is scaffolded locally—only installation, sign-in, and first import remain.

## 1. Install Pulumi CLI (Windows)
```powershell
winget install Pulumi.Pulumi
```

## 2. Sign in & install dependencies
```powershell
cd infra/pulumi
pulumi login
npm install
pulumi stack init dev
```

## 3. Adopt the existing SpannerCG free instance (no recreation)
```powershell
pulumi import gcp:spanner/instance:Instance spannercg-free ordinality-spannercg/spannercg-free
pulumi preview
```

## 4. Optional: Enable billing safety budget & ESC secrets
```powershell
pulumi config set billingAccountId 0128D6-5A1E26-C741E7
pulumi up

# Create ESC environment for Stitch Loop + SpannerCG secrets:
pulumi env init ordinality/dev
pulumi env set ordinality/dev --file esc/ordinality-dev.yaml
```

Then assemble a compact draft `ordinality.stitch.snapshot.v1` payload locally with ESC variables available for your sync workflow:
```powershell
pulumi env run ordinality/dev -- python3 scripts/automation/stitch_snapshot.py build --compact --spannercg-json path/to/spannercg-status.json --output snapshot.json
```

`infra/pulumi/esc/ordinality-dev.yaml` defines these ESC environment variables:
- `SPANNERCG_PROJECT` (`ordinality-spannercg`), `SPANNERCG_INSTANCE` (`spannercg-free`), `SPANNERCG_REPO_ID` (`Ordinality-Labs/ordinality`), and `SPANNERCG_IGNORE_FILE` (`.spannercgignore`): used by an external sync wrapper to index the repository while applying the tracked `.spannercgignore` exclusions (mirroring `.ignore` plus SpannerCG-only non-code exclusions so bundles, vectors, fixtures, lockfiles, and generated audit payloads are skipped), query SpannerCG status, and write the `--spannercg-json` input file (including `files`/`nodes`/`edges` and `references_resolved_pct`).
- `STITCH_API_KEY`: used only by an external sync wrapper when uploading the generated `snapshot.json` to Stitch; `scripts/automation/stitch_snapshot.py` is offline-only and never reads, logs, or embeds credentials.