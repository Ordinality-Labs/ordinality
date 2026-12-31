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

## 4. Provision WIF Service Accounts & GitHub Actions Variables

`infra/pulumi/index.ts` provisions the dedicated least-privilege write service account (`spannercg-index-writer`), unconditionally binds it to GitHub OIDC for `Ordinality-Labs/ordinality` on `refs/heads/main`, and manages the non-secret `GCP_WIF_INDEX_SERVICE_ACCOUNT` and `STITCH_API_URL` GitHub Actions repository variables via `@pulumi/github`:

```powershell
# Required: set the GCP Workload Identity Pool resource path (preview/up fails if missing):
pulumi config set wifPoolName projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>

# Recommended: set the verified HTTPS Stitch snapshot endpoint so Pulumi manages `STITCH_API_URL`
# and Stitch Loop Sync transitions from --dry-run fallback to live --update publishing:
pulumi config set stitchApiUrl https://<YOUR_STITCH_INGESTION_HOST>/v1/snapshots

# Authenticate `@pulumi/github` with a GitHub token that can write repository Actions variables
# (or set `pulumi config set --secret github:token <TOKEN>`):
$env:GITHUB_TOKEN = gh auth token
pulumi up
```

Two isolated Google Cloud service accounts and the Stitch endpoint are configured in GitHub Actions repository variables (keeping read-only status queries strictly separate from write indexing, and keeping `STITCH_API_KEY` exclusively in GitHub Actions secrets — never in plaintext variables or tracked YAML):
- `GCP_WIF_PROVIDER`: full Workload Identity Provider resource name (`projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>/providers/<PROVIDER_ID>`).
- `GCP_WIF_INDEX_SERVICE_ACCOUNT` (managed by Pulumi): dedicated write service account (account ID `spannercg-index-writer` in project `ordinality-spannercg`, exported as `outSpannercgIndexServiceAccountEmail`), granted `roles/spanner.databaseUser` on `ordinality-spannercg` / `spannercg-free` (use `spannercgIndexSpannerRole=roles/spanner.databaseAdmin` only if initial graph database creation is required) and bound via `roles/iam.workloadIdentityUser` to `principal://iam.googleapis.com/<WIF_POOL>/subject/repo:Ordinality-Labs/ordinality:ref:refs/heads/main`. Used exclusively by `.github/workflows/spannercg-scip-index.yml` and incremental indexing in `.github/workflows/stitch-loop-sync.yml`.
- `GCP_WIF_SERVICE_ACCOUNT`: dedicated read-only service account restricted to SpannerCG status queries (`roles/spanner.databaseReader` on `spannercg-free`). Never granted Spanner database write permissions; used only by status queries in `.github/workflows/stitch-loop-sync.yml`.
- `STITCH_API_URL` (managed by Pulumi when `stitchApiUrl` is configured): verified non-placeholder `https://` Stitch snapshot ingestion endpoint.

Before merging fail-closed workflow changes (or after running `pulumi up`), run the read-only verification command to confirm all four GitHub Actions repository variables are present, well-formed, and keep read/write service accounts distinct:

```powershell
python3 scripts/automation/verify_wif_github_vars.py
```

Both `.github/workflows/spannercg-scip-index.yml` and `.github/workflows/stitch-loop-sync.yml` fail closed on `main` pushes when required SpannerCG indexing or status credentials are missing. To detect deleted, malformed, or non-separated repository variables before they break `main`, `.github/workflows/wif-vars-drift.yml` runs `scripts/automation/verify_wif_github_vars.py` on a daily schedule, on `main` pushes touching WIF/Pulumi configuration, and via manual `workflow_dispatch` with read-only permissions.

## 5. Optional: Enable billing safety budget & ESC secrets
```powershell
pulumi config set billingAccountId 0128D6-5A1E26-C741E7
pulumi up

# Create ESC environment for Stitch Loop + SpannerCG defaults:
pulumi env init ordinality/dev
pulumi env set ordinality/dev --file esc/ordinality-dev.yaml
```

Then run the tracked Stitch Loop sync runner locally with ESC secrets (use `--dry-run` to validate without publishing, or `--update` to publish to Stitch):
```powershell
pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py --dry-run
pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py --update
```

For offline local verification without live SpannerCG credentials, supply a pre-fetched status JSON file:
```powershell
python3 scripts/stitch_loop_sync.py --dry-run --spannercg-json path/to/spannercg-status.json --telemetry-out telemetry.json
```

`infra/pulumi/esc/ordinality-dev.yaml` tracks only non-secret SpannerCG defaults (so `scripts/automation/stitch_snapshot.py check` emits zero placeholder warnings), while `infra/pulumi/esc/ordinality-dev.example.yaml` provides a copy-and-fill template for optional local endpoint and secret overrides:
- `SPANNERCG_PROJECT` (`ordinality-spannercg`), `SPANNERCG_INSTANCE` (`spannercg-free`), `SPANNERCG_REPO_ID` (`Ordinality-Labs/ordinality`), and `SPANNERCG_IGNORE_FILE` (`.spannercgignore`): tracked in `infra/pulumi/esc/ordinality-dev.yaml` and used by `scripts/stitch_loop_sync.py` to query SpannerCG status (including `files`/`nodes`/`edges` and `references_resolved_pct`) and pass the validated status block to `scripts/automation/stitch_snapshot.py`. Repository indexing by `@google-cloud/spannercg` reads exclusion patterns from root `spannercg.json` (`exclude`), while `.spannercgignore` remains synced (enforced by CI hygiene tests) for legacy HTTP API mode via `SPANNERCG_IGNORE_FILE` so bundles, vectors, fixtures, lockfiles, prototypes, archived milestones, and generated audit payloads stay excluded.
- `SPANNERCG_API_URL`: optional HTTPS endpoint queried by `scripts/stitch_loop_sync.py` for legacy HTTP API status checks (shown as a placeholder only in `infra/pulumi/esc/ordinality-dev.example.yaml`; in CI, `.github/workflows/stitch-loop-sync.yml` resolves `secrets.SPANNERCG_API_URL || vars.SPANNERCG_API_URL` and defaults to keyless WIF CLI mode when unset).
- `STITCH_API_KEY`: used only by `scripts/stitch_loop_sync.py --update` when publishing the compact `ordinality.stitch.snapshot.v1` payload to Stitch (redacted from all logs/telemetry and stripped from subprocess environments). `scripts/automation/stitch_snapshot.py` remains strictly offline-only and never reads, logs, or embeds credentials.
- `STITCH_API_URL`: verified `https://` snapshot ingestion endpoint required by `scripts/stitch_loop_sync.py --update` (shown as a placeholder only in `infra/pulumi/esc/ordinality-dev.example.yaml`; in CI, `.github/workflows/stitch-loop-sync.yml` resolves `secrets.STITCH_API_URL || vars.STITCH_API_URL` and decouples Stitch publishing from SpannerCG indexing/status so `main` pushes run SpannerCG indexing, status validation, and `--dry-run` telemetry when unset, then automatically switch to `--update` once both `STITCH_API_URL` and `STITCH_API_KEY` are configured).

Automated post-merge syncs on `main`, daily freshness checks, and manual runs are handled by `.github/workflows/stitch-loop-sync.yml`, and SCIP index publishing is handled by `.github/workflows/spannercg-scip-index.yml`.
