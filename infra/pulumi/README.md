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

`infra/pulumi/index.ts` decouples `pqvcs-billing-service` Cloud Run, Artifact Registry, GCS, Secret Manager, and DNS resources behind `manageBillingService` (which defaults to `false` in both `index.ts` and `Pulumi.dev.yaml`) and treats `stitchApiUrl` as optional so WIF provisioning is never blocked before live Stitch publishing is configured. With `manageBillingService=false`, previewing and applying the `dev` stack provisions the protected `spannercg-free` Spanner instance, the dedicated least-privilege write service account (`spannercg-index-writer`), its GitHub OIDC binding for `Ordinality-Labs/ordinality` on `refs/heads/main`, and the non-secret `GCP_WIF_INDEX_SERVICE_ACCOUNT` GitHub Actions repository variable (plus `STITCH_API_URL` when `stitchApiUrl` is configured) via `@pulumi/github` — modifying zero `pqvcs-billing-service` resources:

```powershell
# Confirm billing resources stay decoupled during WIF provisioning (default: false):
pulumi config set manageBillingService false

# `wifPoolName` is already committed as a live non-secret value in `Pulumi.dev.yaml`:
#   projects/326379771857/locations/global/workloadIdentityPools/github-actions
# Override only if migrating to a different Workload Identity Pool:
# pulumi config set wifPoolName projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>

# Optional: set the verified HTTPS Stitch snapshot endpoint when enabling live `--update`
# publishing in `.github/workflows/stitch-loop-sync.yml` (when set, preview/up strictly
# rejects non-HTTPS, embedded credentials, or placeholder/localhost hosts; when unset,
# Pulumi skips `STITCH_API_URL` and exports `outStitchApiUrlConfigured=false`):
# pulumi config set stitchApiUrl https://<YOUR_STITCH_INGESTION_HOST>/v1/snapshots

# Authenticate `@pulumi/github` with a GitHub token that can write repository Actions variables
# (or set `pulumi config set --secret github:token <TOKEN>`):
$env:GITHUB_TOKEN = gh auth token

# Preview first with the baseline policy pack and confirm only WIF IAM and GitHub Actions
# variable resources change (zero `pqvcs-billing-service` Cloud Run, Artifact Registry, GCS,
# Secret Manager, or DNS resources):
pulumi preview --policy-pack policy

# Apply the decoupled WIF (and optional Stitch) GitHub Actions variable changes:
pulumi up --policy-pack policy
```

To deploy or update `pqvcs-billing-service` separately, explicitly opt in with `pulumi config set manageBillingService true` before running `pulumi preview --policy-pack policy` and `pulumi up --policy-pack policy`.

Two isolated Google Cloud service accounts and the optional Stitch endpoint are configured in GitHub Actions repository variables (keeping read-only status queries strictly separate from write indexing, and keeping `STITCH_API_KEY`, `github:token`, and Pulumi access tokens exclusively in GitHub Actions secrets — never in plaintext variables or tracked YAML):
- `GCP_WIF_PROVIDER`: full Workload Identity Provider resource name (`projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>/providers/<PROVIDER_ID>`).
- `GCP_WIF_INDEX_SERVICE_ACCOUNT` (managed by Pulumi): dedicated write service account (account ID `spannercg-index-writer` in project `ordinality-spannercg`, exported as `outSpannercgIndexServiceAccountEmail`), granted `roles/spanner.databaseUser` on `ordinality-spannercg` / `spannercg-free` (use `spannercgIndexSpannerRole=roles/spanner.databaseAdmin` only if initial graph database creation is required) and bound via `roles/iam.workloadIdentityUser` to `principal://iam.googleapis.com/<WIF_POOL>/subject/repo:Ordinality-Labs/ordinality:ref:refs/heads/main`. Used exclusively by `.github/workflows/spannercg-scip-index.yml` and incremental indexing in `.github/workflows/stitch-loop-sync.yml`.
- `GCP_WIF_SERVICE_ACCOUNT`: dedicated read-only service account restricted to SpannerCG status queries (`roles/spanner.databaseReader` on `spannercg-free`). Never granted Spanner database write permissions; used only by status queries in `.github/workflows/stitch-loop-sync.yml`.
- `STITCH_API_URL` (managed by Pulumi when `stitchApiUrl` is configured): optional verified non-placeholder `https://` Stitch snapshot ingestion endpoint.

Before merging fail-closed workflow changes (and immediately after running `pulumi up`), run the read-only verification command to confirm all required WIF GitHub Actions repository variables are present, well-formed, and keep read/write service accounts distinct (pass `--require-stitch-url` once live Stitch publishing is enabled):

```powershell
python3 scripts/automation/verify_wif_github_vars.py
python3 scripts/automation/verify_wif_github_vars.py --require-stitch-url
```

Automated CI delivery is handled by `.github/workflows/pulumi-delivery.yml`:
- Pull requests touching `infra/pulumi/**` run `pulumi preview --policy-pack policy` against the `dev` stack.
- Pushes to `main` touching `infra/pulumi/**` (and manual `workflow_dispatch` runs) execute `pulumi up --yes --policy-pack policy` inside the protected `pulumi-dev` GitHub Environment using least-privilege GCP Workload Identity Federation (`GCP_WIF_PROVIDER` + `GCP_WIF_PULUMI_SERVICE_ACCOUNT`) and scoped GitHub Actions variable write credentials (`PULUMI_GITHUB_TOKEN`), followed by a post-apply `scripts/automation/verify_wif_github_vars.py` verification step.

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
