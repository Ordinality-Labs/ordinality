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

Then run local syncs with dynamic secrets:
```powershell
pulumi env run ordinality/dev -- python scripts/stitch_loop_sync.py --update
```
