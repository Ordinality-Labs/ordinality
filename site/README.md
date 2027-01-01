# Ordinality Site

Source for the public site at https://ordinality.dev/. The site is a small Cloudflare Worker assembled from static HTML, CSS, JavaScript, and image assets with no package dependencies.

## Build

Requires Node.js:

```sh
node build.mjs
```

This writes the deployable Worker script to `dist/worker.mjs` and static assets to `dist/public/`. Generated output and local Wrangler state are ignored by Git.

## Source layout

- `home.html`, `workflow.html`, `try.html`, `docs.html`, `status.html`, and `404.html` contain page content.
- `layout.html` provides the shared document shell and metadata tags.
- `site.css`, `site.js`, `ordinality-icon.svg`, and the per-route social cards (`social.jpg`, `social-*.jpg`) provide styling, client behavior, and visual assets, sharing canonical design tokens bundled from `docs/prototypes/tokens.css`.
- `social-cards.json`, `social-card-template.html`, and `generate_social_cards.py` define and deterministically render all 8 route-matched 1200x630 progressive JPEG social cards (keeping `social.jpg` as the default card served at `/assets/social.jpg` for `/` and mdBook documentation pages). Run `python3 site/generate_social_cards.py` after editing `social-cards.json` or `social-card-template.html`, or `python3 site/generate_social_cards.py --check` to verify freshness offline.
- `handler.mjs` serves the built route manifest via Cloudflare Workers Static Assets (`env.ASSETS.fetch`), canonical `308` HTTPS/host and path redirects, and styled HTML 404 responses with `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses, route-aware `Content-Security-Policy` (strict `script-src 'self'` and `style-src 'self'` with build-time SHA-256 hashes for the inlined `<script>` and `<style>` blocks across marketing, billing, and `/workbench/*` routes, with zero `'unsafe-inline'`), `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Robots-Tag: noindex` on 404 responses, strong `ETag`/`304` revalidation, and tiered `Cache-Control` headers (`public, max-age=31536000, immutable` for content-hashed static assets, `public, max-age=3600` for redirects, `no-cache` for HTML, discovery files, and unhashed asset aliases, and `no-store` for 404/405 responses).
- `build.mjs` emits all servable routes (including `404.html`, `robots.txt`, `sitemap.xml` with `<lastmod>` dates, `llms.txt`, and `llms-full.txt`) into `dist/public/` and writes a compact route manifest into `dist/worker.mjs`, defaulting `{{docs}}` to live repository docs (overridable via `DOCS_BASE_URL`) and `{{walkthrough}}` to `/workbench/`.
- `site_audit.py`, `live_audit.py`, `test_site_audit.py`, `live_parity.mjs`, `deploy_readiness.mjs`, `test_live_parity.py`, and `test_deploy_readiness.py` validate the Worker build, preview/format parity, install coverage, repository docs links, mobile CSS cascade ordering, 404 responses offline, pre-deploy Cloudflare credential/config/route readiness (`wrangler whoami`), opt-in `--check-external-links`, `--check-links`, and `--check-live` network probes, plus live SHA-256 route parity against `https://ordinality.dev/`.

## Deployment and live parity

Merges to `main` touching `site/**`, `docs/prototypes/**`, or `.github/workflows/site-deploy.yml` (and manual `workflow_dispatch` runs) trigger `.github/workflows/site-deploy.yml`, which runs the offline audit gate, generates `site/dist/wrangler.json` and runs the read-only pre-deploy readiness check (`node site/deploy_readiness.mjs`), deploys `dist/worker.mjs` together with `dist/public/` via Wrangler 4 Static Assets inside the `production-site` GitHub Environment, and runs `node site/live_parity.mjs` with bounded retries followed by `python3 site/site_audit.py --check-live`. A daily scheduled run also checks live route parity without deploying.

Manual `workflow_dispatch` runs accept a `dry_run` boolean input (default `false`). Setting `dry_run: true` skips the `wrangler deploy` publish step while still executing offline validation, the read-only pre-deploy readiness check (`node site/deploy_readiness.mjs --dry-run` to verify `production-site` credential presence, `wrangler whoami` token/account/scope authorization, generated `site/dist/wrangler.json` Static Assets settings, and `CLOUDFLARE_ROUTE_PATTERN` targeting `ordinality.dev` without mutating Cloudflare state), and live parity checks against `https://ordinality.dev/`.

Cloudflare account IDs, zone IDs, Worker bindings, DNS configuration, and deployment credentials are intentionally kept outside this repository in GitHub Environment secrets and variables.

### `production-site` GitHub Environment setup

Configure the `production-site` GitHub Environment in repository settings with:

- **Deployment branch policy**: Restrict deployments to the `main` branch only (replace any auto-created unprotected state).
- **Required secrets**:
  - `CLOUDFLARE_API_TOKEN`: Scoped Cloudflare API token with minimum-privilege permissions for `ordinality.dev`:
    - **Account — Workers Scripts: Edit** (scoped to the account hosting the site Worker)
    - **Zone — Workers Routes: Edit** (`Zone Routes: Edit`, scoped to the `ordinality.dev` zone)
  - `CLOUDFLARE_ACCOUNT_ID`: Target Cloudflare account ID.
- **Optional environment variables**:
  - `CLOUDFLARE_WORKER_NAME`: Overrides the default Worker name (`ordinality-site`).
  - `CLOUDFLARE_ROUTE_PATTERN`: Optional route pattern passed to `wrangler deploy --route` when routes are managed from CI.

### Credential rotation and verification

1. Create a new Cloudflare API token scoped only to **Workers Scripts: Edit** (account) and **Zone Routes: Edit** (`ordinality.dev` zone).
2. Update `CLOUDFLARE_API_TOKEN` (and `CLOUDFLARE_ACCOUNT_ID` if changing accounts) in the `production-site` GitHub Environment secrets.
3. Run `.github/workflows/site-deploy.yml` via `workflow_dispatch` from `main` with `dry_run: true` to confirm `node site/deploy_readiness.mjs --dry-run` passes credential, `wrangler whoami` account/scope, `wrangler.json`, and route checks without publishing a new Worker version (failures emit actionable step summaries and annotations without printing secret values).
4. Run `.github/workflows/site-deploy.yml` via `workflow_dispatch` from `main` with `dry_run: false` and confirm that `validate`, pre-deploy readiness, Wrangler deployment, `node site/live_parity.mjs`, and `python3 site/site_audit.py --check-live` all succeed (which also lets the existing `deploy-alert` job close any open deploy failure tracking issue).
5. Revoke the previous Cloudflare API token once the new deployment succeeds.
