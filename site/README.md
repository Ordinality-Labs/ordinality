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

Merges to `main` touching `site/**`, `docs/prototypes/**`, or `.github/workflows/site-deploy.yml` (and `workflow_dispatch`) trigger `.github/workflows/site-deploy.yml`: offline audits, `site/dist/wrangler.json` generation and `node site/deploy_readiness.mjs`, Wrangler 4 Static Assets deploy inside `production-site`, `node site/live_parity.mjs`, and `python3 site/site_audit.py --check-live`. A daily schedule checks live parity without deploying.

Manual `workflow_dispatch` accepts `dry_run` (default `false`); `dry_run: true` skips `wrangler deploy` while running offline validation, `node site/deploy_readiness.mjs --dry-run` (credentials, `wrangler whoami`, `wrangler.json`, and `CLOUDFLARE_ROUTE_PATTERN` without mutating Cloudflare), and live parity.

Cloudflare account IDs, zone IDs, Worker bindings, DNS config, and credentials stay outside this repo in GitHub Environment secrets/variables.

### `production-site` GitHub Environment setup

Configure `production-site` in repository settings:

- **Deployment branch policy**: Restrict deployments to `main` only.
- **Required secrets**:
  - `CLOUDFLARE_API_TOKEN`: Minimum-privilege token for `ordinality.dev` (**Account — Workers Scripts: Edit**, **Zone — Workers Routes: Edit** / `Zone Routes: Edit`).
  - `CLOUDFLARE_ACCOUNT_ID`: Target Cloudflare account ID.
- **Optional variables**: `CLOUDFLARE_WORKER_NAME` (default `ordinality-site`), `CLOUDFLARE_ROUTE_PATTERN` (optional `wrangler deploy --route`).

### Credential rotation and verification

1. Create a Cloudflare API token scoped to **Workers Scripts: Edit** (account) and **Zone Routes: Edit** (`ordinality.dev` zone).
2. Store `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in the `production-site` GitHub Environment secrets.
3. Enforce and verify the `main`-only branch policy and required secret names locally (`--verify` is strictly read-only and never reads secret values):
   ```sh
   python3 scripts/automation/production_site_env.py --sync-policy --dry-run
   python3 scripts/automation/production_site_env.py --sync-policy
   python3 scripts/automation/production_site_env.py --verify
   ```
4. Dispatch `.github/workflows/site-deploy.yml` from `main` with `dry_run: true` to confirm `deploy_readiness.mjs --dry-run` passes without publishing.
5. Dispatch `.github/workflows/site-deploy.yml` from `main` with `dry_run: false` and confirm deploy, `live_parity.mjs`, and `site_audit.py --check-live` succeed (auto-closing any open deploy alert issue).
6. Revoke the previous Cloudflare API token.
