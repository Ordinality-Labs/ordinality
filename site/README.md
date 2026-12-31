# Ordinality Site

Source for the public site at https://ordinality.dev/. The site is a small Cloudflare Worker assembled from static HTML, CSS, JavaScript, and image assets with no package dependencies.

## Build

Requires Node.js:

```sh
node build.mjs
```

This writes the deployable Worker bundle to `dist/worker.mjs`. Generated output and local Wrangler state are ignored by Git.

## Source layout

- `home.html`, `workflow.html`, `try.html`, `docs.html`, `status.html`, and `404.html` contain page content.
- `layout.html` provides the shared document shell and metadata tags.
- `site.css`, `site.js`, `ordinality-icon.svg`, and `social.jpg` provide styling, client behavior, and visual assets, sharing canonical design tokens bundled from `docs/prototypes/tokens.css`.
- `handler.mjs` serves the built asset map, canonical `308` HTTPS/host and path redirects, and styled HTML 404 responses with `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses, route-aware `Content-Security-Policy` (strict `script-src 'self'` and `style-src 'self'` by default, with `style-src 'self' 'unsafe-inline'` scoped to `/workbench` and `/workbench/*`), `Permissions-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- `build.mjs` packages all routes (including `404.html`, `robots.txt`, and `sitemap.xml`) into `dist/worker.mjs` and defaults `{{docs}}` to live repository docs (overridable via `DOCS_BASE_URL`) and `{{walkthrough}}` to `/workbench/`.
- `site_audit.py`, `live_audit.py`, `test_site_audit.py`, `live_parity.mjs`, and `test_live_parity.py` validate the Worker build, preview/format parity, install coverage, repository docs links, mobile CSS cascade ordering, and 404 responses offline, with opt-in `--check-external-links`, `--check-links`, and `--check-live` network probes, plus live SHA-256 route parity against `https://ordinality.dev/`.

## Deployment and live parity

Merges to `main` touching `site/**` or `docs/prototypes/**` (and manual `workflow_dispatch` runs) trigger `.github/workflows/site-deploy.yml`, which runs the offline audit gate, deploys `dist/worker.mjs` to Cloudflare Workers inside the `production-site` GitHub Environment, and runs `node site/live_parity.mjs` with bounded retries. A daily scheduled run also checks live route parity without deploying.

Cloudflare account IDs, zone IDs, Worker bindings, DNS configuration, and deployment credentials are intentionally kept outside this repository in GitHub Environment secrets and variables.
