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
- `handler.mjs` serves the built asset map, canonical `308` HTTPS/host and path redirects, and styled HTML 404 responses with `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` on HTTPS responses, `X-Robots-Tag: noindex` on 404 responses, and tiered `Cache-Control` headers (`public, max-age=86400, stale-while-revalidate=604800` for `/assets/*` and workbench `.css`/`.js`, `no-cache` for HTML and discovery files).
- `build.mjs` packages all routes (including `404.html`, `robots.txt`, `sitemap.xml` with `<lastmod>` dates, `llms.txt`, and `llms-full.txt`) into `dist/worker.mjs`.
- `site_audit.py` and `test_site_audit.py` validate the Worker build, preview/format parity, install coverage, repository docs links, mobile CSS cascade ordering, and 404 responses offline (with optional live external link verification via `--check-external-links`).

Cloudflare account IDs, zone IDs, Worker bindings, DNS configuration, and deployment credentials are intentionally kept outside this repository.
