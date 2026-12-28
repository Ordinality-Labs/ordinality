# Ordinality Site

Source for the public site at https://ordinality.dev/. The site is a small Cloudflare Worker assembled from static HTML, CSS, JavaScript, and image assets with no package dependencies.

## Build

Requires Node.js:

```sh
node build.mjs
```

This writes the deployable Worker bundle to `dist/worker.mjs`. Generated output and local Wrangler state are ignored by Git.

## Source layout

- `home.html`, `workflow.html`, `try.html`, `docs.html`, and `status.html` contain page content.
- `layout.html` provides the shared document shell and metadata tags.
- `site.css`, `site.js`, `limit.js`, `ordinality-icon.svg`, and `social.jpg` provide styling, client behavior, and visual assets.
- `handler.mjs` serves the built asset map and redirects with `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- `build.mjs` packages all 12 routes (including `robots.txt` and `sitemap.xml`) into `dist/worker.mjs`.

Cloudflare account IDs, zone IDs, Worker bindings, DNS configuration, and deployment credentials are intentionally kept outside this repository.
