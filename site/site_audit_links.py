"""External HTTP(S) link extraction and probing helpers for site/site_audit.py."""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

DEFAULT_EXTERNAL_LINK_TIMEOUT = 15.0


class _AnchorHrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.hrefs.append(value.strip())


def extract_worker_external_links(site_dir: Path) -> tuple[dict[str, set[str]], list[str]]:
    """Extract unique external HTTP(S) anchor URLs rendered across all Worker HTML routes."""
    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return {}, ["external link check: missing site/dist/worker.mjs (run `node site/build.mjs` first)"]

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/404.html', '/workbench/'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }));
  pages[route] = await res.text();
}
console.log(JSON.stringify({ pages }));
"""
    probe_proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_probe, str(worker_path)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return {}, [f"external link check: worker probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return {}, [f"external link check: worker probe emitted invalid JSON: {exc}"]

    url_routes: dict[str, set[str]] = {}
    for route, html in payload.get("pages", {}).items():
        parser = _AnchorHrefParser()
        parser.feed(html)
        parser.close()
        for href in parser.hrefs:
            if href.startswith("http://") or href.startswith("https://"):
                clean_url = href.split("#", 1)[0]
                url_routes.setdefault(clean_url, set()).add(route)
    return url_routes, []


def _probe_external_url(url: str, timeout: float) -> tuple[int | None, str | None]:
    """Check whether an external URL returns HTTP 200 (HEAD with GET fallback)."""
    headers = {"User-Agent": "ordinality-site-audit/1.0"}
    for attempt in range(2):
        status: int | None = None
        error_detail: str | None = None
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(url, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = int(resp.status)
                    error_detail = None
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                error_detail = f"HTTP {exc.code}"
            except urllib.error.URLError as exc:
                status = None
                error_detail = str(exc.reason)
            except OSError as exc:
                status = None
                error_detail = str(exc)

            if status == 200:
                return 200, None
            if method == "HEAD" and status in (403, 405, 501):
                continue
            break

        if status in (429, 500, 502, 503, 504) and attempt == 0:
            time.sleep(1.0)
            continue
        return status, error_detail
    return None, "unreachable"


def audit_external_links(
    site_dir: Path,
    *,
    timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
) -> list[str]:
    """Verify every external HTTP(S) anchor URL rendered in site/dist/worker.mjs returns HTTP 200."""
    url_routes, errors = extract_worker_external_links(site_dir)
    if errors:
        return errors

    probe = fetcher or _probe_external_url
    for url in sorted(url_routes):
        status, detail = probe(url, timeout)
        if status != 200:
            routes = ", ".join(sorted(url_routes[url]))
            reason = f"HTTP {status}" if status is not None else (detail or "request failed")
            errors.append(
                f"external link check: {url} returned {reason} (referenced on {routes})"
            )
    return errors


def audit_build_and_worker(site_dir: Path) -> list[str]:
    errors: list[str] = []
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return ["missing site/build.mjs"]

    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return ["site/dist/worker.mjs was not generated by site/build.mjs"]

    packaged_tokens = build_proc.stdout.strip().split()
    packaged_assets = (
        set(packaged_tokens[1:])
        if packaged_tokens and packaged_tokens[0] == "Packaged"
        else set()
    )
    worker_text = worker_path.read_text(encoding="utf-8")
    for forbidden in (
        "/workbench/Home.html",
        "/workbench/HowItWorks.html",
        "/workbench/TryIt.html",
    ):
        if forbidden in packaged_assets or f'"{forbidden}":[' in worker_text:
            errors.append(
                f"site/build.mjs packaged duplicate prototype HTML asset {forbidden}"
            )

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const errors = [];

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }));
  const text = await res.text();
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    xRobotsTag: res.headers.get('x-robots-tag') || '',
    text
  };
}

for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (r.xRobotsTag !== '') errors.push(`${route}: unexpected X-Robots-Tag ${r.xRobotsTag}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (!r.text.includes(`<link rel="canonical" href="https://ordinality.dev${route}">`)) errors.push(`${route}: missing canonical link`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (r.text.toLowerCase().includes('ordinality-labs.github.io')) errors.push(`${route}: references disabled GitHub Pages host`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
  if (!r.text.includes(`<meta property="og:url" content="https://ordinality.dev${route}">`)) {
    errors.push(`${route}: missing og:url meta tag`);
  }
  if (r.text.includes('name="robots" content="noindex"')) {
    errors.push(`${route}: indexable route must not emit noindex`);
  }
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');
for (const expectedTag of [
  '<link rel="canonical" href="https://ordinality.dev/workbench/">',
  '<meta name="description" content="',
  '<meta property="og:type" content="website">',
  '<meta property="og:site_name" content="Ordinality">',
  '<meta property="og:url" content="https://ordinality.dev/workbench/">',
  '<meta property="og:title" content="',
  '<meta property="og:description" content="',
  'href="/workbench/"',
  'href="/workbench/#action-log"',
  'href="/workbench/#working-copy"',
]) {
  if (!wbRoot.text.includes(expectedTag)) errors.push(`GET /workbench/: missing ${expectedTag}`);
}
if (!/<meta property="og:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted og:image meta tag');
}
if (wbRoot.text.includes('href="index.html"')) errors.push('GET /workbench/: unrewritten href="index.html"');
if (wbRoot.text.includes('href="index.html#')) errors.push('GET /workbench/: unrewritten href="index.html#');

const wbSlash = await check('/workbench', 'GET');
if (wbSlash.status !== 308 || wbSlash.location !== '/workbench/') {
  errors.push(`GET /workbench: expected 308 -> /workbench/, got ${wbSlash.status} -> ${wbSlash.location}`);
}

const wbIndex = await check('/workbench/index.html', 'GET');
if (wbIndex.status !== 308 || wbIndex.location !== '/workbench/') {
  errors.push(`GET /workbench/index.html: expected 308 -> /workbench/, got ${wbIndex.status} -> ${wbIndex.location}`);
}

const wbIndexQuery = await check('/workbench/index.html?foo=bar', 'GET');
if (wbIndexQuery.status !== 308 || wbIndexQuery.location !== '/workbench/?foo=bar') {
  errors.push(`GET /workbench/index.html?foo=bar: expected 308 -> /workbench/?foo=bar, got ${wbIndexQuery.status} -> ${wbIndexQuery.location}`);
}

const wbIndexHead = await check('/workbench/index.html', 'HEAD');
if (wbIndexHead.status !== 308 || wbIndexHead.location !== '/workbench/' || wbIndexHead.text.length !== 0) {
  errors.push(`HEAD /workbench/index.html: expected 308 -> /workbench/ with empty body, got ${wbIndexHead.status} -> ${wbIndexHead.location} (${wbIndexHead.text.length} bytes)`);
}

const homeRedirect = await check('/Home.html', 'GET');
if (homeRedirect.status !== 308 || homeRedirect.location !== '/workbench/#working-copy') {
  errors.push(`GET /Home.html: expected 308 -> /workbench/#working-copy, got ${homeRedirect.status} -> ${homeRedirect.location}`);
}

for (const [fromPath, expectedLocation] of [
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=audit', '/workbench/?ref=audit#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/TryIt.html', '/try/'],
]) {
  const getRedir = await check(fromPath, 'GET');
  if (getRedir.status !== 308 || getRedir.location !== expectedLocation || getRedir.xcto !== 'nosniff') {
    errors.push(`GET ${fromPath}: expected 308 -> ${expectedLocation}, got ${getRedir.status} -> ${getRedir.location}`);
  }
  const headRedir = await check(fromPath, 'HEAD');
  if (headRedir.status !== 308 || headRedir.location !== expectedLocation || headRedir.xcto !== 'nosniff' || headRedir.text.length !== 0) {
    errors.push(`HEAD ${fromPath}: expected 308 -> ${expectedLocation} with empty body, got ${headRedir.status} -> ${headRedir.location} (${headRedir.text.length} bytes)`);
  }
}

const wbCss = await check('/workbench/tokens.css', 'GET');
if (wbCss.status !== 200 || wbCss.ct !== 'text/css; charset=utf-8' || wbCss.xcto !== 'nosniff') {
  errors.push(`GET /workbench/tokens.css: unexpected response ${wbCss.status} ${wbCss.ct}`);
}

const wbJs = await check('/workbench/app.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.xcto !== 'nosniff') {
  errors.push(`GET /workbench/app.js: unexpected response ${wbJs.status} ${wbJs.ct}`);
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (nfGet.xRobotsTag !== 'noindex') errors.push(`GET 404: expected X-Robots-Tag: noindex, got ${nfGet.xRobotsTag}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (/\\{\\{\\w+\\}\\}/.test(nfGet.text)) errors.push('GET 404: unexpanded template placeholder');
if (!nfGet.text.includes('<meta name="robots" content="noindex">')) errors.push('GET 404: missing noindex robots meta tag');
if (nfGet.text.includes('rel="canonical"')) errors.push('GET 404: must not emit rel="canonical"');
if (nfGet.text.includes('og:')) errors.push('GET 404: must not emit og: tags');
if (nfGet.text.includes('twitter:')) errors.push('GET 404: must not emit twitter: tags');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.xRobotsTag !== 'noindex') errors.push(`HEAD 404: expected X-Robots-Tag: noindex, got ${nfHead.xRobotsTag}`);
if (nfHead.text.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.text.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);
if (direct404.xRobotsTag !== 'noindex') errors.push(`GET /404.html: expected X-Robots-Tag: noindex, got ${direct404.xRobotsTag}`);
if (!direct404.text.includes('<meta name="robots" content="noindex">')) errors.push('GET /404.html: missing noindex robots meta tag');
if (direct404.text.includes('rel="canonical"')) errors.push('GET /404.html: must not emit rel="canonical"');
if (direct404.text.includes('og:')) errors.push('GET /404.html: must not emit og: tags');
if (direct404.text.includes('twitter:')) errors.push('GET /404.html: must not emit twitter: tags');

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);

console.log(JSON.stringify({ errors }));
"""
    probe_proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_probe, str(worker_path)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return [f"worker runtime probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"worker runtime probe emitted invalid JSON: {exc}"]

    for err in payload.get("errors", []):
        errors.append(f"worker runtime: {err}")
    return errors
