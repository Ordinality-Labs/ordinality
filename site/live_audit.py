#!/usr/bin/env python3
"""Live-site drift and external link reachability checks for ordinality.dev."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

LIVE_SITE_ORIGIN = "https://ordinality.dev"
DEFAULT_BILLING_ORIGIN = "https://billing.ordinality.dev"
BILLING_ROUTES: tuple[str, ...] = ("/pricing/", "/portal/")
LIVE_HTML_ROUTES: tuple[str, ...] = (
    "/",
    "/how-it-works/",
    "/try/",
    "/pricing/",
    "/portal/",
    "/docs/",
    "/status/",
    "/workbench/",
)
LIVE_ROUTES: tuple[str, ...] = (
    *LIVE_HTML_ROUTES,
    "/security/",
)
PREDEPLOY_LINK_ROUTES: tuple[str, ...] = LIVE_HTML_ROUTES
LIVE_LINK_ROUTES: tuple[str, ...] = LIVE_HTML_ROUTES
DEFAULT_TIMEOUT_SECONDS = 15.0
USER_AGENT = "ordinality-site-audit/1.0"

STALE_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("1.0 format approved", re.compile(r"1\.0\s+format\s+approved", re.IGNORECASE)),
    ("65a673b8", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    ("2026-12-20", re.compile(r"2026-12-20")),
)

Fetcher = Callable[[str, str, float], tuple[int, str, str]]
LinkChecker = Callable[[str], tuple[bool, str]]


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


class _BillingConfigParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.live_origins: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if "data-billing-mode" not in attr_map and "data-billing-api" not in attr_map:
            return
        mode = attr_map.get("data-billing-mode", "").lower()
        api_origin = attr_map.get("data-billing-api", "").rstrip("/")
        if mode == "live":
            self.live_origins.append(api_origin or DEFAULT_BILLING_ORIGIN)
        elif mode != "preview" and api_origin:
            self.live_origins.append(api_origin)


def extract_live_billing_origins(html: str) -> list[str]:
    """Return unique billing API origins when live billing is enabled on a page."""
    parser = _BillingConfigParser()
    parser.feed(html)
    parser.close()
    seen: set[str] = set()
    origins: list[str] = []
    for origin in parser.live_origins:
        if origin not in seen:
            seen.add(origin)
            origins.append(origin)
    return origins


def extract_external_links(html: str) -> list[str]:
    """Return unique external http(s) URLs from <a href=...> tags in document order."""
    parser = _AnchorHrefParser()
    parser.feed(html)
    parser.close()
    seen: set[str] = set()
    urls: list[str] = []
    for href in parser.hrefs:
        if not href.startswith(("http://", "https://")):
            continue
        # Strip fragment before deduplicating and probing.
        clean = href.split("#", 1)[0]
        if clean not in seen:
            seen.add(clean)
            urls.append(clean)
    return urls


def fetch_url(
    url: str,
    method: str = "GET",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[int, str, str]:
    """Fetch a URL and return (status_code, content_type, body_text)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return 0, "", f"unsupported URL scheme: {parsed.scheme!r}"

    req = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            ct = resp.headers.get("Content-Type", "")
            body = "" if method == "HEAD" else resp.read().decode("utf-8", errors="replace")
            return int(status), ct, body
    except urllib.error.HTTPError as exc:
        ct = exc.headers.get("Content-Type", "") if exc.headers else ""
        try:
            body = "" if method == "HEAD" else exc.read().decode("utf-8", errors="replace")
        except OSError:
            body = ""
        return int(exc.code), ct, body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, "", f"network error: {exc}"


def check_external_link(
    url: str,
    *,
    fetcher: Fetcher = fetch_url,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[bool, str]:
    """Verify an external URL returns HTTP 2xx (HEAD with GET fallback)."""
    status, _, detail = fetcher(url, "HEAD", timeout)
    if status in {400, 403, 405, 501}:
        status, _, detail = fetcher(url, "GET", timeout)
    if 200 <= status < 300:
        return True, f"HTTP {status}"
    if status == 0:
        return False, detail or "network error"
    return False, f"HTTP {status}"


def render_worker_routes(
    site_dir: Path,
    routes: tuple[str, ...] = PREDEPLOY_LINK_ROUTES,
) -> tuple[dict[str, str], list[str]]:
    """Render HTML routes from site/dist/worker.mjs via Node."""
    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        build_proc = subprocess.run(
            ["node", str(site_dir / "build.mjs")],
            cwd=str(site_dir.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        if build_proc.returncode != 0:
            detail = (build_proc.stderr or build_proc.stdout).strip()
            return {}, [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    node_script = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[3]);
const worker = workerMod.default;
const routes = JSON.parse(process.argv[4]);
const pages = {};
const errors = [];
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }), assetsEnv);
  if (res.status !== 200) {
    errors.push(`rendered route ${route} returned HTTP ${res.status}`);
    continue;
  }
  pages[route] = await res.text();
}
console.log(JSON.stringify({ pages, errors }));
"""
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_script,
            str(worker_path),
            str(site_dir / "assets_shim.mjs"),
            str(site_dir / "dist" / "public"),
            json.dumps(list(routes)),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return {}, [f"worker render probe failed (exit {proc.returncode}): {detail}"]

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {}, [f"worker render probe emitted invalid JSON: {exc}"]

    return payload.get("pages", {}), payload.get("errors", [])


def audit_rendered_external_links(
    site_dir: Path,
    *,
    routes: tuple[str, ...] = PREDEPLOY_LINK_ROUTES,
    link_checker: LinkChecker = check_external_link,
) -> list[str]:
    """Verify every external link rendered on public HTML routes returns HTTP 2xx."""
    pages, errors = render_worker_routes(site_dir, routes=routes)
    if errors:
        return errors

    url_sources: dict[str, list[str]] = {}
    for route, html in pages.items():
        for url in extract_external_links(html):
            url_sources.setdefault(url, []).append(route)

    findings: list[str] = []
    for url, source_routes in url_sources.items():
        ok, detail = link_checker(url)
        if not ok:
            route_list = ", ".join(source_routes)
            findings.append(f"rendered link {url} (on {route_list}) returned non-2xx: {detail}")
    return findings


def audit_live_site(
    origin: str = LIVE_SITE_ORIGIN,
    *,
    fetcher: Fetcher = fetch_url,
    link_checker: LinkChecker | None = None,
    check_external_links: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> list[str]:
    """Audit live ordinality.dev routes for stale content, 404 handling, and broken links."""
    base = origin.rstrip("/")
    checker = link_checker or (lambda url: check_external_link(url, fetcher=fetcher, timeout=timeout))
    findings: list[str] = []
    fetched: dict[str, tuple[int, str, str]] = {}

    for route in LIVE_ROUTES:
        fetched[route] = fetcher(f"{base}{route}", "GET", timeout)

    # 1. Check HTTP 200 HTML routes.
    for route in LIVE_HTML_ROUTES:
        status, ct, body = fetched[route]
        if status != 200:
            detail = f" ({body})" if status == 0 and body else ""
            findings.append(f"live {base}{route}: expected HTTP 200, got HTTP {status}{detail}")
            continue
        if "text/html" not in ct.lower():
            findings.append(f"live {base}{route}: expected text/html Content-Type, got {ct!r}")

    # 2. Check /status/ for stale Dec 2026 snapshot markers.
    status_code, _, status_body = fetched["/status/"]
    if status_code == 200:
        for label, pattern in STALE_STATUS_PATTERNS:
            if pattern.search(status_body):
                findings.append(f"live {base}/status/: contains stale marker {label!r}")

    # 3. Check /try/ for required --trust-anchors snippet.
    try_code, _, try_body = fetched["/try/"]
    if try_code == 200 and "--trust-anchors" not in try_body:
        findings.append(f"live {base}/try/: missing required '--trust-anchors' flag in verify snippet")

    # 4. Check /docs/ does not link to disabled GitHub Pages.
    docs_code, _, docs_body = fetched["/docs/"]
    if docs_code == 200 and "ordinality-labs.github.io" in docs_body.lower():
        findings.append(f"live {base}/docs/: contains disabled GitHub Pages URL (ordinality-labs.github.io)")

    # 5. Check /security/ returns styled HTML 404 (not plain-text 404).
    sec_code, sec_ct, sec_body = fetched["/security/"]
    if sec_code != 404:
        detail = f" ({sec_body})" if sec_code == 0 and sec_body else ""
        findings.append(f"live {base}/security/: expected HTTP 404, got HTTP {sec_code}{detail}")
    else:
        if "text/html" not in sec_ct.lower():
            findings.append(
                f"live {base}/security/: expected styled text/html 404, got Content-Type {sec_ct!r}"
            )
        if "<!doctype html>" not in sec_body.lower():
            findings.append(
                f"live {base}/security/: expected styled HTML 404 document, got plain-text body"
            )

    # 6. Probe billing /healthz whenever live checkout or portal billing is enabled.
    billing_origin_routes: dict[str, list[str]] = {}
    for route in BILLING_ROUTES:
        code, _, body = fetched[route]
        if code != 200:
            continue
        for billing_origin in extract_live_billing_origins(body):
            billing_origin_routes.setdefault(billing_origin, []).append(route)
    for billing_origin, source_routes in billing_origin_routes.items():
        healthz_url = f"{billing_origin.rstrip('/')}/healthz"
        status, _, detail_body = fetcher(healthz_url, "GET", timeout)
        if status != 200:
            detail = f" ({detail_body})" if status == 0 and detail_body else ""
            route_list = ", ".join(source_routes)
            findings.append(
                f"live billing health check {healthz_url} (enabled on {route_list}): "
                f"expected HTTP 200, got HTTP {status}{detail}"
            )

    # 7. Probe rendered external links on live HTML pages.
    if check_external_links:
        url_sources: dict[str, list[str]] = {}
        for route in LIVE_LINK_ROUTES:
            code, _, body = fetched[route]
            if code != 200:
                continue
            for url in extract_external_links(body):
                url_sources.setdefault(url, []).append(route)

        for url, source_routes in url_sources.items():
            ok, detail = checker(url)
            if not ok:
                route_list = ", ".join(source_routes)
                findings.append(f"live external link {url} (on {route_list}) returned non-2xx: {detail}")

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live-site drift and external link checks against ordinality.dev."
    )
    parser.add_argument(
        "--origin",
        default=LIVE_SITE_ORIGIN,
        help=f"Site origin to audit (default: {LIVE_SITE_ORIGIN}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit findings as a JSON array on stdout.",
    )
    args = parser.parse_args(argv)
    findings = audit_live_site(origin=args.origin)
    if args.json:
        print(json.dumps(findings))
    else:
        for finding in findings:
            print(finding, file=sys.stderr)
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
