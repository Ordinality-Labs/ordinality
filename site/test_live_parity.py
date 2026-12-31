#!/usr/bin/env python3
"""Unit tests for site/live_parity.mjs and .github/workflows/site-deploy.yml."""

from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import deploy_alert_issue

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
LIVE_PARITY_SCRIPT = SITE_DIR / "live_parity.mjs"
HANDLER_SCRIPT = SITE_DIR / "handler.mjs"
ASSETS_SHIM_SCRIPT = SITE_DIR / "assets_shim.mjs"
BUILD_SCRIPT = SITE_DIR / "build.mjs"
WORKER_BUNDLE = SITE_DIR / "dist" / "worker.mjs"
PUBLIC_DIR = SITE_DIR / "dist" / "public"
DEPLOY_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "site-deploy.yml"

EXPECTED_REFERRER_POLICY = "strict-origin-when-cross-origin"
EXPECTED_CONTENT_TYPE_OPTIONS = "nosniff"

REDIRECTS = {
    "/Home.html": "/workbench/#working-copy",
    "/HowItWorks.html": "/how-it-works/",
    "/TryIt.html": "/try/",
    "/workbench/Home.html": "/workbench/#working-copy",
    "/workbench/HowItWorks.html": "/how-it-works/",
    "/workbench/TryIt.html": "/try/",
}

IMMUTABLE_CC = "public, max-age=31536000, immutable"
REVALIDATED_CC = "no-cache"
REDIRECT_CC = "public, max-age=3600"
NOT_FOUND_CC = "no-store"

@dataclass(frozen=True)
class _AssetEntry:
    mime: str
    body: bytes
    etag: str
    cache_control: str


def _matches_if_none_match(header_value: str | None, etag: str) -> bool:
    if not header_value or not etag:
        return False
    trimmed = header_value.strip()
    if trimmed == "*":
        return True
    for part in trimmed.split(","):
        token = part.strip()
        if token == etag or token == f"W/{etag}":
            return True
    return False


def _route_to_public_path(route: str) -> Path:
    normalized = route.lstrip("/")
    if not normalized:
        return PUBLIC_DIR / "index.html"
    if normalized.endswith("/"):
        return PUBLIC_DIR / normalized / "index.html"
    return PUBLIC_DIR / normalized


def _load_security_headers() -> dict[str, str]:
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            "import { pathToFileURL } from 'node:url'; "
            "const { SECURITY_HEADERS } = await import(pathToFileURL(process.argv[1]).href); "
            "console.log(JSON.stringify(SECURITY_HEADERS));",
            str(HANDLER_SCRIPT),
        ],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def _load_worker_assets() -> tuple[dict[str, _AssetEntry], dict[str, str]]:
    subprocess.run(["node", str(BUILD_SCRIPT)], cwd=str(REPO_ROOT), check=True, capture_output=True)
    source = WORKER_BUNDLE.read_text(encoding="utf-8")
    marker = "\nconst manifest="
    start = source.index(marker) + len(marker)
    end = source.index(";\nexport ", start)
    raw_manifest: dict[str, list[object]] = json.loads(source[start:end])
    assets: dict[str, _AssetEntry] = {}
    for route, entry in raw_manifest.items():
        mime = str(entry[0])
        digest = str(entry[2]) if len(entry) > 2 else ""
        immutable = bool(entry[3]) if len(entry) > 3 else False
        cache_control = NOT_FOUND_CC if route == "/404.html" else (IMMUTABLE_CC if immutable else REVALIDATED_CC)
        assets[route] = _AssetEntry(
            mime=mime,
            body=_route_to_public_path(route).read_bytes(),
            etag=f'"{digest}"' if digest else "",
            cache_control=cache_control,
        )
    redir_marker = "\nexport const assetRedirects="
    redir_start = source.index(redir_marker) + len(redir_marker)
    redir_end = source.index(";\nexport default ", redir_start)
    asset_redirects: dict[str, str] = json.loads(source[redir_start:redir_end])
    return assets, asset_redirects


class _LocalWorkerServer:
    """Minimal HTTP server mirroring site/handler.mjs with injectable faults."""

    def __init__(
        self,
        assets: dict[str, _AssetEntry],
        overrides: dict | None = None,
        asset_redirects: dict[str, str] | None = None,
        security_headers: dict[str, str] | None = None,
    ) -> None:
        self.assets = assets
        self.overrides = overrides or {}
        self.redirects = {**REDIRECTS, **(asset_redirects or {})}
        sec = security_headers or _load_security_headers()
        self.x_content_type_options = sec["xContentTypeOptions"]
        self.referrer_policy = sec["referrerPolicy"]
        self.request_counts: dict[str, int] = {}
        self._lock = threading.Lock()
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                with server_ref._lock:
                    count = server_ref.request_counts.get(path, 0) + 1
                    server_ref.request_counts[path] = count

                override = server_ref.overrides.get(path)
                if callable(override):
                    try:
                        override = override(count, self.headers)
                    except TypeError:
                        override = override(count)
                if override is not None:
                    status, headers, body = override
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                    return

                index_target = path[: -len("index.html")] if path.endswith("/index.html") else None
                redirect_target = (
                    server_ref.redirects[path]
                    if path in server_ref.redirects
                    else index_target
                    if index_target and index_target in server_ref.assets
                    else f"{path}/"
                    if f"{path}/" in server_ref.assets
                    else None
                )
                if redirect_target is not None:
                    self.send_response(308)
                    self.send_header("Location", redirect_target)
                    self.send_header("Cache-Control", REDIRECT_CC)
                    self.send_header("X-Content-Type-Options", server_ref.x_content_type_options)
                    self.send_header("Referrer-Policy", server_ref.referrer_policy)
                    self.end_headers()
                    return

                if path != "/404.html" and path in server_ref.assets:
                    asset = server_ref.assets[path]
                    if _matches_if_none_match(self.headers.get("If-None-Match"), asset.etag):
                        self.send_response(304)
                        self.send_header("ETag", asset.etag)
                        self.send_header("Cache-Control", asset.cache_control)
                        self.send_header("X-Content-Type-Options", server_ref.x_content_type_options)
                        self.send_header("Referrer-Policy", server_ref.referrer_policy)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", asset.mime)
                    self.send_header("ETag", asset.etag)
                    self.send_header("Cache-Control", asset.cache_control)
                    self.send_header("X-Content-Type-Options", server_ref.x_content_type_options)
                    self.send_header("Referrer-Policy", server_ref.referrer_policy)
                    self.end_headers()
                    self.wfile.write(asset.body)
                    return

                not_found = server_ref.assets["/404.html"]
                self.send_response(404)
                self.send_header("Content-Type", not_found.mime)
                self.send_header("Cache-Control", NOT_FOUND_CC)
                self.send_header("X-Robots-Tag", "noindex")
                self.send_header("X-Content-Type-Options", server_ref.x_content_type_options)
                self.send_header("Referrer-Policy", server_ref.referrer_policy)
                self.end_headers()
                self.wfile.write(not_found.body)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LocalWorkerServer:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


class _RealWorkerHttpServer:
    """Local HTTP server backed by the real built site/dist/worker.mjs and site/assets_shim.mjs."""

    _SERVER_SCRIPT = (
        "import http from 'node:http'; import { pathToFileURL } from 'node:url';\n"
        "const worker = (await import(pathToFileURL(process.argv[1]).href)).default;\n"
        "const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);\n"
        "const assetsEnv = createLocalAssetsEnv(process.argv[3]);\n"
        "const server = http.createServer(async (req, res) => {\n"
        "  try {\n"
        "    const url = `http://127.0.0.1:${server.address().port}${req.url || '/'}`;\n"
        "    const headers = new Headers();\n"
        "    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);\n"
        "    const workerRes = await worker.fetch(new Request(url, { method: req.method || 'GET', headers }), assetsEnv);\n"
        "    res.writeHead(workerRes.status, Object.fromEntries(workerRes.headers.entries()));\n"
        "    res.end(req.method === 'HEAD' ? undefined : Buffer.from(await workerRes.arrayBuffer()));\n"
        "  } catch (err) { res.writeHead(500); res.end(String(err)); }\n"
        "});\n"
        "server.listen(0, '127.0.0.1', () => process.stdout.write(`http://127.0.0.1:${server.address().port}\\n`));\n"
    )

    def __init__(self) -> None:
        self._proc: subprocess.Popen[str] | None = None
        self.origin = ""

    def __enter__(self) -> _RealWorkerHttpServer:
        self._proc = subprocess.Popen(
            ["node", "--input-type=module", "-e", self._SERVER_SCRIPT, str(WORKER_BUNDLE), str(ASSETS_SHIM_SCRIPT), str(PUBLIC_DIR)],
            cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline().strip()
        if not line.startswith("http://127.0.0.1:"):
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            self._proc.kill()
            raise RuntimeError(f"Failed to start real worker HTTP server: stdout={line!r}, stderr={stderr!r}")
        self.origin = line
        return self

    def __exit__(self, *_: object) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            for stream in (self._proc.stdout, self._proc.stderr):
                if stream:
                    stream.close()
            self._proc = None


class LiveParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets, cls.asset_redirects = _load_worker_assets()
        cls.security_headers = _load_security_headers()

    def _default_security_headers(self) -> dict[str, str]:
        return {
            "X-Content-Type-Options": self.security_headers["xContentTypeOptions"],
            "Referrer-Policy": self.security_headers["referrerPolicy"],
        }

    def _run_parity(
        self,
        origin: str,
        *,
        summary_path: Path | None = None,
        retries: int = 1,
        retry_delay_ms: int = 20,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            "node",
            str(LIVE_PARITY_SCRIPT),
            "--skip-build",
            "--origin",
            origin,
            "--retries",
            str(retries),
            "--retry-delay-ms",
            str(retry_delay_ms),
            "--json",
        ]
        if summary_path is not None:
            cmd.extend(["--step-summary", str(summary_path)])
        if extra_args:
            cmd.extend(extra_args)
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
        return subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, env=env, check=False)

    def test_full_parity_passes_against_real_built_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _RealWorkerHttpServer() as server:
                with urllib.request.urlopen(f"{server.origin}/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Referrer-Policy"), EXPECTED_REFERRER_POLICY)
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), EXPECTED_CONTENT_TYPE_OPTIONS)
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"], report["failures"])
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["conditionalTotal"], report["totalRoutes"])
            self.assertEqual(report["conditionalPassed"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertEqual(report["expectedSitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 28)
            self.assertEqual(report["redirectsPassed"], 28)
            self.assertEqual(report["originRedirectsTotal"], 0)
            self.assertTrue(report["headersOk"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)

    def test_www_origin_probing_gated_on_dns_and_flag(self) -> None:
        node_script = (
            "import assert from 'node:assert/strict'; import { pathToFileURL } from 'node:url';\n"
            "const { parseArgs, resolveNonCanonicalOrigins } = await import(pathToFileURL(process.argv[1]).href);\n"
            "assert.equal(parseArgs([]).checkWww, false); assert.equal(parseArgs(['--check-www']).checkWww, true);\n"
            "const enotfound = async () => { const e = new Error('ENOTFOUND'); e.code = 'ENOTFOUND'; throw e; };\n"
            "const resolved = async () => ({ address: '203.0.113.10', family: 4 });\n"
            "const allOrigins = ['http://ordinality.dev', 'http://www.ordinality.dev', 'https://www.ordinality.dev'];\n"
            "const skipped = await resolveNonCanonicalOrigins({ checkWww: false, lookup: enotfound });\n"
            "assert.deepEqual(skipped.origins, ['http://ordinality.dev']);\n"
            "assert.equal(skipped.warnings.length, 1); assert.match(skipped.warnings[0], /www\\.ordinality\\.dev.*ENOTFOUND.*--check-www/);\n"
            "const forced = await resolveNonCanonicalOrigins({ checkWww: true, lookup: enotfound });\n"
            "assert.deepEqual(forced.origins, allOrigins); assert.deepEqual(forced.warnings, []);\n"
            "const auto = await resolveNonCanonicalOrigins({ checkWww: false, lookup: resolved });\n"
            "assert.deepEqual(auto.origins, allOrigins); assert.deepEqual(auto.warnings, []);\n"
        )
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script, str(LIVE_PARITY_SCRIPT)],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")

    def test_full_parity_passes_against_local_worker_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["totalRoutes"], 42)
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["conditionalTotal"], report["totalRoutes"])
            self.assertEqual(report["conditionalPassed"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertEqual(report["expectedSitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 28)
            self.assertEqual(report["redirectsPassed"], 28)
            self.assertEqual(report["originRedirectsTotal"], 0)
            self.assertTrue(report["headersOk"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)
            self.assertIn(f"{report['totalRoutes']}/{report['totalRoutes']}", summary)
            self.assertIn("Conditional 304 probes", summary)
            self.assertIn("28/28", summary)
            self.assertIn("Security & cache headers", summary)

    def test_mismatched_route_hash_fails_and_writes_step_summary(self) -> None:
        overrides = {
            "/status/": (200, {"Content-Type": "text/html; charset=utf-8"}, b"<!doctype html><p>stale 65a673b8</p>"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertEqual(report["attempts"], 1)
            self.assertTrue(any(f["path"] == "/status/" and f["kind"] == "route" for f in report["failures"]))
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (FAIL)", summary)
            self.assertIn("**Attempts**: 1/1", summary)
            self.assertIn("`/status/`", summary)
            self.assertIn("sha256", summary)

    def test_missing_asset_fails_and_lists_route_in_step_summary(self) -> None:
        tokens_css = self.asset_redirects["/assets/tokens.css"]
        overrides = {
            tokens_css: (404, {"Content-Type": "text/plain; charset=utf-8"}, b"Not Found"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertTrue(any(f["path"] == tokens_css for f in report["failures"]))
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn(f"`{tokens_css}`", summary)
            self.assertIn("status 404 != 200", summary)

    def test_bad_redirect_and_plain_text_404_fail(self) -> None:
        overrides = {
            "/Home.html": (302, {"Location": "/"}, b""),
            "/__live-parity-nonexistent-route__": (404, {"Content-Type": "text/plain"}, b"Not Found"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertFalse(report["notFoundPassed"])
            kinds = {(f["kind"], f["path"]) for f in report["failures"]}
            self.assertIn(("redirect", "/Home.html"), kinds)
            self.assertIn(("not-found", "/__live-parity-nonexistent-route__"), kinds)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("`/Home.html`", summary)
            self.assertIn("missing <!doctype html>", summary)

    def test_missing_security_headers_fail(self) -> None:
        asset = self.assets["/docs/"]
        overrides = {
            "/docs/": (
                200,
                {
                    "Content-Type": asset.mime,
                    "ETag": asset.etag,
                    "Cache-Control": asset.cache_control,
                },
                asset.body,
            ),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
            proc = self._run_parity(server.origin)
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["headersOk"])
        route_failures = [f for f in report["failures"] if f["kind"] == "route" and f["path"] == "/docs/"]
        self.assertEqual(len(route_failures), 1, report["failures"])
        self.assertIn("X-Content-Type-Options", route_failures[0]["detail"])
        self.assertIn("Referrer-Policy", route_failures[0]["detail"])

    def test_wrong_cache_control_fails_for_immutable_and_revalidated_routes(self) -> None:
        immutable_route = next(route for route, asset in self.assets.items() if asset.cache_control == IMMUTABLE_CC)
        immutable_asset = self.assets[immutable_route]
        revalidated_asset = self.assets["/try/"]
        overrides = {
            immutable_route: (
                200,
                {
                    "Content-Type": immutable_asset.mime,
                    "ETag": immutable_asset.etag,
                    "Cache-Control": REVALIDATED_CC,
                    **self._default_security_headers(),
                },
                immutable_asset.body,
            ),
            "/try/": (
                200,
                {
                    "Content-Type": revalidated_asset.mime,
                    "ETag": revalidated_asset.etag,
                    "Cache-Control": "public, max-age=60",
                    **self._default_security_headers(),
                },
                revalidated_asset.body,
            ),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
            proc = self._run_parity(server.origin)
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["headersOk"])
        failed_paths = {f["path"]: f["detail"] for f in report["failures"] if f["kind"] == "route"}
        self.assertIn(immutable_route, failed_paths)
        self.assertIn("Cache-Control", failed_paths[immutable_route])
        self.assertIn("/try/", failed_paths)
        self.assertIn("Cache-Control", failed_paths["/try/"])

    def test_broken_304_handling_fails(self) -> None:
        asset = self.assets["/how-it-works/"]

        def ignore_inm(_count: int, headers) -> tuple[int, dict[str, str], bytes]:
            # Always return 200 even when If-None-Match is present.
            return (
                200,
                {
                    "Content-Type": asset.mime,
                    "ETag": asset.etag,
                    "Cache-Control": asset.cache_control,
                    **self._default_security_headers(),
                },
                asset.body,
            )

        with _LocalWorkerServer(
            self.assets,
            overrides={"/how-it-works/": ignore_inm},
            asset_redirects=self.asset_redirects,
        ) as server:
            proc = self._run_parity(server.origin)
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        cond_failures = [f for f in report["failures"] if f["kind"] == "conditional" and f["path"] == "/how-it-works/"]
        self.assertEqual(len(cond_failures), 1, report["failures"])
        self.assertIn("If-None-Match status 200 != 304", cond_failures[0]["detail"])

    def test_missing_404_robots_tag_and_wrong_cache_control_fail(self) -> None:
        not_found = self.assets["/404.html"]
        overrides = {
            "/__live-parity-nonexistent-route__": (
                404,
                {
                    "Content-Type": not_found.mime,
                    "Cache-Control": "no-cache",
                    **self._default_security_headers(),
                },
                not_found.body,
            ),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
            proc = self._run_parity(server.origin)
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        self.assertFalse(report["notFoundPassed"])
        self.assertFalse(report["headersOk"])
        nf_failures = [f for f in report["failures"] if f["kind"] == "not-found"]
        self.assertEqual(len(nf_failures), 1, report["failures"])
        self.assertIn("X-Robots-Tag", nf_failures[0]["detail"])
        self.assertIn("Cache-Control", nf_failures[0]["detail"])

    def test_drifted_derived_redirects_fail(self) -> None:
        overrides = {
            "/workbench/Home.html": (
                308,
                {
                    "Location": "/workbench/",
                    "Cache-Control": REDIRECT_CC,
                    **self._default_security_headers(),
                },
                b"",
            ),
            "/docs": (
                308,
                {
                    "Location": "/docs/",
                    "Cache-Control": "no-cache",
                    **self._default_security_headers(),
                },
                b"",
            ),
            "/how-it-works/index.html": (404, {"Content-Type": "text/plain"}, b"Not Found"),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides, asset_redirects=self.asset_redirects) as server:
            proc = self._run_parity(server.origin)
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertFalse(report["passed"])
        redirect_failures = {f["path"]: f["detail"] for f in report["failures"] if f["kind"] == "redirect"}
        self.assertIn("/workbench/Home.html", redirect_failures)
        self.assertIn("Location", redirect_failures["/workbench/Home.html"])
        self.assertIn("/docs", redirect_failures)
        self.assertIn("Cache-Control", redirect_failures["/docs"])
        self.assertIn("/how-it-works/index.html", redirect_failures)
        self.assertIn("status 404 != 308", redirect_failures["/how-it-works/index.html"])

    def test_weak_etag_equivalence_passes_for_edge_compression(self) -> None:
        asset = self.assets["/"]
        weak_etag = f"W/{asset.etag}"

        def serve_weak_etag(_count: int, headers) -> tuple[int, dict[str, str], bytes]:
            if _matches_if_none_match(headers.get("If-None-Match"), asset.etag):
                return (
                    304,
                    {
                        "ETag": weak_etag,
                        "Cache-Control": asset.cache_control,
                        **self._default_security_headers(),
                    },
                    b"",
                )
            return (
                200,
                {
                    "Content-Type": asset.mime,
                    "ETag": weak_etag,
                    "Cache-Control": asset.cache_control,
                    **self._default_security_headers(),
                },
                asset.body,
            )

        with _LocalWorkerServer(
            self.assets,
            overrides={"/": serve_weak_etag},
            asset_redirects=self.asset_redirects,
        ) as server:
            proc = self._run_parity(server.origin)
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertTrue(report["headersOk"])

    def test_bounded_retries_recover_after_transient_stale_response(self) -> None:
        def flaky_status(count: int):
            if count == 1:
                return (200, {"Content-Type": "text/html; charset=utf-8"}, b"<!doctype html><p>old</p>")
            return None

        with _LocalWorkerServer(
            self.assets,
            overrides={"/status/": flaky_status},
            asset_redirects=self.asset_redirects,
        ) as server:
            proc = self._run_parity(server.origin, retries=2, retry_delay_ms=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertEqual(report["attempts"], 2)

    def test_deploy_workflow_contract(self) -> None:
        self.assertTrue(DEPLOY_WORKFLOW.is_file(), "missing .github/workflows/site-deploy.yml")
        text = DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        for expected in (
            "branches: [main]",
            "'site/**'",
            "'docs/prototypes/**'",
            "'.github/workflows/site-deploy.yml'",
            "schedule:",
            "workflow_dispatch:",
            "contents: read",
            "cancel-in-progress: false",
            "name: production-site",
            "node site/build.mjs",
            "node site/smoke.mjs",
            "python3 site/site_audit.py",
            "python3 docs/prototypes/prototype_audit.py",
            "needs: validate",
            "secrets.CLOUDFLARE_API_TOKEN",
            "secrets.CLOUDFLARE_ACCOUNT_ID",
            "vars.CLOUDFLARE_WORKER_NAME",
            "wrangler",
            "site/dist/public",
            "run_worker_first: true",
            'html_handling: "none"',
            'binding: "ASSETS"',
            "node site/live_parity.mjs",
            "GITHUB_STEP_SUMMARY",
            "dry_run:",
            "type: boolean",
            "default: false",
            "inputs.dry_run",
            "::error title=Missing production-site deployment secret(s)::",
            "site/README.md",
            "deploy-alert:",
            "issues: write",
            "site/deploy_alert_issue.py",
            "needs.deploy.result",
            "needs.scheduled-parity.result",
        ):
            self.assertIn(expected, text, f"missing {expected!r} in site-deploy.yml")
        # Ensure no raw 32-hex Cloudflare account or zone IDs appear in the workflow.
        self.assertIsNone(
            re.search(r"(?:account_id|zone_id)\s*[:=]\s*['\"]?[0-9a-f]{32}", text, re.IGNORECASE)
        )

    def test_deploy_workflow_preflight_reports_specific_missing_secrets_without_leaking_values(self) -> None:
        text = DEPLOY_WORKFLOW.read_text(encoding="utf-8")
        match = re.search(
            r"(missing_secrets=\(\).*?exit 1\n\s+fi)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "missing per-secret pre-flight check in site-deploy.yml")
        preflight_script = "set -euo pipefail\n" + match.group(1)

        cases = [
            (
                {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_ACCOUNT_ID": ""},
                ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"],
                [],
            ),
            (
                {"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_ACCOUNT_ID": "dummy-account-secret-val"},
                ["CLOUDFLARE_API_TOKEN"],
                ["CLOUDFLARE_ACCOUNT_ID", "dummy-account-secret-val"],
            ),
            (
                {"CLOUDFLARE_API_TOKEN": "dummy-token-secret-val", "CLOUDFLARE_ACCOUNT_ID": ""},
                ["CLOUDFLARE_ACCOUNT_ID"],
                ["CLOUDFLARE_API_TOKEN", "dummy-token-secret-val"],
            ),
        ]
        for env_overrides, expected_present, expected_absent in cases:
            proc = subprocess.run(
                ["bash", "-c", preflight_script],
                env={"PATH": os.environ.get("PATH", ""), **env_overrides},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, f"expected non-zero exit for {env_overrides}")
            combined = proc.stdout + proc.stderr
            for token in expected_present:
                self.assertIn(token, combined)
            for token in expected_absent:
                self.assertNotIn(token, combined)

        ok_proc = subprocess.run(
            ["bash", "-c", preflight_script],
            env={
                "PATH": os.environ.get("PATH", ""),
                "CLOUDFLARE_API_TOKEN": "dummy-token",
                "CLOUDFLARE_ACCOUNT_ID": "dummy-account",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

    def test_deploy_workflow_preflight_writes_remediation_summary_and_annotation(self) -> None:
        match = re.search(r"(missing_secrets=\(\).*?exit 1\n\s+fi)", DEPLOY_WORKFLOW.read_text(encoding="utf-8"), re.DOTALL)
        self.assertIsNotNone(match, "missing per-secret pre-flight check in site-deploy.yml")
        preflight_script = "set -euo pipefail\n" + match.group(1)

        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "step-summary.md"
            proc = subprocess.run(
                ["bash", "-c", preflight_script],
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "CLOUDFLARE_API_TOKEN": "",
                    "CLOUDFLARE_ACCOUNT_ID": "super-secret-account-value",
                    "GITHUB_STEP_SUMMARY": str(summary_path),
                    "GITHUB_SERVER_URL": "https://github.com",
                    "GITHUB_REPOSITORY": "Ordinality-Labs/ordinality",
                    "GITHUB_SHA": "1c1761d34",
                },
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error title=Missing production-site deployment secret(s)::", proc.stdout)
            self.assertIn("CLOUDFLARE_API_TOKEN", proc.stdout)
            self.assertNotIn("super-secret-account-value", proc.stdout + proc.stderr)
            self.assertNotIn("CLOUDFLARE_ACCOUNT_ID", proc.stdout + proc.stderr)

            summary = summary_path.read_text(encoding="utf-8")
            for expected in ("CLOUDFLARE_API_TOKEN", "production-site", "site/README.md", "Workers Scripts: Edit", "Zone Routes: Edit", "dry_run: false"):
                self.assertIn(expected, summary)
            self.assertNotIn("super-secret-account-value", summary)
            self.assertNotIn("CLOUDFLARE_ACCOUNT_ID", summary)

            ok_summary = Path(tmp) / "ok-summary.md"
            ok_proc = subprocess.run(
                ["bash", "-c", preflight_script],
                env={"PATH": os.environ.get("PATH", ""), "CLOUDFLARE_API_TOKEN": "dummy-token", "CLOUDFLARE_ACCOUNT_ID": "dummy-account", "GITHUB_STEP_SUMMARY": str(ok_summary)},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertFalse(ok_summary.exists())

    def test_deploy_alert_issue_reconciles_failures_without_duplicates(self) -> None:
        calls: list[tuple[str, str, dict[str, object] | None]] = []

        def fake_request(method: str, url: str, *, token: str, payload=None):
            self.assertEqual(token, "fake-token")
            calls.append((method, url, payload))
            return {"number": 412} if method == "POST" and url.endswith("/issues") else {}

        repo, api = "Ordinality-Labs/ordinality", "https://api.github.com"
        marker = deploy_alert_issue.ISSUE_MARKER

        # 1. Initial deploy failure ignores PRs with the marker and creates one tracking issue.
        created = deploy_alert_issue.reconcile_alert_issue(
            repo, "failure", "skipped", api_url=api, token="fake-token", event_name="push", commit_sha="1c1761d34",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53038566993",
            list_open_issues_fn=lambda _u, *, token: [{"number": 99, "state": "open", "pull_request": {}, "body": marker}],
            request_fn=fake_request,
        )
        self.assertEqual((created.action, created.issue_numbers, created.failed_jobs), ("created", (412,), ("deploy",)))
        self.assertEqual([(m, u) for m, u, _ in calls], [("POST", f"{api}/repos/{repo}/issues")])
        body = str((calls[0][2] or {}).get("body", ""))
        for expected in (marker, "`deploy`", "site/README.md", "53038566993"):
            self.assertIn(expected, body)

        # 2. Subsequent scheduled-parity failure updates the canonical issue in-place (no duplicate).
        calls.clear()
        updated = deploy_alert_issue.reconcile_alert_issue(
            repo, "skipped", "failure", api_url=api, token="fake-token", event_name="schedule",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53038570000",
            list_open_issues_fn=lambda _u, *, token: [
                {"number": 412, "state": "open", "body": marker},
                {"number": 410, "state": "closed", "body": marker},
            ],
            request_fn=fake_request,
        )
        self.assertEqual((updated.action, updated.issue_numbers, updated.failed_jobs), ("updated", (412,), ("scheduled-parity",)))
        self.assertEqual([(m, u) for m, u, _ in calls], [("PATCH", f"{api}/repos/{repo}/issues/412")])
        self.assertIn("`scheduled-parity`", str((calls[0][2] or {}).get("body", "")))

        # 3. Subsequent healthy deploy run posts resolution comment and closes the open tracking issue.
        calls.clear()
        closed = deploy_alert_issue.reconcile_alert_issue(
            repo, "success", "skipped", api_url=api, token="fake-token", event_name="workflow_dispatch",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53038580000",
            list_open_issues_fn=lambda _u, *, token: [{"number": 412, "state": "open", "body": marker}],
            request_fn=fake_request,
        )
        self.assertEqual((closed.action, closed.issue_numbers), ("closed", (412,)))
        self.assertEqual([(m, u) for m, u, _ in calls], [
            ("POST", f"{api}/repos/{repo}/issues/412/comments"),
            ("PATCH", f"{api}/repos/{repo}/issues/412"),
        ])
        self.assertEqual((calls[1][2] or {}).get("state"), "closed")

        # 4. Healthy run with no open tracking issue is a no-op.
        calls.clear()
        noop = deploy_alert_issue.reconcile_alert_issue(
            repo, "success", "skipped", api_url=api, token="fake-token",
            list_open_issues_fn=lambda _u, *, token: [], request_fn=fake_request,
        )
        self.assertEqual((noop.action, calls), ("noop", []))

    def test_site_readme_documents_production_environment_and_rotation(self) -> None:
        readme_text = (SITE_DIR / "README.md").read_text(encoding="utf-8")
        for expected in (
            "production-site",
            "main",
            "CLOUDFLARE_API_TOKEN",
            "CLOUDFLARE_ACCOUNT_ID",
            "CLOUDFLARE_WORKER_NAME",
            "CLOUDFLARE_ROUTE_PATTERN",
            "Workers Scripts: Edit",
            "Zone Routes: Edit",
            "ordinality.dev",
            "dry_run",
            "Revoke",
        ):
            self.assertIn(expected, readme_text, f"missing {expected!r} in site/README.md")


if __name__ == "__main__":
    unittest.main()
