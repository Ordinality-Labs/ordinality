#!/usr/bin/env python3
"""Unit tests for site/live_parity.mjs and .github/workflows/site-deploy.yml."""

from __future__ import annotations

import base64
import gzip
import http.server
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
LIVE_PARITY_SCRIPT = SITE_DIR / "live_parity.mjs"
BUILD_SCRIPT = SITE_DIR / "build.mjs"
WORKER_BUNDLE = SITE_DIR / "dist" / "worker.mjs"
DEPLOY_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "site-deploy.yml"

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


def _load_worker_assets() -> dict[str, _AssetEntry]:
    subprocess.run(["node", str(BUILD_SCRIPT)], cwd=str(REPO_ROOT), check=True, capture_output=True)
    source = WORKER_BUNDLE.read_text(encoding="utf-8")
    marker = "\nconst data="
    start = source.index(marker) + len(marker)
    end = source.index(";\nexport ", start)
    raw = json.loads(source[start:end])
    if isinstance(raw, dict) and "archive" in raw and "text" in raw:
        archive_bytes = gzip.decompress(base64.b64decode(raw["archive"])) if raw["archive"] else b""
        assets: dict[str, _AssetEntry] = {}
        for route, entry in raw["text"].items():
            mime = entry[0]
            body = archive_bytes[entry[1] : entry[1] + entry[2]]
            digest = entry[3] if len(entry) > 3 else ""
            immutable = bool(entry[4]) if len(entry) > 4 else False
            cache_control = NOT_FOUND_CC if route == "/404.html" else (IMMUTABLE_CC if immutable else REVALIDATED_CC)
            assets[route] = _AssetEntry(
                mime=mime,
                body=body,
                etag=f'"{digest}"' if digest else "",
                cache_control=cache_control,
            )
        binary_blobs = {
            digest: base64.b64decode(payload)
            for digest, payload in raw.get("blobs", {}).items()
        }
        for route, entry in raw.get("binary", {}).items():
            mime = entry[0]
            digest = entry[1]
            immutable = bool(entry[3]) if len(entry) > 3 else False
            assets[route] = _AssetEntry(
                mime=mime,
                body=binary_blobs[digest],
                etag=f'"{digest}"',
                cache_control=IMMUTABLE_CC if immutable else REVALIDATED_CC,
            )
        return assets
    if isinstance(raw, dict) and "blobs" in raw and "routes" in raw:
        blobs = {
            digest: gzip.decompress(base64.b64decode(entry[0]))
            for digest, entry in raw["blobs"].items()
        }
        return {
            route: _AssetEntry(
                mime=entry[0],
                body=blobs[entry[1]],
                etag=f'"{entry[1]}"',
                cache_control=NOT_FOUND_CC if route == "/404.html" else REVALIDATED_CC,
            )
            for route, entry in raw["routes"].items()
        }
    return {
        route: _AssetEntry(
            mime=mime,
            body=gzip.decompress(base64.b64decode(payload)),
            etag="",
            cache_control=NOT_FOUND_CC if route == "/404.html" else REVALIDATED_CC,
        )
        for route, (mime, payload) in raw.items()
    }


class _LocalWorkerServer:
    """Minimal HTTP server mirroring site/handler.mjs with injectable faults."""

    def __init__(self, assets: dict[str, _AssetEntry], overrides: dict | None = None) -> None:
        self.assets = assets
        self.overrides = overrides or {}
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
                    REDIRECTS[path]
                    if path in REDIRECTS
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
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    return

                if path != "/404.html" and path in server_ref.assets:
                    asset = server_ref.assets[path]
                    if _matches_if_none_match(self.headers.get("If-None-Match"), asset.etag):
                        self.send_response(304)
                        self.send_header("ETag", asset.etag)
                        self.send_header("Cache-Control", asset.cache_control)
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Referrer-Policy", "no-referrer")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", asset.mime)
                    self.send_header("ETag", asset.etag)
                    self.send_header("Cache-Control", asset.cache_control)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    self.wfile.write(asset.body)
                    return

                not_found = server_ref.assets["/404.html"]
                self.send_response(404)
                self.send_header("Content-Type", not_found.mime)
                self.send_header("Cache-Control", NOT_FOUND_CC)
                self.send_header("X-Robots-Tag", "noindex")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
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


class LiveParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets = _load_worker_assets()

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

    def test_full_parity_passes_against_local_worker_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["conditionalTotal"], report["totalRoutes"])
            self.assertEqual(report["conditionalPassed"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertEqual(report["expectedSitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 21)
            self.assertEqual(report["redirectsPassed"], 21)
            self.assertEqual(report["originRedirectsTotal"], 0)
            self.assertTrue(report["headersOk"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)
            self.assertIn(f"{report['totalRoutes']}/{report['totalRoutes']}", summary)
            self.assertIn("Conditional 304 probes", summary)
            self.assertIn("21/21", summary)
            self.assertIn("Security & cache headers", summary)

    def test_mismatched_route_hash_fails_and_writes_step_summary(self) -> None:
        overrides = {
            "/status/": (200, {"Content-Type": "text/html; charset=utf-8"}, b"<!doctype html><p>stale 65a673b8</p>"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
        overrides = {
            "/assets/tokens.css": (404, {"Content-Type": "text/plain; charset=utf-8"}, b"Not Found"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertTrue(any(f["path"] == "/assets/tokens.css" for f in report["failures"]))
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("`/assets/tokens.css`", summary)
            self.assertIn("status 404 != 200", summary)

    def test_bad_redirect_and_plain_text_404_fail(self) -> None:
        overrides = {
            "/Home.html": (302, {"Location": "/"}, b""),
            "/__live-parity-nonexistent-route__": (404, {"Content-Type": "text/plain"}, b"Not Found"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
        with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                immutable_asset.body,
            ),
            "/try/": (
                200,
                {
                    "Content-Type": revalidated_asset.mime,
                    "ETag": revalidated_asset.etag,
                    "Cache-Control": "public, max-age=60",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                revalidated_asset.body,
            ),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                asset.body,
            )

        with _LocalWorkerServer(self.assets, overrides={"/how-it-works/": ignore_inm}) as server:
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
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                not_found.body,
            ),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                b"",
            ),
            "/docs": (
                308,
                {
                    "Location": "/docs/",
                    "Cache-Control": "no-cache",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                b"",
            ),
            "/how-it-works/index.html": (404, {"Content-Type": "text/plain"}, b"Not Found"),
        }
        with _LocalWorkerServer(self.assets, overrides=overrides) as server:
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
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "no-referrer",
                    },
                    b"",
                )
            return (
                200,
                {
                    "Content-Type": asset.mime,
                    "ETag": weak_etag,
                    "Cache-Control": asset.cache_control,
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
                asset.body,
            )

        with _LocalWorkerServer(self.assets, overrides={"/": serve_weak_etag}) as server:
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

        with _LocalWorkerServer(self.assets, overrides={"/status/": flaky_status}) as server:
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
            "node site/live_parity.mjs",
            "GITHUB_STEP_SUMMARY",
        ):
            self.assertIn(expected, text, f"missing {expected!r} in site-deploy.yml")
        # Ensure no raw 32-hex Cloudflare account or zone IDs appear in the workflow.
        self.assertIsNone(
            re.search(r"(?:account_id|zone_id)\s*[:=]\s*['\"]?[0-9a-f]{32}", text, re.IGNORECASE)
        )


if __name__ == "__main__":
    unittest.main()
