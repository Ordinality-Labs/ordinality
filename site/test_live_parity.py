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
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
LIVE_PARITY_SCRIPT = SITE_DIR / "live_parity.mjs"
BUILD_SCRIPT = SITE_DIR / "build.mjs"
WORKER_BUNDLE = SITE_DIR / "dist" / "worker.mjs"
PUBLIC_DIR = SITE_DIR / "dist" / "public"
DEPLOY_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "site-deploy.yml"

REDIRECTS = {
    "/Home.html": "/workbench/#working-copy",
    "/HowItWorks.html": "/how-it-works/",
    "/TryIt.html": "/try/",
    "/workbench/index.html": "/workbench/",
    "/workbench/Home.html": "/workbench/#working-copy",
    "/workbench/HowItWorks.html": "/how-it-works/",
    "/workbench/TryIt.html": "/try/",
}


def _route_to_public_path(route: str) -> Path:
    normalized = route.lstrip("/")
    if not normalized:
        return PUBLIC_DIR / "index.html"
    if normalized.endswith("/"):
        return PUBLIC_DIR / normalized / "index.html"
    return PUBLIC_DIR / normalized


def _load_worker_assets() -> tuple[dict[str, tuple[str, bytes]], dict[str, str]]:
    subprocess.run(["node", str(BUILD_SCRIPT)], cwd=str(REPO_ROOT), check=True, capture_output=True)
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            (
                "import { pathToFileURL } from 'node:url'; "
                "const m = await import(pathToFileURL(process.argv[1]).href); "
                "console.log(JSON.stringify({ routes: m.routes, assetRedirects: m.assetRedirects || {} }));"
            ),
            str(WORKER_BUNDLE),
        ],
        cwd=str(REPO_ROOT),
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(proc.stdout)
    routes: dict[str, str] = payload["routes"]
    asset_redirects: dict[str, str] = payload["assetRedirects"]
    assets = {
        route: (mime, _route_to_public_path(route).read_bytes())
        for route, mime in routes.items()
    }
    return assets, asset_redirects


class _LocalWorkerServer:
    """Minimal HTTP server mirroring site/handler.mjs with injectable faults."""

    def __init__(
        self,
        assets: dict[str, tuple[str, bytes]],
        overrides: dict | None = None,
        asset_redirects: dict[str, str] | None = None,
    ) -> None:
        self.assets = assets
        self.overrides = overrides or {}
        self.redirects = {**REDIRECTS, **(asset_redirects or {})}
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
                    override = override(count)
                if override is not None:
                    status, headers, body = override
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if path in server_ref.redirects or f"{path}/" in server_ref.assets:
                    location = server_ref.redirects.get(path, f"{path}/")
                    self.send_response(308)
                    self.send_header("Location", location)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.end_headers()
                    return

                asset_key = "/workbench/" if path == "/workbench/index.html" else path
                if asset_key != "/404.html" and asset_key in server_ref.assets:
                    mime, body = server_ref.assets[asset_key]
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                mime, body = server_ref.assets["/404.html"]
                self.send_response(404)
                self.send_header("Content-Type", mime)
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(body)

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
        cls.assets, cls.asset_redirects = _load_worker_assets()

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
            with _LocalWorkerServer(self.assets, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["totalRoutes"], 39)
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 5)
            self.assertEqual(report["redirectsPassed"], report["redirectsTotal"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)
            self.assertIn(f"{report['totalRoutes']}/{report['totalRoutes']}", summary)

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
