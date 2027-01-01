#!/usr/bin/env python3
"""Unit tests for site/live_parity.mjs and .github/workflows/site-deploy.yml."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import deploy_alert_issue
from live_parity_test_support import (
    BUILD_SCRIPT,
    HANDLER_SCRIPT,
    IMMUTABLE_CC,
    NOT_FOUND_CC,
    PUBLIC_DIR,
    REDIRECT_CC,
    REDIRECTS,
    REPO_ROOT,
    REVALIDATED_CC,
    SITE_DIR,
    WORKER_BUNDLE,
    _AssetEntry,
    _csp_for_path,
    _load_security_headers,
    _load_worker_assets,
    _LocalWorkerServer,
    _matches_if_none_match,
    _route_to_public_path,
)

LIVE_PARITY_SCRIPT = SITE_DIR / "live_parity.mjs"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
DEPLOY_WORKFLOW = WORKFLOWS_DIR / "site-deploy.yml"
SITE_AUDIT_WORKFLOW = WORKFLOWS_DIR / "site-audit.yml"
CHECK_WORKFLOW = WORKFLOWS_DIR / "check.yml"
STOREFRONT_DRIFT_WORKFLOW = WORKFLOWS_DIR / "storefront-drift.yml"
STOREFRONT_SYNC_WORKFLOW = WORKFLOWS_DIR / "storefront-sync.yml"
SITE_BUILD_INVOCATION_RE = re.compile(
    r"(?:node\s+site/build\.mjs|python3\s+(?:site/site_audit\.py|scripts/automation/(?:site_audit|storefront_audit)\.py))"
)


def _extract_job_block(workflow_text: str, job_name: str) -> str:
    pattern = rf"^  {re.escape(job_name)}:\n(.*?)(?=\n  [A-Za-z0-9_-]+:\n|\Z)"
    match = re.search(pattern, workflow_text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"missing job {job_name!r} in workflow"
    return match.group(1)


def _extract_checkout_with_block(job_block: str) -> str:
    match = re.search(
        r"- uses:\s*actions/checkout@[^\n]+\n\s+with:\n((?:\s{10,}[^\n]+\n)+)",
        job_block,
    )
    assert match is not None, "missing actions/checkout with: block"
    return match.group(1)


class LiveParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets, cls.asset_redirects = _load_worker_assets()
        cls.security_headers = _load_security_headers()

    def _default_security_headers(self, path: str = "/") -> dict[str, str]:
        return {
            "Content-Security-Policy": _csp_for_path(self.security_headers, path),
            "Permissions-Policy": str(self.security_headers["permissionsPolicy"]),
            "X-Frame-Options": str(self.security_headers["xFrameOptions"]),
            "X-Content-Type-Options": str(self.security_headers["xContentTypeOptions"]),
            "Referrer-Policy": str(self.security_headers["referrerPolicy"]),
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

    def test_full_parity_passes_against_local_worker_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with _LocalWorkerServer(self.assets, asset_redirects=self.asset_redirects) as server:
                proc = self._run_parity(server.origin, summary_path=summary_path)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["totalRoutes"], 57)
            self.assertEqual(report["totalRoutes"], len(self.assets) - 1)
            self.assertEqual(report["matchedRoutes"], report["totalRoutes"])
            self.assertEqual(report["conditionalTotal"], report["totalRoutes"])
            self.assertEqual(report["conditionalPassed"], report["totalRoutes"])
            self.assertEqual(report["sitemapUrls"], 8)
            self.assertEqual(report["expectedSitemapUrls"], 8)
            self.assertTrue(report["sitemapOk"])
            self.assertEqual(report["redirectsTotal"], 41)
            self.assertEqual(report["redirectsPassed"], 41)
            self.assertEqual(report["originRedirectsTotal"], 0)
            self.assertTrue(report["headersOk"])
            self.assertTrue(report["notFoundPassed"])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("Live Site Route Parity (PASS)", summary)
            self.assertIn(f"{report['totalRoutes']}/{report['totalRoutes']}", summary)
            self.assertIn("Conditional 304 probes", summary)
            self.assertIn("41/41", summary)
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
        for header in ("Content-Security-Policy", "Permissions-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
            self.assertIn(header, route_failures[0]["detail"])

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
                    **self._default_security_headers(immutable_route),
                },
                immutable_asset.body,
            ),
            "/try/": (
                200,
                {
                    "Content-Type": revalidated_asset.mime,
                    "ETag": revalidated_asset.etag,
                    "Cache-Control": "public, max-age=60",
                    **self._default_security_headers("/try/"),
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
                    **self._default_security_headers("/how-it-works/"),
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
                    **self._default_security_headers("/__live-parity-nonexistent-route__"),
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
                    **self._default_security_headers("/workbench/Home.html"),
                },
                b"",
            ),
            "/docs": (
                308,
                {
                    "Location": "/docs/",
                    "Cache-Control": "no-cache",
                    **self._default_security_headers("/docs"),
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
        # Ensure scheduled-parity also runs live-site drift auditing.
        sched_block = _extract_job_block(text, "scheduled-parity")
        self.assertIn("python3 site/site_audit.py --check-live", sched_block)
        # Ensure all site build/audit/parity/storefront workflow jobs use blobless full-history checkouts.
        workflow_jobs = (
            (DEPLOY_WORKFLOW, "validate"),
            (DEPLOY_WORKFLOW, "deploy"),
            (DEPLOY_WORKFLOW, "scheduled-parity"),
            (SITE_AUDIT_WORKFLOW, "site-audit"),
            (CHECK_WORKFLOW, "linux_site"),
            (STOREFRONT_DRIFT_WORKFLOW, "storefront-drift"),
            (STOREFRONT_SYNC_WORKFLOW, "plan"),
            (STOREFRONT_SYNC_WORKFLOW, "apply"),
        )
        for workflow_path, job_name in workflow_jobs:
            self.assertTrue(workflow_path.is_file(), f"missing {workflow_path}")
            job_block = _extract_job_block(workflow_path.read_text(encoding="utf-8"), job_name)
            checkout_with = _extract_checkout_with_block(job_block)
            self.assertIn(
                "fetch-depth: 0",
                checkout_with,
                f"{workflow_path.name}:{job_name} checkout must set fetch-depth: 0",
            )
            self.assertIn(
                "filter: blob:none",
                checkout_with,
                f"{workflow_path.name}:{job_name} checkout must set filter: blob:none",
            )
        # Keep alert-only jobs shallow because they do not build the site.
        for workflow_path, job_name in (
            (DEPLOY_WORKFLOW, "deploy-alert"),
            (STOREFRONT_DRIFT_WORKFLOW, "drift-alert"),
        ):
            alert_checkout = _extract_checkout_with_block(
                _extract_job_block(workflow_path.read_text(encoding="utf-8"), job_name)
            )
            self.assertIn("fetch-depth: 1", alert_checkout)
            self.assertNotIn("fetch-depth: 0", alert_checkout)
        # Ensure no workflow job invoking site/build.mjs (directly or via site/storefront audits) uses a shallow checkout.
        for workflow_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            wf_text = workflow_path.read_text(encoding="utf-8")
            jobs_split = re.split(r"^jobs:\n", wf_text, maxsplit=1, flags=re.MULTILINE)
            if len(jobs_split) < 2:
                continue
            for job_match in re.finditer(
                r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=\n  [A-Za-z0-9_-]+:\n|\Z)",
                jobs_split[1],
                flags=re.MULTILINE | re.DOTALL,
            ):
                job_name, job_block = job_match.group(1), job_match.group(2)
                if not SITE_BUILD_INVOCATION_RE.search(job_block):
                    continue
                if "ORD_ALLOW_SHALLOW_LASTMOD" in job_block or "SOURCE_DATE_EPOCH" in job_block:
                    continue
                checkout_with = _extract_checkout_with_block(job_block)
                self.assertIn(
                    "fetch-depth: 0",
                    checkout_with,
                    f"{workflow_path.name}:{job_name} invokes site build/audit and must not use a shallow checkout",
                )
        # Ensure no raw 32-hex Cloudflare account or zone IDs appear in the workflow.
        self.assertIsNone(
            re.search(r"(?:account_id|zone_id)\s*[:=]\s*['\"]?[0-9a-f]{32}", text, re.IGNORECASE)
        )

    def test_shallow_clone_build_guard_enforces_ci_and_warns_locally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shallow_dir = Path(tmp) / "shallow"
            subprocess.run(
                ["git", "clone", "--depth=1", REPO_ROOT.as_uri(), str(shallow_dir)],
                check=True,
                capture_output=True,
                text=True,
            )
            # Overlay working-tree build scripts so the guard is exercised even before committing.
            shutil.copy2(BUILD_SCRIPT, shallow_dir / "site" / "build.mjs")
            shutil.copy2(SITE_DIR / "build_lastmod.mjs", shallow_dir / "site" / "build_lastmod.mjs")

            base_env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"CI", "SOURCE_DATE_EPOCH", "ORD_ALLOW_SHALLOW_LASTMOD"}
            }

            for ci_value in ("true", "1"):
                ci_proc = subprocess.run(
                    ["node", "site/build.mjs"],
                    cwd=str(shallow_dir),
                    env={**base_env, "CI": ci_value},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(ci_proc.returncode, 0, f"expected failure for CI={ci_value}")
                self.assertIn("fetch-depth: 0", ci_proc.stderr)
                self.assertIn("filter: blob:none", ci_proc.stderr)

            local_proc = subprocess.run(
                ["node", "site/build.mjs"],
                cwd=str(shallow_dir),
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(local_proc.returncode, 0, local_proc.stderr)
            self.assertIn("WARNING:", local_proc.stderr)
            self.assertIn("Shallow Git clone", local_proc.stderr)

            allow_proc = subprocess.run(
                ["node", "site/build.mjs"],
                cwd=str(shallow_dir),
                env={**base_env, "CI": "true", "ORD_ALLOW_SHALLOW_LASTMOD": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(allow_proc.returncode, 0, allow_proc.stderr)
            self.assertEqual(allow_proc.stderr.strip(), "")

            epoch_proc = subprocess.run(
                ["node", "site/build.mjs"],
                cwd=str(shallow_dir),
                env={**base_env, "CI": "true", "SOURCE_DATE_EPOCH": "1700000000"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(epoch_proc.returncode, 0, epoch_proc.stderr)
            self.assertEqual(epoch_proc.stderr.strip(), "")

            standalone_out = Path(tmp) / "standalone"
            standalone_out.mkdir()
            standalone_proc = subprocess.run(
                ["node", "site/build.mjs"],
                cwd=str(shallow_dir),
                env={
                    **base_env,
                    "CI": "true",
                    "ORD_SKIP_WORKER_WRITE": "1",
                    "ORD_STANDALONE_OUT_DIR": str(standalone_out),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(standalone_proc.returncode, 0, standalone_proc.stderr)
            self.assertEqual(standalone_proc.stderr.strip(), "")
            self.assertTrue((standalone_out / "HowItWorks.html").is_file())
            self.assertTrue((standalone_out / "TryIt.html").is_file())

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
