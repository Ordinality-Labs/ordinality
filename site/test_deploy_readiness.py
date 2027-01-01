#!/usr/bin/env python3
"""Unit tests for site/deploy_readiness.mjs pre-deploy readiness checks."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
DEPLOY_READINESS_SCRIPT = SITE_DIR / "deploy_readiness.mjs"

FAKE_ACCOUNT_ID = "0123456789abcdef0123456789abcdef"
OTHER_ACCOUNT_ID = "fedcba9876543210fedcba9876543210"
FAKE_TOKEN = "cf_test_secret_token_do_not_leak_987654321"


def _write_valid_dist(
    tmp_dir: Path,
    *,
    worker_name: str = "ordinality-site",
    wrangler_overrides: dict[str, object] | None = None,
) -> Path:
    dist_dir = tmp_dir / "dist"
    public_dir = dist_dir / "public"
    public_dir.mkdir(parents=True)
    (dist_dir / "worker.mjs").write_text("export default { fetch() { return new Response('ok'); } };\n", encoding="utf-8")
    for rel in ("index.html", "404.html", "robots.txt", "sitemap.xml"):
        (public_dir / rel).write_text("ok\n", encoding="utf-8")
    cfg: dict[str, object] = {
        "name": worker_name,
        "main": "worker.mjs",
        "compatibility_date": "2026-12-01",
        "assets": {
            "directory": "public",
            "binding": "ASSETS",
            "run_worker_first": True,
            "html_handling": "none",
            "not_found_handling": "none",
        },
    }
    if wrangler_overrides:
        cfg.update(wrangler_overrides)
    (dist_dir / "wrangler.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return dist_dir


def _write_wrangler_stub(tmp_dir: Path, body: str, *, log_file: Path | None = None) -> Path:
    stub = tmp_dir / "wrangler"
    log_line = f'echo "$@" >> "{log_file}"\n' if log_file is not None else ""
    stub.write_text(f"#!/bin/sh\n{log_line}{body}\n", encoding="utf-8")
    stub.chmod(0o755)
    return stub


class DeployReadinessTests(unittest.TestCase):
    def _run_readiness(
        self,
        dist_dir: Path,
        wrangler_bin: Path,
        *,
        env_overrides: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            "node",
            str(DEPLOY_READINESS_SCRIPT),
            "--dist-dir",
            str(dist_dir),
            "--wrangler-config",
            str(dist_dir / "wrangler.json"),
            "--wrangler-bin",
            str(wrangler_bin),
        ]
        if extra_args:
            cmd.extend(extra_args)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "CLOUDFLARE_API_TOKEN": FAKE_TOKEN,
            "CLOUDFLARE_ACCOUNT_ID": FAKE_ACCOUNT_ID,
        }
        if env_overrides:
            env.update(env_overrides)
        return subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False)

    def test_missing_secrets_reported_specifically_without_leaking_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            stub = _write_wrangler_stub(tmp_path, "echo 'You are logged in with an API Token.'")
            cases = [
                ({"CLOUDFLARE_API_TOKEN": "", "CLOUDFLARE_ACCOUNT_ID": ""}, ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"], []),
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
                proc = self._run_readiness(dist_dir, stub, env_overrides=env_overrides)
                self.assertEqual(proc.returncode, 1, f"expected non-zero exit for {env_overrides}")
                combined = proc.stdout + proc.stderr
                for token in expected_present:
                    self.assertIn(token, combined)
                for token in expected_absent:
                    self.assertNotIn(token, combined)

    def test_missing_secret_writes_remediation_summary_and_annotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            stub = _write_wrangler_stub(tmp_path, "echo 'You are logged in with an API Token.'")
            summary_path = tmp_path / "step-summary.md"
            proc = self._run_readiness(
                dist_dir,
                stub,
                env_overrides={
                    "CLOUDFLARE_API_TOKEN": "",
                    "CLOUDFLARE_ACCOUNT_ID": "super-secret-account-value",
                    "GITHUB_STEP_SUMMARY": str(summary_path),
                    "GITHUB_SERVER_URL": "https://github.com",
                    "GITHUB_REPOSITORY": "Ordinality-Labs/ordinality",
                    "GITHUB_SHA": "1c1761d34",
                },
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

    def test_dry_run_passes_and_only_invokes_whoami(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            invocations = tmp_path / "wrangler-args.log"
            summary = tmp_path / "summary.md"
            stub = _write_wrangler_stub(
                tmp_path,
                (
                    "cat <<'EOF'\n"
                    "You are logged in with an API Token.\n"
                    f"| Ordinality Labs | {FAKE_ACCOUNT_ID} |\n"
                    "Token Permissions:\n"
                    "- workers_scripts (write)\n"
                    "- workers_routes (write)\n"
                    "EOF\n"
                ),
                log_file=invocations,
            )
            proc = self._run_readiness(
                dist_dir,
                stub,
                env_overrides={"CLOUDFLARE_ROUTE_PATTERN": "ordinality.dev/*"},
                extra_args=["--dry-run", "--json", "--step-summary", str(summary)],
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertTrue(report["dryRun"])
            self.assertEqual([c["status"] for c in report["checks"]], ["pass", "pass", "pass", "pass"])
            # Strictly read-only: only `whoami` was invoked, never `deploy`.
            self.assertEqual(invocations.read_text(encoding="utf-8").strip().splitlines(), ["whoami"])
            # Secrets must never appear in JSON output or step summary.
            summary_text = summary.read_text(encoding="utf-8")
            self.assertIn("Site Pre-Deploy Readiness Check (PASS) (dry-run)", summary_text)
            for secret in (FAKE_TOKEN, FAKE_ACCOUNT_ID):
                self.assertNotIn(secret, proc.stdout + proc.stderr + summary_text)

    def test_expired_or_invalid_token_emits_actionable_annotation_without_leaking_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            summary = tmp_path / "summary.md"
            stub = _write_wrangler_stub(
                tmp_path,
                f"echo 'Authentication error (code: 10000): Invalid access token {FAKE_TOKEN} for {FAKE_ACCOUNT_ID}' >&2\nexit 1",
            )
            proc = self._run_readiness(
                dist_dir,
                stub,
                extra_args=["--step-summary", str(summary)],
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error title=Cloudflare API token invalid or expired::", proc.stdout)
            summary_text = summary.read_text(encoding="utf-8")
            self.assertIn("Site Pre-Deploy Readiness Check (FAIL)", summary_text)
            self.assertIn("Rotate `CLOUDFLARE_API_TOKEN`", summary_text)
            for secret in (FAKE_TOKEN, FAKE_ACCOUNT_ID):
                self.assertNotIn(secret, proc.stdout + proc.stderr + summary_text)

    def test_underscoped_token_detected_from_permissions_and_http_403(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            # Case 1: whoami exits 0 but lists only read permission on workers_scripts and omits workers_routes.
            stub_perms = _write_wrangler_stub(
                tmp_path,
                (
                    "cat <<'EOF'\n"
                    f"| Ordinality Labs | {FAKE_ACCOUNT_ID} |\n"
                    "Token Permissions:\n"
                    "- workers_scripts (read)\n"
                    "EOF\n"
                ),
            )
            proc = self._run_readiness(
                dist_dir,
                stub_perms,
                env_overrides={"CLOUDFLARE_ROUTE_PATTERN": "ordinality.dev/*"},
                extra_args=["--json"],
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            auth_check = next(c for c in report["checks"] if "whoami" in c["name"])
            self.assertEqual(auth_check["code"], "token_underscoped")
            self.assertIn("Account Workers Scripts: Edit", auth_check["message"])
            self.assertIn("Zone Workers Routes: Edit", auth_check["message"])

            # Case 2: whoami exits non-zero with HTTP 403 Forbidden.
            stub_403 = _write_wrangler_stub(
                tmp_path,
                "echo 'Error: 403 Forbidden - insufficient permissions' >&2\nexit 1",
            )
            proc_403 = self._run_readiness(dist_dir, stub_403)
            self.assertEqual(proc_403.returncode, 1)
            self.assertIn("::error title=Cloudflare API token under-scoped::", proc_403.stdout)

    def test_account_id_mismatch_fails_without_leaking_either_account_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            summary = tmp_path / "summary.md"
            stub = _write_wrangler_stub(
                tmp_path,
                f"echo '| Wrong Account | {OTHER_ACCOUNT_ID} |'",
            )
            proc = self._run_readiness(
                dist_dir,
                stub,
                extra_args=["--step-summary", str(summary)],
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("::error title=Cloudflare account ID mismatch::", proc.stdout)
            combined = proc.stdout + proc.stderr + summary.read_text(encoding="utf-8")
            self.assertIn("CLOUDFLARE_ACCOUNT_ID", combined)
            for secret in (FAKE_TOKEN, FAKE_ACCOUNT_ID, OTHER_ACCOUNT_ID):
                self.assertNotIn(secret, combined)

    def test_invalid_route_patterns_and_valid_subdomains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(tmp_path)
            stub = _write_wrangler_stub(tmp_path, f"echo '| Ordinality Labs | {FAKE_ACCOUNT_ID} |'")

            for valid_route in ("", "ordinality.dev/*", "*.ordinality.dev/*", "www.ordinality.dev/*"):
                proc = self._run_readiness(
                    dist_dir,
                    stub,
                    env_overrides={"CLOUDFLARE_ROUTE_PATTERN": valid_route},
                    extra_args=["--dry-run"],
                )
                self.assertEqual(proc.returncode, 0, f"route={valid_route!r} failed: {proc.stderr}")

            for bad_route, expected_code in (
                ("https://ordinality.dev/*", "invalid_route_pattern"),
                ("ordinality.dev/ bad", "invalid_route_pattern"),
                ("example.com/*", "route_mismatch"),
                ("evilordinality.dev/*", "route_mismatch"),
            ):
                proc = self._run_readiness(
                    dist_dir,
                    stub,
                    env_overrides={"CLOUDFLARE_ROUTE_PATTERN": bad_route},
                    extra_args=["--json"],
                )
                self.assertEqual(proc.returncode, 1, f"route={bad_route!r} unexpectedly passed")
                report = json.loads(proc.stdout)
                route_check = next(c for c in report["checks"] if c["name"] == "Route configuration")
                self.assertEqual(route_check["code"], expected_code)

    def test_invalid_wrangler_json_and_embedded_account_id_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist_dir = _write_valid_dist(
                tmp_path,
                wrangler_overrides={
                    "account_id": FAKE_ACCOUNT_ID,
                    "assets": {
                        "directory": "public",
                        "binding": "ASSETS",
                        "run_worker_first": False,
                        "html_handling": "auto-trailing-slash",
                        "not_found_handling": "none",
                    },
                },
            )
            stub = _write_wrangler_stub(tmp_path, f"echo '| Ordinality Labs | {FAKE_ACCOUNT_ID} |'")
            proc = self._run_readiness(dist_dir, stub, extra_args=["--json"])
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            cfg_check = next(c for c in report["checks"] if "wrangler.json" in c["name"])
            self.assertEqual(cfg_check["code"], "invalid_wrangler_config")
            self.assertIn("account_id", cfg_check["message"])
            self.assertIn("run_worker_first", cfg_check["message"])
            self.assertIn("html_handling", cfg_check["message"])
            self.assertNotIn(FAKE_ACCOUNT_ID, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
