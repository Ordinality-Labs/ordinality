#!/usr/bin/env python3
"""Unit tests for pricing/portal honesty and appliance CLI parity in site/site_audit.py."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditBillingTests(unittest.TestCase):
    def _copy_site(self, tmp: str) -> Path:
        site_copy = Path(tmp) / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        return site_copy

    def test_portal_appliance_cli_parity_rejects_unsupported_flag_and_bare_loopback(self) -> None:
        self.assertEqual(site_audit.audit_portal_appliance_cli(site_audit.SITE_DIR, site_audit.REPO_ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            portal = site_copy / "portal.html"
            original = portal.read_text(encoding="utf-8")
            portal.write_text(
                original.replace(
                    "--credentials /etc/ordinality/operator-credentials.conf",
                    "--admin-token-file /etc/ordinality/operator.secret",
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("--admin-token-file", errors[0])

            portal.write_text(
                original.replace(
                    "--admin-endpoint https://appliance.internal:8448",
                    "--admin-endpoint https://appliance.internal:8443",
                ),
                encoding="utf-8",
            )
            port_errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(port_errors), 1, port_errors)
            self.assertIn("8448", port_errors[0])

            portal.write_text(
                original.replace(
                    "--admin-endpoint https://appliance.internal:8448",
                    "--admin-endpoint https://127.0.0.1:8448",
                ),
                encoding="utf-8",
            )
            loopback_errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(loopback_errors), 1, loopback_errors)
            self.assertIn("--server-name", loopback_errors[0])

    def test_status_and_honesty_enforces_pricing_and_portal_preview_notices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            pricing = site_copy / "pricing.html"
            portal = site_copy / "portal.html"
            pricing.write_text(
                "<section><p>Production appliance with dedicated onboarding and support SLAs.</p></section>\n",
                encoding="utf-8",
            )
            portal.write_text("<section><p>Portal without disclaimers.</p></section>\n", encoding="utf-8")
            errors = site_audit.audit_status_and_honesty(site_copy)
            joined = "\n".join(errors)
            self.assertIn("site/pricing.html: missing early developer preview notice", joined)
            self.assertIn("site/pricing.html: missing unfrozen file format notice", joined)
            self.assertIn("site/pricing.html: missing no-compliance disclaimer", joined)
            self.assertIn("site/pricing.html: contains unqualified production appliance claim", joined)
            self.assertIn("site/pricing.html: contains unqualified support SLA promise", joined)
            self.assertIn("site/portal.html: missing early developer preview notice", joined)
            self.assertIn("site/portal.html: missing unfrozen file format notice", joined)
            self.assertIn("site/portal.html: missing no-compliance disclaimer", joined)

    def test_build_validates_ord_billing_origin(self) -> None:
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
        base_env["ORD_SKIP_WORKER_WRITE"] = "1"
        for bad_origin in (
            "https://billing.ordinality.dev; script-src 'unsafe-inline'",
            "http://billing.ordinality.dev",
            "https://billing.ordinality.dev/api",
        ):
            proc = subprocess.run(
                ["node", str(site_audit.SITE_DIR / "build.mjs")],
                cwd=str(site_audit.REPO_ROOT),
                env={**base_env, "ORD_BILLING_ORIGIN": bad_origin},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"build.mjs must fail for {bad_origin!r}")
            self.assertIn("Invalid billingOrigin", proc.stderr)

        for good_origin in ("   ", "https://billing.ordinality.dev:8443/"):
            proc = subprocess.run(
                ["node", str(site_audit.SITE_DIR / "build.mjs")],
                cwd=str(site_audit.REPO_ROOT),
                env={**base_env, "ORD_BILLING_ORIGIN": good_origin},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"build.mjs failed for {good_origin!r}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
