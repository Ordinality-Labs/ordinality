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

    def test_status_and_honesty_rejects_hardcoded_live_tier_card_claims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            pricing = site_copy / "pricing.html"
            pricing.write_text(
                (
                    "<section><p>Early developer preview. Draft formats are not frozen. "
                    "No compliance or certification is claimed.</p>"
                    "<div>Self-serve annual</div>"
                    "<ul><li>Automated 30-day ML-DSA-87 signed trial license</li>"
                    "<li>Instant Stripe Checkout &amp; self-serve seat expansion</li></ul>"
                    "<a href='#pricing-configurator'>Configure Team plan</a></section>\n"
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_status_and_honesty(site_copy)
            joined = "\n".join(errors)
            self.assertIn("hardcoded live-only automated Pilot trial card claim", joined)
            self.assertIn("hardcoded live-only Stripe Checkout tier card claim", joined)
            self.assertIn("hardcoded live-only Team self-serve eyebrow", joined)
            self.assertIn("hardcoded live-only Team checkout CTA", joined)

            parity_errors = site_audit.audit_pricing_parity(site_copy)
            parity_joined = "\n".join(parity_errors)
            self.assertIn("{{pilot_trial_feature}}", parity_joined)
            self.assertIn("{{team_card_eyebrow}}", parity_joined)
            self.assertIn("{{team_checkout_feature}}", parity_joined)
            self.assertIn("{{team_card_cta}}", parity_joined)
            self.assertIn('id="team-estimator"', parity_joined)

    def test_build_renders_mode_aware_pricing_tier_cards(self) -> None:
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            site_copy = self._copy_site(tmp)
            shutil.copytree(
                site_audit.REPO_ROOT / "docs" / "prototypes",
                tmp_root / "docs" / "prototypes",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )

            preview_proc = subprocess.run(
                ["node", str(site_copy / "build.mjs")],
                cwd=str(tmp_root),
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(preview_proc.returncode, 0, f"preview build failed: {preview_proc.stderr}")
            preview_html = (site_copy / "dist" / "public" / "pricing" / "index.html").read_text(encoding="utf-8")
            self.assertIn('data-billing-mode="preview"', preview_html)
            self.assertIn("Local evaluation bootstrap or email-requested ML-DSA-87 signed Pilot license", preview_html)
            self.assertIn("Preview contact &middot; annual", preview_html)
            self.assertIn("Estimate Team seats", preview_html)
            self.assertNotIn("Instant Stripe Checkout", preview_html)
            self.assertNotIn("Self-serve annual", preview_html)
            self.assertNotIn("Configure Team plan", preview_html)
            self.assertNotIn("Automated 30-day ML-DSA-87 signed trial license", preview_html)

            live_proc = subprocess.run(
                ["node", str(site_copy / "build.mjs")],
                cwd=str(tmp_root),
                env={**base_env, "ORD_BILLING_ENABLED": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(live_proc.returncode, 0, f"live build failed: {live_proc.stderr}")
            live_html = (site_copy / "dist" / "public" / "pricing" / "index.html").read_text(encoding="utf-8")
            self.assertIn('data-billing-mode="live"', live_html)
            self.assertIn("Automated 30-day ML-DSA-87 signed trial license", live_html)
            self.assertIn("Self-serve annual", live_html)
            self.assertIn("Instant Stripe Checkout &amp; self-serve seat expansion", live_html)
            self.assertIn("Configure Team plan", live_html)

            for rendered_html in (preview_html, live_html):
                for tier in ("community", "pilot", "team", "enterprise"):
                    self.assertIn(f'data-pricing-tier="{tier}"', rendered_html)
                    self.assertIn(f'data-select-tier="{tier}"', rendered_html)
                self.assertIn('aria-pressed="true"', rendered_html)
                self.assertIn('aria-pressed="false"', rendered_html)
                self.assertIn('id="license-quota-preview"', rendered_html)
                self.assertIn("self-hosted-single-tenant", rendered_html)
                self.assertIn('id="team-seats-range"', rendered_html)
                self.assertIn('max="250"', rendered_html)

    def test_portal_css_styles_range_slider_with_min_target_height_and_states(self) -> None:
        portal_css = (site_audit.SITE_DIR / "site-portal.css").read_text(encoding="utf-8")
        self.assertIn('.form-field input[type="range"]', portal_css)
        self.assertIn("min-height: var(--target-size-min);", portal_css)
        self.assertIn('.form-field input[type="range"]:focus-visible', portal_css)
        self.assertIn('.form-field input[type="range"]:disabled', portal_css)
        self.assertIn('.form-field input[type="range"]:hover:not(:disabled)', portal_css)
        self.assertIn('.form-field input[type="range"]:active:not(:disabled)', portal_css)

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

    def test_commercial_billing_parity_detects_preview_mode_drift(self) -> None:
        self.assertEqual(site_audit.audit_commercial_billing_parity(site_audit.REPO_ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            site_copy = self._copy_site(tmp)
            (tmp_root / ".github" / "workflows").mkdir(parents=True)
            (tmp_root / "deploy" / "appliance").mkdir(parents=True)
            wf = tmp_root / ".github" / "workflows" / "site-deploy.yml"
            wf.write_text(
                "jobs:\n  deploy:\n    steps:\n      - run: node site/build.mjs\n",
                encoding="utf-8",
            )
            (tmp_root / "deploy" / "appliance" / "README.md").write_text(
                "Visit https://ordinality.dev/pricing/ for an automated 30-day Pilot trial "
                "or Stripe Customer Portal at https://ordinality.dev/portal/.\n",
                encoding="utf-8",
            )
            (tmp_root / "LICENSE-COMMERCIAL").write_text(
                "For self-serve Pilot/Team licensing and renewals, visit "
                "`https://ordinality.dev/pricing/` and `https://ordinality.dev/portal/`.\n",
                encoding="utf-8",
            )
            (tmp_root / "SUPPORT.md").write_text(
                "Online self-serve checkout on https://ordinality.dev/pricing/ is gated in "
                "preview contact mode. Email enterprise@ordinality.dev.\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_commercial_billing_parity(tmp_root)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any(err.startswith("deploy/appliance/README.md:1:") for err in errors), errors)
            self.assertTrue(any(err.startswith("LICENSE-COMMERCIAL:1:") for err in errors), errors)

            report = site_audit.run_audit(site_dir=site_copy, repo_root=tmp_root, skip_build=True)
            self.assertFalse(report["passed"])
            self.assertEqual(report["checks"]["commercial_billing_parity"], errors)

            wf.write_text(
                "jobs:\n  deploy:\n    steps:\n      - env:\n"
                "          ORD_BILLING_ORIGIN: https://billing.ordinality.dev\n"
                "        run: node site/build.mjs\n",
                encoding="utf-8",
            )
            self.assertEqual(site_audit.audit_commercial_billing_parity(tmp_root), [])


if __name__ == "__main__":
    unittest.main()
