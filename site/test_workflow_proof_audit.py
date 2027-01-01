"""Unit tests for /how-it-works/ CLI-generated workflow proof fixtures and pending JSON gating."""

from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
if str(SITE_DIR) not in sys.path:
    sys.path.insert(0, str(SITE_DIR))

from site_audit_fixture_specs import audit_workflow_proof_fixtures  # noqa: E402
from site_audit_sandbox import _extract_rust_brace_block  # noqa: E402


class WorkflowProofAuditTest(unittest.TestCase):
    def _copy_site_subset(self, dest: Path) -> Path:
        site_copy = dest / "site"
        site_copy.mkdir(parents=True, exist_ok=True)
        for name in (
            "workflow.html",
            "site.js",
            "build.mjs",
            "workflow-proof-fixtures.generated.json",
        ):
            shutil.copy2(SITE_DIR / name, site_copy / name)
        return site_copy

    def test_current_repo_passes_workflow_proof_audit(self) -> None:
        errors = audit_workflow_proof_fixtures(SITE_DIR, REPO_ROOT, _extract_rust_brace_block)
        self.assertEqual(errors, [])

    def test_rejects_pre_rendered_accepted_json_in_workflow_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_subset(Path(tmp))
            wf = site_copy / "workflow.html"
            text = wf.read_text(encoding="utf-8")
            wf.write_text(
                text.replace(
                    "Pending offline verification — click &quot;Verify change.ocp&quot; to inspect the ordinality.cli.v1 JSON envelope.",
                    '{"ok": true, "data": {"accepted": true}}',
                ),
                encoding="utf-8",
            )
            errors = audit_workflow_proof_fixtures(site_copy, REPO_ROOT, _extract_rust_brace_block)
            self.assertTrue(
                any("initial #wf-proof-json must not contain" in e for e in errors),
                errors,
            )

    def test_rejects_fabricated_keys_in_workflow_proof_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_subset(Path(tmp))
            fx_path = site_copy / "workflow-proof-fixtures.generated.json"
            payload = json.loads(fx_path.read_text(encoding="utf-8"))
            mutated = copy.deepcopy(payload)
            mutated["composite"]["valid"]["data"]["signature_profile"] = "composite-mldsa87-p384"
            mutated["strict"]["valid"]["data"]["verified_offline"] = True
            fx_path.write_text(json.dumps(mutated, indent=2), encoding="utf-8")

            errors = audit_workflow_proof_fixtures(site_copy, REPO_ROOT, _extract_rust_brace_block)
            self.assertTrue(any("signature_profile" in e for e in errors), errors)
            self.assertTrue(any("verified_offline" in e for e in errors), errors)

    def test_rejects_invented_error_kind_in_refusal_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_subset(Path(tmp))
            fx_path = site_copy / "workflow-proof-fixtures.generated.json"
            payload = json.loads(fx_path.read_text(encoding="utf-8"))
            payload["composite"]["tamper"]["error"]["kind"] = "DIGEST_MISMATCH"
            payload["strict"]["scope"]["error"]["kind"] = "SCOPE_VIOLATION"
            fx_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            errors = audit_workflow_proof_fixtures(site_copy, REPO_ROOT, _extract_rust_brace_block)
            self.assertTrue(any("composite.tamper" in e and "proof_refused" in e for e in errors), errors)
            self.assertTrue(any("strict.scope" in e and "proof_refused" in e for e in errors), errors)

    def test_rejects_missing_injection_placeholder_in_site_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_subset(Path(tmp))
            js_path = site_copy / "site.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8").replace(
                    "/*__WORKFLOW_PROOF_FIXTURES__*/ {}", "{}"
                ),
                encoding="utf-8",
            )
            errors = audit_workflow_proof_fixtures(site_copy, REPO_ROOT, _extract_rust_brace_block)
            self.assertTrue(
                any("/*__WORKFLOW_PROOF_FIXTURES__*/ {}" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
