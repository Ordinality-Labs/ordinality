#!/usr/bin/env python3
"""Regression tests for warranted proof verify `--evaluation-time` prototype audit."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from docs.prototypes.prototype_content_audit import audit_cli_commands


class _WarrantedProofAuditMixin:
    def test_rejects_warranted_proof_verify_missing_evaluation_time(self: unittest.TestCase) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "fixtures-offline-proofs.js").write_text(
                "var patch = { proofBundles: [{ filePath: '.ord/proofs/pcc_8f2a9c41.ocp', acwId: 'acw_4092_8f2a' }] };\n",
                encoding="utf-8",
            )
            (tmp / "index.html").write_text(
                '<button data-ord-cmd="ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers">verify</button>\n',
                encoding="utf-8",
            )
            bad_report = audit_cli_commands(tmp)
            self.assertFalse(bad_report["passed"])
            err_text = "\n".join(str(e.get("error", "")) for e in bad_report["errors"])
            self.assertIn("requires `--evaluation-time`", err_text)

            (tmp / "index.html").write_text(
                '<button data-ord-cmd="ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1797868330">verify</button>\n',
                encoding="utf-8",
            )
            good_report = audit_cli_commands(tmp)
            self.assertTrue(good_report["passed"], good_report)


class TestPrototypeWarrantedAudit(_WarrantedProofAuditMixin, unittest.TestCase):
    pass


if __name__ == "__main__":
    unittest.main()
