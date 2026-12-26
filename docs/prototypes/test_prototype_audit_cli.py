#!/usr/bin/env python3
"""Split CLI live-execution and proof-verify drift unit tests for prototype_audit."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from docs.prototypes.prototype_audit import (
    audit_cli_commands,
    audit_html_text,
    audit_live_prototype_execution,
)


class PrototypeAuditCliTest(unittest.TestCase):
    def test_live_execution_runner_isolated_pass_and_failure_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo_root = tmp / "repo"
            scripts_dir = repo_root / "scripts"
            proto_dir = tmp / "prototypes"
            scripts_dir.mkdir(parents=True)
            proto_dir.mkdir()

            stub_ord = tmp / "fake-ord"
            stub_ord.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [ "${1-}" = "version" ]; then echo \'{"schema":"ordinality.cli.v1"}\'; exit 0; fi\n'
                'if [ "${1-}" = "init" ]; then touch .ord_inited; exit 0; fi\n'
                'if [ "${1-}" = "save" ]; then touch .ord_saved; exit 0; fi\n'
                'if [ "${1-}" = "agent" ] && [ "${2-}" = "list" ]; then echo "deadbeef  ended  now"; exit 0; fi\n'
                'if [ "${1-}" = "agent" ]; then exit 0; fi\n'
                'if [ "${1-}" = "undo" ] || [ "${1-}" = "git" ] || [ "${1-}" = "status" ]; then exit 0; fi\n'
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "create" ]; then\n'
                '  if [ -f .ord_saved ]; then echo "ord: nothing to save" >&2; exit 1; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "verify" ]; then exit 0; fi\n'
                "exit 2\n",
                encoding="utf-8",
            )
            stub_ord.chmod(0o755)

            stub_installer = scripts_dir / "install-ord.sh"
            stub_installer.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'prefix=""\n'
                'bin_path=""\n'
                'while [ "$#" -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    --prefix) prefix="$2"; shift ;;\n'
                '    --bin) bin_path="$2"; shift ;;\n'
                "  esac\n"
                "  shift\n"
                "done\n"
                '[ -n "$prefix" ] || { echo "missing --prefix" >&2; exit 1; }\n'
                '[ -n "$bin_path" ] || { echo "missing --bin" >&2; exit 1; }\n'
                'cp "$bin_path" "$prefix/ordinality"\n'
                'chmod +x "$prefix/ordinality"\n',
                encoding="utf-8",
            )
            stub_installer.chmod(0o755)

            good_tryit = (
                "<pre>scripts/install-ord.sh --bin target/release/ord --alias-only &amp;&amp; ordinality version --json</pre>\n"
                "<script>\n"
                "var qsRaw = {\n"
                "  install: 'git clone https://example.invalid/repo.git\\ncargo build --release\\n./target/release/ord version --json',\n"
                "  cli: 'ord init\\nord agent --name coder -- sh -c \\'true\\'\\nord agent list && ord undo --run <run-prefix> --dry-run',\n"
                "  proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create -m \"checkpoint\" --output bundle.ocp\\nord proof verify --trust-anchors .ord/signers bundle.ocp'\n"
                "};\n"
                "</script>\n"
            )
            (proto_dir / "TryIt.html").write_text(good_tryit, encoding="utf-8")
            pass_report = audit_live_prototype_execution(stub_ord, prototype_dir=proto_dir, repo_root=repo_root)
            self.assertTrue(pass_report["passed"], pass_report)
            self.assertGreaterEqual(pass_report["executed_step_count"], 7)

            bad_tryit = good_tryit.replace(
                "proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create",
                "proof: 'ord init\\nord save -m \"checkpoint\"\\nord proof create",
            )
            (proto_dir / "TryIt.html").write_text(bad_tryit, encoding="utf-8")
            fail_report = audit_cli_commands(proto_dir, exec_ord_bin=stub_ord, repo_root=repo_root)
            self.assertFalse(fail_report["passed"])
            self.assertTrue(
                any("nothing to save" in str(e["error"]) and e["file"] == "TryIt.html" for e in fail_report["errors"]),
                fail_report,
            )

    def test_tryit_rejects_bare_proof_verify_and_camelcase_diagnostic_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_tryit = (
                '<code class="ord-code">ord proof verify notes.ocp</code>\n'
                '<pre>{"diagnosticOnly":true}</pre>\n'
                "<script>\n"
                "var qsRaw = {\n"
                "  proof: 'ord init\\nord proof verify bundle.ocp'\n"
                "};\n"
                "</script>\n"
            )
            tryit_path = tmp / "TryIt.html"
            tryit_path.write_text(bad_tryit, encoding="utf-8")

            cli_report = audit_cli_commands(tmp)
            self.assertFalse(cli_report["passed"])
            self.assertEqual(cli_report["error_count"], 3, cli_report["errors"])
            self.assertTrue(any("--trust-anchors" in str(e["error"]) for e in cli_report["errors"]))
            self.assertTrue(any('"diagnosticOnly"' in str(e["error"]) for e in cli_report["errors"]))

            html_audit = audit_html_text(tryit_path, bad_tryit)
            self.assertEqual(html_audit.unshipped_counts.get("bare-proof-verify"), 2)
            self.assertEqual(html_audit.unshipped_counts.get("diagnostic-only-camel"), 1)
            self.assertEqual(html_audit.unshipped_total, 3)

            good_tryit = (
                '<code class="ord-code">ord proof verify --trust-anchors .ord/signers notes.ocp</code>\n'
                '<pre>{"diagnostic_only":true}</pre>\n'
                "<script>\n"
                "var qsRaw = {\n"
                "  proof: 'ord init\\nord proof verify --repo . bundle.ocp'\n"
                "};\n"
                "</script>\n"
            )
            tryit_path.write_text(good_tryit, encoding="utf-8")
            self.assertTrue(audit_cli_commands(tmp)["passed"])
            self.assertEqual(audit_html_text(tryit_path, good_tryit).unshipped_total, 0)


if __name__ == "__main__":
    unittest.main()
