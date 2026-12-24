import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
BASH = shutil.which("bash") or "bash"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def extract_job_block(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if not match:
        raise AssertionError(f"missing job {job_name!r} in check.yml")
    return match.group(1)


@unittest.skipUnless(shutil.which("bash"), "ci-scope.sh tests require bash")
class DocsStaticScopeAndWorkflowTest(unittest.TestCase):
    def classify_stdin(self, paths: str, mode: str = "check") -> dict[str, str]:
        result = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--mode", mode, "--classify-stdin"],
            input=paths,
            capture_output=True,
            text=True,
            check=True,
        )
        return parse_kv(result.stdout)

    def test_docs_static_classification_and_fail_open(self) -> None:
        for mode in ("check", "codeql"):
            empty_out = self.classify_stdin("", mode=mode)
            self.assertEqual(empty_out["docs_static"], "true")
            self.assertEqual(empty_out["rust"], "true")

        for docs_path in (
            "README.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "docs/guides/integration-and-conflicts.md",
            "docs/prototypes/index.html",
            "docs/prototypes/prototype_audit.py",
            "docs/prototypes/action-log-workbench/prototype_audit.py",
            "sidecars/sentry-telemetry/README.md",
        ):
            with self.subTest(docs_path=docs_path):
                out = self.classify_stdin(f"{docs_path}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["static_scripts"], "false")
                self.assertEqual(out["tier"], "docs")

        for audit_script in (
            "scripts/test_doc_honesty.py",
            "scripts/check-cli-docs-coverage.py",
        ):
            with self.subTest(audit_script=audit_script):
                out = self.classify_stdin(f"{audit_script}\n", mode="check")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["static_scripts"], "true")
                self.assertEqual(out["linux_rust"], "false")

        cli_out = self.classify_stdin("crates/pqvcs-cli/src/cli.rs\n", mode="check")
        self.assertEqual(cli_out["docs_static"], "true")
        self.assertEqual(cli_out["linux_rust"], "true")

        non_docs_rust = self.classify_stdin("crates/pqvcs-kernel/src/lib.rs\n", mode="check")
        self.assertEqual(non_docs_rust["docs_static"], "false")
        self.assertEqual(non_docs_rust["linux_rust"], "true")

    def test_check_workflow_wires_lightweight_linux_docs_static_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_block = extract_job_block(workflow_text, "scope")
        self.assertIn("docs_static: ${{ steps.scope.outputs.docs_static }}", scope_block)

        docs_static_block = extract_job_block(workflow_text, "linux_docs_static")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.docs_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            docs_static_block,
        )
        self.assertIn("runs-on: ubuntu-latest", docs_static_block)
        self.assertNotIn("setup-rust-toolchain", docs_static_block)
        self.assertNotIn("mold", docs_static_block)
        self.assertNotIn("rust-target-", docs_static_block)
        self.assertIn(
            "python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'",
            docs_static_block,
        )
        self.assertIn("python3 scripts/check-cli-docs-coverage.py", docs_static_block)
        self.assertIn("python3 docs/prototypes/prototype_audit.py", docs_static_block)
        self.assertIn(
            "python3 docs/prototypes/action-log-workbench/prototype_audit.py",
            docs_static_block,
        )

        linux_gate_block = extract_job_block(workflow_text, "linux")
        self.assertIn("linux_docs_static", linux_gate_block)
        self.assertIn("SCOPE_DOCS_STATIC: ${{ needs.scope.outputs.docs_static }}", linux_gate_block)
        self.assertIn(
            "LINUX_DOCS_STATIC_RESULT: ${{ needs.linux_docs_static.result }}",
            linux_gate_block,
        )

    def test_linux_aggregator_enforces_linux_docs_static_outcome(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        linux_gate_body = extract_job_block(workflow_text, "linux")
        gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        gate_script = textwrap.dedent(gate_match.group(1))

        base_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_CONFORMANCE_STATIC": "false",
            "SCOPE_DOCS_STATIC": "true",
            "SCOPE_ACTIONS": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "success",
            "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
        }

        cases = (
            ("docs_static_success_passes", {"LINUX_DOCS_STATIC_RESULT": "success"}, 0, "verify=false"),
            ("docs_static_skipped_fails", {"LINUX_DOCS_STATIC_RESULT": "skipped"}, 1, None),
            ("docs_static_failure_fails", {"LINUX_DOCS_STATIC_RESULT": "failure"}, 1, None),
            (
                "rust_pr_with_docs_static_skipped_passes",
                {
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_DOCS_STATIC": "true",
                    "LINUX_DOCS_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                },
                0,
                "verify=false",
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            for label, overrides, expected_rc, expected_output in cases:
                with self.subTest(case=label):
                    gh_output = Path(tmp) / f"{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env.update(base_env)
                    env.update(overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", gate_script],
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    output_text = gh_output.read_text(encoding="utf-8").strip()
                    if expected_output is None:
                        self.assertEqual(output_text, "")
                    else:
                        self.assertIn(expected_output, output_text)


if __name__ == "__main__":
    unittest.main()
