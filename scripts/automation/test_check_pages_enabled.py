"""Unit tests for fail-closed push behavior in check_pages_enabled.py and pages.yml."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import check_pages_enabled, storefront_audit
except ModuleNotFoundError:
    import check_pages_enabled  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


class CheckPagesEnabledFailClosedTests(unittest.TestCase):
    def _run_check(
        self,
        *,
        event_name: str,
        has_pages: bool,
        require_pages_on_push: str | None = None,
        env_require: str | None = None,
    ) -> tuple[int, str, str, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp) / "out.txt"
            summary = Path(tmp) / "summary.md"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            env = {"GITHUB_TOKEN": "test-tok"}
            if env_require is not None:
                env["REQUIRE_PAGES_ON_PUSH"] = env_require
            argv = [
                "--event-name",
                event_name,
                "--github-output",
                str(gh_out),
                "--step-summary",
                str(summary),
            ]
            if require_pages_on_push is not None:
                argv.extend(["--require-pages-on-push", require_pages_on_push])
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(
                    storefront_audit,
                    "github_api_get_json",
                    return_value=({"has_pages": has_pages}, {}),
                ),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = check_pages_enabled.main(argv)
            out_text = gh_out.read_text(encoding="utf-8") if gh_out.exists() else ""
            sum_text = summary.read_text(encoding="utf-8") if summary.exists() else ""
            return rc, out_text, sum_text, out_buf.getvalue(), err_buf.getvalue()

    def test_push_fails_closed_when_require_pages_on_push_cli_true(self) -> None:
        rc, out_text, sum_text, stdout, stderr = self._run_check(
            event_name="push",
            has_pages=False,
            require_pages_on_push="true",
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out_text.strip(), "pages_enabled=false")
        self.assertIn("GitHub Pages deployment blocked", sum_text)
        self.assertIn("REQUIRE_PAGES_ON_PUSH=true", sum_text)
        self.assertEqual(stdout, "")
        self.assertIn("::error::", stderr)
        self.assertIn("ERROR: GitHub Pages is disabled", stderr)

    def test_push_fails_closed_when_require_pages_on_push_env_true(self) -> None:
        rc, out_text, sum_text, _, stderr = self._run_check(
            event_name="push",
            has_pages=False,
            env_require="true",
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out_text.strip(), "pages_enabled=false")
        self.assertIn("GitHub Pages deployment blocked", sum_text)
        self.assertIn("::error::", stderr)

    def test_push_succeeds_when_pages_enabled_and_require_pages_on_push_true(self) -> None:
        rc, out_text, sum_text, stdout, stderr = self._run_check(
            event_name="push",
            has_pages=True,
            require_pages_on_push="true",
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out_text.strip(), "pages_enabled=true")
        self.assertEqual(sum_text, "")
        self.assertIn("has_pages=true", stdout)
        self.assertEqual(stderr, "")

    def test_invalid_require_pages_on_push_value_fails_closed(self) -> None:
        rc, out_text, _, _, stderr = self._run_check(
            event_name="push",
            has_pages=True,
            require_pages_on_push="maybe",
        )
        self.assertEqual(rc, 1)
        self.assertEqual(out_text, "")
        self.assertIn("Invalid boolean flag value", stderr)

    def test_pages_workflow_wires_require_pages_on_push_repo_variable(self) -> None:
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("REQUIRE_PAGES_ON_PUSH: ${{ vars.REQUIRE_PAGES_ON_PUSH }}", text)
        self.assertIn('--require-pages-on-push "${REQUIRE_PAGES_ON_PUSH}"', text)


if __name__ == "__main__":
    unittest.main()
