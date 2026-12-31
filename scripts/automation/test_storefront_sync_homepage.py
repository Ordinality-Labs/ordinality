"""Unit tests for --homepage-only mode in storefront_sync.py and storefront-sync.yml."""

from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_sync
    from scripts.automation import storefront_sync_support
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]
    import storefront_sync_support  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
SYNC_WORKFLOW = ROOT / ".github" / "workflows" / "storefront-sync.yml"


def _drifted_repo_data() -> dict[str, object]:
    return {
        "default_branch": "main",
        "description": "Ordinality: post-quantum version control",
        "homepage": "https://ordinality-projectview.vercel.app",
        "has_pages": False,
        "has_discussions": False,
        "delete_branch_on_merge": False,
        "topics": [],
    }


class StorefrontSyncHomepageOnlyTests(unittest.TestCase):
    def test_homepage_only_rejects_incompatible_flags(self) -> None:
        for flag in ("--skip-settings", "--prune-branches", "--close-stale-bot-prs"):
            with self.subTest(flag=flag):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                    storefront_sync.parse_args(["--homepage-only", flag])
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--homepage-only cannot be combined with", err_buf.getvalue())
                self.assertIn(flag, err_buf.getvalue())

    def test_homepage_only_dry_run_fetches_only_repo_and_makes_zero_writes(self) -> None:
        get_urls: list[str] = []
        write_calls: list[tuple[str, str, dict | None]] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            get_urls.append(url)
            return _drifted_repo_data(), {}

        def fake_paginated(url: str, *, token: str | None, max_pages: int = 50):
            raise AssertionError(f"unexpected paginated call in --homepage-only: {url}")

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            write_calls.append((method, url, payload))
            raise AssertionError(f"unexpected API request in dry-run --homepage-only: {method} {url}")

        def fake_checker(url: str) -> tuple[bool, str]:
            if url.rstrip("/") == "https://ordinality.dev":
                return True, "HTTP 200"
            return False, "HTTP 404"

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(storefront_audit, "github_api_get_paginated", side_effect=fake_paginated),
            mock.patch.object(storefront_sync, "github_api_request", side_effect=fake_request),
            mock.patch.object(storefront_audit, "check_homepage_url", side_effect=fake_checker),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = storefront_sync.main(["--homepage-only"])

        self.assertEqual(rc, 0, stderr_buf.getvalue())
        self.assertEqual(get_urls, ["https://api.github.com/repos/Ordinality-Labs/ordinality"])
        self.assertEqual(write_calls, [])
        output = stdout_buf.getvalue()
        self.assertIn("--homepage-only", output)
        self.assertIn("dry-run", output)
        self.assertIn("https://ordinality.dev/", output)

    def test_homepage_only_apply_sends_only_homepage_patch(self) -> None:
        get_urls: list[str] = []
        calls: list[tuple[str, str, dict | None]] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            get_urls.append(url)
            return _drifted_repo_data(), {}

        def fake_paginated(url: str, *, token: str | None, max_pages: int = 50):
            raise AssertionError(f"unexpected paginated call in --homepage-only: {url}")

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        def fake_checker(url: str) -> tuple[bool, str]:
            if url.rstrip("/") == "https://ordinality.dev":
                return True, "HTTP 200"
            return False, "HTTP 404"

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            with (
                mock.patch.dict(os.environ, {"STOREFRONT_SYNC_TOKEN": "apply-tok"}, clear=False),
                mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
                mock.patch.object(storefront_audit, "github_api_get_paginated", side_effect=fake_paginated),
                mock.patch.object(storefront_sync, "github_api_request", side_effect=fake_request),
                mock.patch.object(storefront_audit, "check_homepage_url", side_effect=fake_checker),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = storefront_sync.main(["--apply", "--homepage-only", "--step-summary", str(summary_path)])

            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(get_urls, ["https://api.github.com/repos/Ordinality-Labs/ordinality"])
            self.assertEqual(
                calls,
                [
                    (
                        "PATCH",
                        "https://api.github.com/repos/Ordinality-Labs/ordinality",
                        {"homepage": "https://ordinality.dev/"},
                    )
                ],
            )
            self.assertIn("Patched repository homepage to 'https://ordinality.dev/'", summary_path.read_text(encoding="utf-8"))

    def test_homepage_only_apply_clears_broken_homepage_and_exits_nonzero_when_target_unreachable(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            return _drifted_repo_data(), {}

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"STOREFRONT_SYNC_TOKEN": "apply-tok"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(storefront_sync, "github_api_request", side_effect=fake_request),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(False, "HTTP 503")),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = storefront_sync.main(["--apply", "--homepage-only"])

        self.assertEqual(rc, 1)
        self.assertEqual(
            calls,
            [
                (
                    "PATCH",
                    "https://api.github.com/repos/Ordinality-Labs/ordinality",
                    {"homepage": ""},
                )
            ],
        )
        self.assertIn("WARNING:", stdout_buf.getvalue())
        self.assertIn("refused to set homepage to unreachable URL", stdout_buf.getvalue())

    def test_homepage_only_is_idempotent_when_already_synced(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            return {"homepage": "https://ordinality.dev/"}, {}

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        stdout_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"STOREFRONT_SYNC_TOKEN": "apply-tok"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(storefront_sync, "github_api_request", side_effect=fake_request),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")),
            redirect_stdout(stdout_buf),
        ):
            rc = storefront_sync.main(["--apply", "--homepage-only"])

        self.assertEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("already in sync", stdout_buf.getvalue())

    def test_verify_live_homepage_checks_url_and_http_2xx(self) -> None:
        ok, msg = storefront_sync_support.verify_live_homepage(
            "https://api.github.com",
            "Ordinality-Labs/ordinality",
            token="tok",
            get_json_fn=lambda url, *, token: ({"homepage": "https://ordinality.dev/"}, {}),
            homepage_checker=lambda url: (True, "HTTP 200"),
        )
        self.assertTrue(ok)
        self.assertIn("verified", msg)

        bad_url_ok, bad_url_msg = storefront_sync_support.verify_live_homepage(
            "https://api.github.com",
            "Ordinality-Labs/ordinality",
            token="tok",
            get_json_fn=lambda url, *, token: ({"homepage": "https://ordinality-projectview.vercel.app"}, {}),
            homepage_checker=lambda url: (False, "HTTP 404"),
        )
        self.assertFalse(bad_url_ok)
        self.assertIn("expected 'https://ordinality.dev/'", bad_url_msg)

        down_ok, down_msg = storefront_sync_support.verify_live_homepage(
            "https://api.github.com",
            "Ordinality-Labs/ordinality",
            token="tok",
            get_json_fn=lambda url, *, token: ({"homepage": "https://ordinality.dev/"}, {}),
            homepage_checker=lambda url: (False, "HTTP 503"),
        )
        self.assertFalse(down_ok)
        self.assertIn("unreachable", down_msg)

    def test_storefront_sync_workflow_exposes_homepage_only_contract(self) -> None:
        text = SYNC_WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            r"(?ms)^      homepage_only:\n\s+description: .+\n\s+type: boolean\n\s+required: false\n\s+default: false$",
        )
        self.assertGreaterEqual(text.count("--homepage-only"), 2)
        self.assertIn("HOMEPAGE_ONLY: ${{ github.event_name == 'schedule' && 'false' || inputs.homepage_only }}", text)
        self.assertIn(
            "if: steps.token_check.outputs.token_configured == 'true' && (github.event_name == 'schedule' || inputs.homepage_only != true)",
            text,
        )
        self.assertIn(
            "if: steps.token_check.outputs.token_configured == 'true' && github.event_name == 'workflow_dispatch' && inputs.homepage_only == true",
            text,
        )
        self.assertIn("scripts/automation/storefront_sync_support.py", text)
        self.assertIn("--verify-homepage", text)


if __name__ == "__main__":
    unittest.main()
