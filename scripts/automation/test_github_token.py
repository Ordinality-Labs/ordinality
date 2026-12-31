"""Unit tests for scripts/automation/github_token.py and script wrappers."""

from __future__ import annotations

import os
import subprocess
import unittest
from unittest import mock

try:
    from scripts.automation import (
        github_token,
        ruleset_drift_issue,
        ruleset_sync,
        storefront_audit,
        storefront_sync,
    )
except ModuleNotFoundError:
    import github_token  # type: ignore[no-redef]
    import ruleset_drift_issue  # type: ignore[no-redef]
    import ruleset_sync  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]


class CustomTokenError(RuntimeError):
    """Test exception class for resolve_github_token."""


class ResolveGithubTokenTests(unittest.TestCase):
    def test_explicit_token_env_returns_trimmed_value(self) -> None:
        with (
            mock.patch.dict(
                os.environ,
                {"CUSTOM_TOKEN": "  ghp_explicit \n", "GH_TOKEN": "ghp_fallback"},
                clear=True,
            ),
            mock.patch.object(github_token.subprocess, "check_output") as mock_check_output,
        ):
            token = github_token.resolve_github_token(
                "CUSTOM_TOKEN",
                fallback_envs=("GH_TOKEN",),
                error_cls=CustomTokenError,
            )

        self.assertEqual(token, "ghp_explicit")
        mock_check_output.assert_not_called()

    def test_explicit_token_env_missing_or_whitespace_raises_without_fallback(self) -> None:
        for env in ({"GH_TOKEN": "ghp_fallback"}, {"CUSTOM_TOKEN": "   \t\n", "GH_TOKEN": "ghp_fallback"}):
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(github_token.subprocess, "check_output") as mock_check_output,
            ):
                with self.assertRaises(CustomTokenError) as ctx:
                    github_token.resolve_github_token(
                        "CUSTOM_TOKEN",
                        fallback_envs=("GH_TOKEN",),
                        allow_anonymous=True,
                        error_cls=CustomTokenError,
                        missing_env_message="custom missing env",
                    )

            self.assertEqual(str(ctx.exception), "custom missing env")
            mock_check_output.assert_not_called()

    def test_explicit_token_env_uses_default_missing_env_message(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(CustomTokenError) as ctx:
                github_token.resolve_github_token(
                    "CUSTOM_TOKEN",
                    fallback_envs=("GH_TOKEN",),
                    error_cls=CustomTokenError,
                )

        self.assertEqual(
            str(ctx.exception),
            "Required environment variable CUSTOM_TOKEN is not set or empty.",
        )

    def test_fallback_env_order_skips_whitespace_only_entries(self) -> None:
        with (
            mock.patch.dict(
                os.environ,
                {
                    "FIRST_TOKEN": "   ",
                    "SECOND_TOKEN": "  ghp_second\n",
                    "THIRD_TOKEN": "ghp_third",
                },
                clear=True,
            ),
            mock.patch.object(github_token.subprocess, "check_output") as mock_check_output,
        ):
            token = github_token.resolve_github_token(
                fallback_envs=("FIRST_TOKEN", "SECOND_TOKEN", "THIRD_TOKEN"),
                error_cls=CustomTokenError,
            )

        self.assertEqual(token, "ghp_second")
        mock_check_output.assert_not_called()

    def test_gh_auth_token_fallback_trims_output_and_uses_10s_timeout(self) -> None:
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                return_value=b"  gho_cli_token \n",
            ) as mock_check_output,
        ):
            token = github_token.resolve_github_token(
                fallback_envs=("GH_TOKEN", "GITHUB_TOKEN"),
                error_cls=CustomTokenError,
            )

        self.assertEqual(token, "gho_cli_token")
        mock_check_output.assert_called_once_with(
            ["gh", "auth", "token"],
            stderr=subprocess.DEVNULL,
            timeout=10,
        )

    def test_gh_auth_token_errors_and_whitespace_output_are_non_fatal_when_anonymous_allowed(
        self,
    ) -> None:
        side_effects: list[object] = [
            FileNotFoundError("gh not installed"),
            subprocess.CalledProcessError(1, ["gh", "auth", "token"]),
            subprocess.TimeoutExpired(["gh", "auth", "token"], 10),
            b"   \n\t ",
        ]
        for effect in side_effects:
            patch_kwargs = (
                {"side_effect": effect}
                if isinstance(effect, Exception)
                else {"return_value": effect}
            )
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch.object(
                    github_token.subprocess,
                    "check_output",
                    **patch_kwargs,
                ),
            ):
                token = github_token.resolve_github_token(
                    fallback_envs=("GH_TOKEN",),
                    allow_anonymous=True,
                    error_cls=CustomTokenError,
                )
            self.assertIsNone(token)

    def test_missing_token_raises_custom_error_when_anonymous_disallowed(self) -> None:
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=FileNotFoundError("gh"),
            ),
        ):
            with self.assertRaises(CustomTokenError) as ctx:
                github_token.resolve_github_token(
                    fallback_envs=("GH_TOKEN",),
                    allow_anonymous=False,
                    error_cls=CustomTokenError,
                    missing_token_message="custom missing token",
                )

        self.assertEqual(str(ctx.exception), "custom missing token")


class WrapperResolveTokenTests(unittest.TestCase):
    def test_ruleset_sync_wrapper_precedence_and_permission_messages(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"RULESET_AUDIT_TOKEN": "ruleset-tok", "GH_TOKEN": "gh-tok"},
            clear=True,
        ):
            self.assertEqual(ruleset_sync.resolve_token(), "ruleset-tok")

        with mock.patch.dict(os.environ, {"CUSTOM_ENV": "  "}, clear=True):
            with self.assertRaises(ruleset_sync.RulesetApiError) as ctx:
                ruleset_sync.resolve_token("CUSTOM_ENV", mode="apply")
        self.assertIn("CUSTOM_ENV", str(ctx.exception))
        self.assertIn("administration: write", str(ctx.exception))

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=OSError("no gh"),
            ),
        ):
            with self.assertRaises(ruleset_sync.RulesetApiError) as ctx:
                ruleset_sync.resolve_token(mode="verify")
        self.assertIn("RULESET_AUDIT_TOKEN", str(ctx.exception))
        self.assertIn("administration: read", str(ctx.exception))

    def test_storefront_audit_wrapper_precedence_and_anonymous_support(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"STOREFRONT_AUDIT_TOKEN": "audit-tok", "GH_TOKEN": "gh-tok"},
            clear=True,
        ):
            self.assertEqual(storefront_audit.resolve_token(), "audit-tok")

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=OSError("no gh"),
            ),
        ):
            self.assertIsNone(storefront_audit.resolve_token(allow_anonymous=True))
            with self.assertRaises(storefront_audit.StorefrontAuditError) as ctx:
                storefront_audit.resolve_token(allow_anonymous=False)
        self.assertIn("--allow-anonymous", str(ctx.exception))

    def test_storefront_sync_wrapper_mode_specific_fallback_and_anonymous_rules(self) -> None:
        with (
            mock.patch.dict(
                os.environ,
                {"STOREFRONT_AUDIT_TOKEN": "audit-only-tok"},
                clear=True,
            ),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=OSError("no gh"),
            ),
        ):
            # dry-run accepts STOREFRONT_AUDIT_TOKEN
            self.assertEqual(
                storefront_sync.resolve_token(mode="dry-run"),
                "audit-only-tok",
            )
            # apply skips STOREFRONT_AUDIT_TOKEN and rejects anonymous fallback
            with self.assertRaises(storefront_sync.StorefrontSyncError) as ctx:
                storefront_sync.resolve_token(mode="apply", allow_anonymous=True)
        self.assertIn("STOREFRONT_SYNC_TOKEN", str(ctx.exception))

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=OSError("no gh"),
            ),
        ):
            self.assertIsNone(
                storefront_sync.resolve_token(mode="dry-run", allow_anonymous=True)
            )
            with self.assertRaises(storefront_sync.StorefrontSyncError):
                storefront_sync.resolve_token(mode="dry-run", allow_anonymous=False)

        self.assertIn("resolve_token", storefront_sync.__all__)

    def test_ruleset_drift_issue_wrapper_precedence_and_error_type(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GITHUB_TOKEN": "github-tok", "GH_TOKEN": "gh-tok"},
            clear=True,
        ):
            self.assertEqual(ruleset_drift_issue.resolve_token(), "github-tok")

        with mock.patch.dict(os.environ, {"CUSTOM_ENV": "  "}, clear=True):
            with self.assertRaises(ruleset_drift_issue.RulesetDriftIssueError) as ctx:
                ruleset_drift_issue.resolve_token("CUSTOM_ENV")
        self.assertIn("CUSTOM_ENV", str(ctx.exception))

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                github_token.subprocess,
                "check_output",
                side_effect=OSError("no gh"),
            ),
        ):
            with self.assertRaises(ruleset_drift_issue.RulesetDriftIssueError) as ctx:
                ruleset_drift_issue.resolve_token()
        self.assertIn("GITHUB_TOKEN", str(ctx.exception))
        self.assertIn("GH_TOKEN", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
