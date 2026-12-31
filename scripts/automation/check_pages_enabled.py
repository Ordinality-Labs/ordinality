#!/usr/bin/env python3
"""Read-only GitHub Pages availability check for .github/workflows/pages.yml.

Queries ``GET /repos/{owner}/{repo}`` using read-only permissions
(``contents: read`` or anonymous public GET) and reports whether
``has_pages`` is ``true``. When GitHub Pages is disabled, this script writes
``pages_enabled=false`` to ``$GITHUB_OUTPUT``, appends a remediation notice
to ``$GITHUB_STEP_SUMMARY``, prints an error with remediation steps to
``stderr``, and exits non-zero on all events (including ``push`` and
``workflow_dispatch``) as well as on GitHub API errors so disabled Pages
deployments never report green.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

try:
    from scripts.automation import storefront_audit
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]

DEFAULT_REPO = storefront_audit.DEFAULT_REPO
DEFAULT_API_URL = storefront_audit.DEFAULT_API_URL


TRUTHY_FLAG_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
FALSY_FLAG_VALUES: frozenset[str] = frozenset({"0", "false", "no", "off"})


def parse_bool_flag(raw: str | None, *, default: bool = True) -> bool:
    """Parse an optional boolean expectation flag; fail closed on invalid values."""
    normalized = (raw or "").strip().lower()
    if not normalized:
        return default
    if normalized in TRUTHY_FLAG_VALUES:
        return True
    if normalized in FALSY_FLAG_VALUES:
        return False
    raise ValueError(
        f"Invalid boolean flag value {raw!r}; expected one of true/false/1/0/yes/no/on/off."
    )


def is_pages_enabled(repo_data: dict[str, Any]) -> bool:
    """Return True only when GitHub reports ``has_pages: true``."""
    return repo_data.get("has_pages") is True


def format_disabled_summary(
    repo: str,
    event_name: str = "workflow_dispatch",
    *,
    require_pages_on_push: bool = True,
) -> str:
    """Build a GitHub step summary notice when Pages is disabled."""
    if event_name == "push" and not require_pages_on_push:
        heading = f"### GitHub Pages deployment skipped ({repo})"
        detail = [
            "GitHub Pages is currently disabled for this repository (`has_pages: false`).",
            "Documentation validation (prototype audit, mdBook build, and local link checks)",
            "completed cleanly, and `pages.yml` skipped Pages deployment on `push` because",
            "`REQUIRE_PAGES_ON_PUSH=false` was explicitly configured.",
            "Manual `workflow_dispatch` runs remain fail-closed until GitHub Pages is enabled.",
        ]
    elif event_name == "push":
        heading = f"### GitHub Pages deployment blocked ({repo})"
        detail = [
            "GitHub Pages is currently disabled for this repository (`has_pages: false`).",
            "Documentation validation (prototype audit, mdBook build, and local link checks)",
            "completed before this check, and `pages.yml` fails closed on `push`",
            "(`REQUIRE_PAGES_ON_PUSH=true` by default) so a disabled Pages site never",
            "reports green when nothing was published.",
        ]
    else:
        heading = f"### GitHub Pages deployment blocked ({repo})"
        detail = [
            "GitHub Pages is currently disabled for this repository (`has_pages: false`).",
            "Documentation validation (prototype audit, mdBook build, and local link checks)",
            f"completed before this check, and `pages.yml` fails closed on `{event_name}` so",
            "a disabled Pages site never reports green when nothing was published.",
        ]
    return "\n".join(
        [
            heading,
            "",
            *detail,
            "",
            "To enable GitHub Pages with GitHub Actions (`build_type: workflow`), run",
            "`.github/workflows/storefront-sync.yml` (`apply: true`), run",
            "`python3 scripts/automation/storefront_sync.py --apply` with maintainer",
            "credentials, or follow `docs/github-storefront-and-branch-hygiene.md`.",
            "",
        ]
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only check for whether GitHub Pages is enabled on a repository "
            "(strictly GET /repos/{owner}/{repo})."
        )
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", "").strip() or DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--event-name",
        default=os.environ.get("EVENT_NAME", ""),
        help="GitHub Actions event name (e.g. push, workflow_dispatch).",
    )
    parser.add_argument(
        "--require-pages-on-push",
        default=os.environ.get("REQUIRE_PAGES_ON_PUSH", ""),
        help=(
            "Boolean expectation (true/false) controlling whether push events fail closed "
            "when has_pages is false (defaults to REQUIRE_PAGES_ON_PUSH env var)."
        ),
    )
    parser.add_argument(
        "--token-env",
        default=None,
        help="Optional environment variable to read the GitHub token from.",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional GitHub Actions output file ($GITHUB_OUTPUT) to write pages_enabled=true|false.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Optional Markdown file ($GITHUB_STEP_SUMMARY) to append a skip notice when disabled.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    base = args.api_url.rstrip("/")

    try:
        require_pages_on_push = parse_bool_flag(args.require_pages_on_push)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    try:
        token = storefront_audit.resolve_token(args.token_env, allow_anonymous=True)
        repo_data, _ = storefront_audit.github_api_get_json(
            f"{base}/repos/{args.repo}",
            token=token,
        )
    except storefront_audit.StorefrontAuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not isinstance(repo_data, dict):
        print(
            f"ERROR: unexpected GitHub API response type for {args.repo}: {type(repo_data).__name__}",
            file=sys.stderr,
        )
        return 1

    has_pages = repo_data.get("has_pages")
    if not isinstance(has_pages, bool):
        print(
            f"ERROR: expected boolean 'has_pages' for {args.repo}, got: {has_pages!r}",
            file=sys.stderr,
        )
        return 1

    enabled = is_pages_enabled(repo_data)
    output_value = "true" if enabled else "false"

    if args.github_output is not None:
        args.github_output.parent.mkdir(parents=True, exist_ok=True)
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"pages_enabled={output_value}\n")

    if enabled:
        print(f"GitHub Pages is enabled for {args.repo} (has_pages=true).")
        return 0

    event_name = (args.event_name or "").strip() or "unknown"
    notice = format_disabled_summary(
        args.repo,
        event_name=event_name,
        require_pages_on_push=require_pages_on_push,
    )
    if args.step_summary is not None:
        args.step_summary.parent.mkdir(parents=True, exist_ok=True)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(notice + "\n")

    if event_name == "push" and not require_pages_on_push:
        print(
            f"::warning::GitHub Pages is disabled for {args.repo} (has_pages=false) on push; "
            "skipping Pages deployment after docs validation. "
            "Enable GitHub Pages via `.github/workflows/storefront-sync.yml` (`apply: true`) "
            "or run `python3 scripts/automation/storefront_sync.py --apply` with maintainer credentials."
        )
        return 0

    if event_name == "push":
        print(
            f"::error::GitHub Pages is disabled for {args.repo} (has_pages=false) on push "
            "while REQUIRE_PAGES_ON_PUSH=true is active.",
            file=sys.stderr,
        )
    print(
        f"ERROR: GitHub Pages is disabled for {args.repo} (has_pages=false) on {event_name}. "
        "Enable GitHub Pages via `.github/workflows/storefront-sync.yml` (`apply: true`) "
        "or run `python3 scripts/automation/storefront_sync.py --apply` with maintainer credentials.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
