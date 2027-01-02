#!/usr/bin/env python3
"""Deduplicated GitHub tracking issue reconciliation for shard weights PR fallback.

Maintains a single open tracking issue identified by ``ISSUE_MARKER`` for
``.github/workflows/refresh-windows-shard-weights.yml``:

- When consolidated PR publication falls back to workflow artifacts
  (``--fallback-artifacts true``): creates one tracking issue if none is open,
  or updates the oldest open tracking issue in-place with drifted platforms,
  artifact details, and GitHub App remediation steps.
- When consolidated PR publication succeeds (``--published true``): posts a
  brief resolution comment and closes any open tracking issue(s) automatically.
- Otherwise (e.g. ``no_diff`` or an unrelated failure): leaves issues untouched.

This script only interacts with GitHub Issues (``issues: write``) and never
mutates repository settings, pull requests, or remote branches.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation.github_api import (
        github_api_get_paginated as _github_api_get_paginated,
        github_api_request as _github_api_request,
    )
    from scripts.automation.github_token import resolve_github_token
except ModuleNotFoundError:
    from github_api import (  # type: ignore[no-redef]
        github_api_get_paginated as _github_api_get_paginated,
        github_api_request as _github_api_request,
    )
    from github_token import resolve_github_token  # type: ignore[no-redef]

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_ARTIFACT_NAME = "shard-weights-refresh"
DEFAULT_BRANCH = "chore/refresh-shard-weights"
ISSUE_MARKER = "<!-- ordinality-shard-weights-fallback-tracker -->"


class ShardWeightsFallbackIssueError(RuntimeError):
    """Raised when GitHub Issues API requests fail or lack authentication."""


@dataclass(frozen=True)
class FallbackIssueAction:
    action: str  # "created" | "updated" | "closed" | "noop"
    issue_numbers: tuple[int, ...]


def build_issue_title(repo: str) -> str:
    return f"Shard weights refresh PR publication fallback ({repo})"


def format_fallback_issue_body(
    *,
    repo: str,
    platforms: list[str],
    max_delta_secs: str = "",
    artifact_name: str = DEFAULT_ARTIFACT_NAME,
    branch: str = DEFAULT_BRANCH,
    run_url: str | None = None,
) -> str:
    """Render the deduplicated tracking issue Markdown body for PR fallback."""
    platforms_display = ", ".join(f"`{p}`" for p in platforms) if platforms else "`unknown`"
    lines = [
        ISSUE_MARKER,
        f"## Shard Weights Refresh PR Publication Fallback (`{repo}`)",
        "",
        "Automated consolidated pull request publication in "
        "`.github/workflows/refresh-windows-shard-weights.yml` fell back to workflow artifacts.",
        "",
        f"- **Drifted platforms:** {platforms_display}",
        f"- **Target branch:** `{branch}`",
        f"- **Uploaded artifact:** `{artifact_name}`",
    ]
    if max_delta_secs.strip():
        lines.append(f"- **Max absolute weight drift:** `{max_delta_secs.strip()}s`")
    if run_url:
        lines.append(f"- **Latest workflow run:** {run_url}")
    lines.extend(
        [
            "",
            "### Maintainer Remediation",
            "",
            "1. Install a least-privilege GitHub App on this repository with "
            "`contents: write` and `pull-requests: write` permissions.",
            "2. Configure repository secrets `SHARD_WEIGHTS_APP_ID` and "
            "`SHARD_WEIGHTS_APP_PRIVATE_KEY` so automated refresh PRs open cleanly "
            "and trigger ruleset `29454572` required checks automatically.",
            "3. Re-run **Actions -> Refresh Windows Shard Weights** "
            "(`.github/workflows/refresh-windows-shard-weights.yml`), or download the "
            f"`{artifact_name}` artifact from the latest run to apply the refreshed "
            "`.config/*-shard-weights.json` manifests manually.",
            "",
            "This tracking issue will close automatically once consolidated PR publication succeeds.",
            "",
        ]
    )
    return "\n".join(lines)


def format_resolution_comment(
    *,
    repo: str,
    pr_url: str = "",
    token_source: str = "",
    run_url: str | None = None,
) -> str:
    """Render the closing comment when automated PR publication succeeds."""
    lines = [
        f"Consolidated shard weights refresh PR publication succeeded for `{repo}`.",
    ]
    if pr_url.strip():
        lines.append(f"- Pull request: {pr_url.strip()}")
    if token_source.strip():
        lines.append(f"- Credential source: `{token_source.strip()}`")
    if run_url:
        lines.append(f"- Verified in workflow run: {run_url}")
    lines.append("Closing this tracking issue automatically.")
    return "\n".join(lines)


def find_open_tracking_issues(
    open_issues: list[dict[str, Any]],
    *,
    marker: str = ISSUE_MARKER,
) -> list[dict[str, Any]]:
    """Return open non-PR issues containing the shard weights fallback marker."""
    matches: list[dict[str, Any]] = []
    for item in open_issues:
        if not isinstance(item, dict):
            continue
        if "pull_request" in item:
            continue
        if item.get("state", "open") != "open":
            continue
        body = item.get("body")
        if isinstance(body, str) and marker in body:
            matches.append(item)
    matches.sort(key=lambda issue: int(issue.get("number", 0)))
    return matches


def resolve_token(token_env: str | None = None) -> str:
    """Resolve a GitHub API token with issues: write permission."""
    return resolve_github_token(
        token_env,
        fallback_envs=("GITHUB_TOKEN", "GH_TOKEN"),
        allow_anonymous=False,
        error_cls=ShardWeightsFallbackIssueError,
        missing_token_message=(
            "No GitHub API token found. Set GITHUB_TOKEN or GH_TOKEN "
            "(or authenticate with `gh auth login`)."
        ),
    )


def github_api_request(
    method: str,
    url: str,
    *,
    token: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
) -> Any:
    """Perform an authenticated GitHub REST API request."""
    return _github_api_request(
        method,
        url,
        token=token,
        user_agent="ordinality-shard-weights-fallback-issue",
        payload=payload,
        timeout=timeout,
        empty_response={},
        error_cls=ShardWeightsFallbackIssueError,
    )


def github_api_get_paginated(
    url: str,
    *,
    token: str,
    max_pages: int = 50,
    timeout: int = 30,
) -> list[Any]:
    """Fetch all pages of a GitHub REST API list endpoint."""
    return _github_api_get_paginated(
        url,
        token=token,
        user_agent="ordinality-shard-weights-fallback-issue",
        max_pages=max_pages,
        timeout=timeout,
        require_list=False,
        error_cls=ShardWeightsFallbackIssueError,
    )


def reconcile_fallback_issue(
    *,
    fallback_artifacts: bool,
    published: bool,
    api_url: str,
    repo: str,
    token: str,
    platforms: list[str] | None = None,
    max_delta_secs: str = "",
    artifact_name: str = DEFAULT_ARTIFACT_NAME,
    branch: str = DEFAULT_BRANCH,
    pr_url: str = "",
    token_source: str = "",
    run_url: str | None = None,
    list_open_issues_fn: Callable[..., list[Any]] | None = None,
    request_fn: Callable[..., Any] | None = None,
) -> FallbackIssueAction:
    """Create, update, or close the deduplicated fallback tracking issue."""
    if not fallback_artifacts and not published:
        return FallbackIssueAction(action="noop", issue_numbers=())

    base = api_url.rstrip("/")
    resolved_list = list_open_issues_fn or github_api_get_paginated
    resolved_request = request_fn or github_api_request

    open_issues = resolved_list(
        f"{base}/repos/{repo}/issues?state=open&per_page=100",
        token=token,
    )
    existing = find_open_tracking_issues(open_issues)

    if fallback_artifacts:
        title = build_issue_title(repo)
        body = format_fallback_issue_body(
            repo=repo,
            platforms=platforms or [],
            max_delta_secs=max_delta_secs,
            artifact_name=artifact_name,
            branch=branch,
            run_url=run_url,
        )
        if existing:
            number = int(existing[0]["number"])
            resolved_request(
                "PATCH",
                f"{base}/repos/{repo}/issues/{number}",
                token=token,
                payload={"title": title, "body": body},
            )
            return FallbackIssueAction(action="updated", issue_numbers=(number,))

        created = resolved_request(
            "POST",
            f"{base}/repos/{repo}/issues",
            token=token,
            payload={"title": title, "body": body},
        )
        created_number = (
            int(created["number"])
            if isinstance(created, dict) and "number" in created
            else 0
        )
        return FallbackIssueAction(
            action="created",
            issue_numbers=(created_number,) if created_number else (),
        )

    if not existing:
        return FallbackIssueAction(action="noop", issue_numbers=())

    comment_body = format_resolution_comment(
        repo=repo,
        pr_url=pr_url,
        token_source=token_source,
        run_url=run_url,
    )
    closed_numbers: list[int] = []
    for issue in existing:
        number = int(issue["number"])
        resolved_request(
            "POST",
            f"{base}/repos/{repo}/issues/{number}/comments",
            token=token,
            payload={"body": comment_body},
        )
        resolved_request(
            "PATCH",
            f"{base}/repos/{repo}/issues/{number}",
            token=token,
            payload={"state": "closed", "state_reason": "completed"},
        )
        closed_numbers.append(number)
    return FallbackIssueAction(action="closed", issue_numbers=tuple(closed_numbers))


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() == "true"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create, update, or close one deduplicated GitHub tracking issue "
            "when shard weights PR publication falls back to artifacts."
        )
    )
    parser.add_argument("--fallback-artifacts", default="false", help="'true' if PR publication fell back.")
    parser.add_argument("--published", default="false", help="'true' if consolidated PR was published.")
    parser.add_argument("--platforms", default="", help="Comma-separated list of drifted platforms.")
    parser.add_argument("--max-delta-secs", default="", help="Max absolute weight drift in seconds.")
    parser.add_argument("--artifact-name", default=DEFAULT_ARTIFACT_NAME, help="Uploaded fallback artifact name.")
    parser.add_argument("--branch", default=DEFAULT_BRANCH, help="Target consolidated refresh branch.")
    parser.add_argument("--pr-url", default="", help="Published PR URL (used in resolution comments).")
    parser.add_argument("--token-source", default="", help="Credential source used to publish the PR.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repository in owner/name format.")
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL))
    parser.add_argument("--token-env", default=None, help="Optional env var to read the GitHub token from.")
    parser.add_argument("--run-url", default=None, help="Optional GitHub Actions workflow run URL.")
    parser.add_argument("--step-summary", type=Path, default=None, help="Optional $GITHUB_STEP_SUMMARY path.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    fallback_artifacts = _parse_bool(args.fallback_artifacts)
    published = _parse_bool(args.published)
    platforms = [item.strip() for item in args.platforms.split(",") if item.strip()]

    if not fallback_artifacts and not published:
        print(
            f"Shard weights fallback issue reconciliation ({args.repo}): "
            "action=noop (neither fallback nor publish occurred)."
        )
        return 0

    try:
        token = resolve_token(args.token_env)
        outcome = reconcile_fallback_issue(
            fallback_artifacts=fallback_artifacts,
            published=published,
            api_url=args.api_url,
            repo=args.repo,
            token=token,
            platforms=platforms,
            max_delta_secs=args.max_delta_secs,
            artifact_name=args.artifact_name,
            branch=args.branch,
            pr_url=args.pr_url,
            token_source=args.token_source,
            run_url=args.run_url,
        )
    except ShardWeightsFallbackIssueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    issues_str = (
        ", ".join(f"#{n}" for n in outcome.issue_numbers)
        if outcome.issue_numbers
        else "none"
    )
    summary_line = (
        f"Shard weights fallback issue reconciliation ({args.repo}): "
        f"action={outcome.action}, fallback={str(fallback_artifacts).lower()}, "
        f"published={str(published).lower()}, issues={issues_str}."
    )
    if args.step_summary is not None:
        args.step_summary.parent.mkdir(parents=True, exist_ok=True)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(f"### Shard Weights Fallback Alert\n\n- {summary_line}\n")

    print(summary_line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
