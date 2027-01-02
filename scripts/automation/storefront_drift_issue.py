#!/usr/bin/env python3
"""Deduplicated GitHub tracking issue reconciliation for storefront drift.

Reads the structured JSON report emitted by ``storefront_audit.py --json-report``
and maintains a single open tracking issue identified by ``ISSUE_MARKER``:

- When live drift findings are present: creates one tracking issue if none is
  open, or updates the existing open tracking issue in-place.
- When drift findings return to zero: posts a brief resolution comment and
  closes any open tracking issue automatically.

This script only interacts with GitHub Issues (``issues: write``) and never
mutates repository settings, GitHub Pages, or remote branches.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_sync
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]

DEFAULT_REPO = storefront_audit.DEFAULT_REPO
DEFAULT_API_URL = storefront_audit.DEFAULT_API_URL
ISSUE_MARKER = "<!-- ordinality-storefront-drift-tracker -->"
DEFAULT_ISSUE_TITLE = "Storefront drift detected"


@dataclass(frozen=True)
class DriftIssueAction:
    action: str  # "created" | "updated" | "closed" | "noop"
    issue_numbers: tuple[int, ...]
    finding_count: int


def build_issue_title(repo: str) -> str:
    return f"{DEFAULT_ISSUE_TITLE} ({repo})"


def format_drift_issue_body(
    audit_result: dict[str, Any],
    *,
    run_url: str | None = None,
) -> str:
    """Render the deduplicated tracking issue Markdown body for live drift findings."""
    repo = str(audit_result.get("repo") or DEFAULT_REPO)
    drift = [str(item) for item in (audit_result.get("drift") or [])]
    branch_count = audit_result.get("branch_count")
    max_branches = audit_result.get("max_branches")
    open_bot_pr_count = audit_result.get("open_bot_pr_count")
    max_open_bot_prs = audit_result.get("max_open_bot_prs")

    lines = [
        ISSUE_MARKER,
        f"## Storefront Drift Detected (`{repo}`)",
        "",
        f"The read-only storefront drift audit reported **{len(drift)}** live finding(s).",
        "",
    ]

    metrics: list[str] = []
    if branch_count is not None and max_branches is not None:
        metrics.append(f"- Remote branches: **{branch_count}** (threshold: {max_branches})")
    if open_bot_pr_count is not None and max_open_bot_prs is not None:
        metrics.append(
            f"- Open automation bot PRs: **{open_bot_pr_count}** (threshold: {max_open_bot_prs})"
        )
    if run_url:
        metrics.append(f"- Latest audit run: {run_url}")
    if metrics:
        lines.extend(metrics)
        lines.append("")

    lines.append("### Live Findings")
    lines.append("")
    for item in drift:
        lines.append(f"- {item}")
    lines.extend(
        [
            "",
            "### Maintainer Remediation",
            "",
            "CI remains strictly read-only and never mutates repository settings or deletes remote branches automatically.",
            "To remediate after review:",
            "",
            "1. Run `python3 scripts/automation/storefront_sync.py --dry-run` followed by `python3 scripts/automation/storefront_sync.py --apply` locally with short-lived admin `gh` credentials (recommended; requires no write-scoped token in GitHub Actions), or",
            "2. If a maintainer has explicitly provisioned `STOREFRONT_SYNC_TOKEN` in the `storefront-remediation` environment, manually dispatch **Actions -> Storefront Sync & Hygiene Remediation** (`.github/workflows/storefront-sync.yml`) with `apply: true`.",
            "",
            "Runbook: `docs/github-storefront-and-branch-hygiene.md`.",
            "This tracking issue will close automatically once `storefront-drift.yml` reports zero findings.",
            "",
        ]
    )
    return "\n".join(lines)


def format_resolution_comment(
    audit_result: dict[str, Any],
    *,
    run_url: str | None = None,
) -> str:
    """Render the closing comment when storefront drift returns to zero."""
    repo = str(audit_result.get("repo") or DEFAULT_REPO)
    branch_count = audit_result.get("branch_count")
    max_branches = audit_result.get("max_branches")
    open_bot_pr_count = audit_result.get("open_bot_pr_count")
    max_open_bot_prs = audit_result.get("max_open_bot_prs")

    details: list[str] = []
    if branch_count is not None and max_branches is not None:
        details.append(f"remote branches: {branch_count}/{max_branches}")
    if open_bot_pr_count is not None and max_open_bot_prs is not None:
        details.append(f"open bot PRs: {open_bot_pr_count}/{max_open_bot_prs}")
    detail_suffix = f" ({', '.join(details)})" if details else ""

    lines = [
        f"Storefront drift audit passed for `{repo}` with **0** findings{detail_suffix}.",
    ]
    if run_url:
        lines.append(f"Verified in workflow run: {run_url}")
    lines.append("Closing this tracking issue automatically.")
    return "\n".join(lines)


def find_open_tracking_issues(
    open_issues: list[dict[str, Any]],
    *,
    marker: str = ISSUE_MARKER,
) -> list[dict[str, Any]]:
    """Return open non-PR issues containing the storefront drift tracking marker."""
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


def reconcile_drift_issue(
    audit_result: dict[str, Any],
    *,
    api_url: str,
    repo: str,
    token: str,
    run_url: str | None = None,
    list_open_issues_fn: Callable[..., list[Any]] | None = None,
    request_fn: Callable[..., Any] | None = None,
) -> DriftIssueAction:
    """Create, update, or close the deduplicated storefront drift tracking issue."""
    base = api_url.rstrip("/")
    resolved_list = list_open_issues_fn or storefront_audit.github_api_get_paginated
    resolved_request = request_fn or storefront_sync.github_api_request

    open_issues = resolved_list(
        f"{base}/repos/{repo}/issues?state=open&per_page=100",
        token=token,
    )
    existing = find_open_tracking_issues(open_issues)
    drift = [str(item) for item in (audit_result.get("drift") or [])]

    if drift:
        title = build_issue_title(repo)
        body = format_drift_issue_body(audit_result, run_url=run_url)
        if existing:
            canonical = existing[0]
            number = int(canonical["number"])
            resolved_request(
                "PATCH",
                f"{base}/repos/{repo}/issues/{number}",
                token=token,
                payload={"title": title, "body": body},
            )
            return DriftIssueAction(
                action="updated",
                issue_numbers=(number,),
                finding_count=len(drift),
            )

        created = resolved_request(
            "POST",
            f"{base}/repos/{repo}/issues",
            token=token,
            payload={"title": title, "body": body},
        )
        created_number = int(created["number"]) if isinstance(created, dict) and "number" in created else 0
        return DriftIssueAction(
            action="created",
            issue_numbers=(created_number,) if created_number else (),
            finding_count=len(drift),
        )

    if not existing:
        return DriftIssueAction(action="noop", issue_numbers=(), finding_count=0)

    comment_body = format_resolution_comment(audit_result, run_url=run_url)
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

    return DriftIssueAction(
        action="closed",
        issue_numbers=tuple(closed_numbers),
        finding_count=0,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create, update, or close one deduplicated GitHub tracking issue "
            "from storefront_audit.py --json-report output."
        )
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        required=True,
        help="Path to the JSON report produced by storefront_audit.py --json-report.",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Exit 0 without touching issues if --audit-json does not exist.",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token-env",
        default=None,
        help="Optional environment variable to read the GitHub token from.",
    )
    parser.add_argument(
        "--run-url",
        default=None,
        help="Optional GitHub Actions workflow run URL to include in the issue body.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Optional Markdown file ($GITHUB_STEP_SUMMARY) to append alert reconciliation status to.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.audit_json.is_file():
        if args.allow_missing:
            print(
                f"Audit JSON {args.audit_json} not found; skipping drift tracking issue reconciliation."
            )
            return 0
        print(f"ERROR: audit JSON file not found: {args.audit_json}", file=sys.stderr)
        return 1

    try:
        audit_result = json.loads(args.audit_json.read_text(encoding="utf-8"))
        if not isinstance(audit_result, dict):
            raise ValueError("audit JSON root must be an object")
    except (OSError, ValueError) as exc:
        print(f"ERROR: failed to read audit JSON {args.audit_json}: {exc}", file=sys.stderr)
        return 1

    try:
        token = storefront_audit.resolve_token(args.token_env, allow_anonymous=False)
        assert token is not None
        outcome = reconcile_drift_issue(
            audit_result,
            api_url=args.api_url,
            repo=args.repo,
            token=token,
            run_url=args.run_url,
        )
    except (storefront_audit.StorefrontAuditError, storefront_sync.StorefrontSyncError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    issues_str = ", ".join(f"#{n}" for n in outcome.issue_numbers) if outcome.issue_numbers else "none"
    summary_line = (
        f"Storefront drift issue reconciliation ({args.repo}): "
        f"action={outcome.action}, findings={outcome.finding_count}, issues={issues_str}."
    )
    if args.step_summary is not None:
        args.step_summary.parent.mkdir(parents=True, exist_ok=True)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(f"### Storefront Drift Alert\n\n- {summary_line}\n")

    print(summary_line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
