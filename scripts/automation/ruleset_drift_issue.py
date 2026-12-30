#!/usr/bin/env python3
"""Deduplicated GitHub tracking issue reconciliation for ruleset drift.

Reads the structured JSON report emitted by ``ruleset_sync.py --verify --json-report``
and maintains a single open tracking issue identified by ``ISSUE_MARKER``:

- When live drift findings are present: creates one tracking issue if none is
  open, or updates the existing open tracking issue in-place.
- When drift findings return to zero: posts a brief resolution comment and
  closes any open tracking issue automatically.

This script only interacts with GitHub Issues (``issues: write``) and never
mutates live GitHub rulesets or repository settings.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation import ruleset_sync
except ModuleNotFoundError:
    import ruleset_sync  # type: ignore[no-redef]

DEFAULT_REPO = ruleset_sync.DEFAULT_REPO
DEFAULT_RULESET_ID = ruleset_sync.DEFAULT_RULESET_ID
DEFAULT_API_URL = ruleset_sync.DEFAULT_API_URL
ISSUE_MARKER = "<!-- ordinality-ruleset-drift-tracker -->"
_NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class RulesetDriftIssueError(RuntimeError):
    """Raised when GitHub Issues API requests fail or lack authentication."""


@dataclass(frozen=True)
class DriftIssueAction:
    action: str  # "created" | "updated" | "closed" | "noop"
    issue_numbers: tuple[int, ...]
    finding_count: int


def build_issue_title(repo: str, ruleset_id: int = DEFAULT_RULESET_ID) -> str:
    return f"Ruleset {ruleset_id} drift detected ({repo})"


def format_drift_issue_body(
    audit_result: dict[str, Any],
    *,
    run_url: str | None = None,
) -> str:
    """Render the deduplicated tracking issue Markdown body for live ruleset drift."""
    repo = str(audit_result.get("repo") or DEFAULT_REPO)
    ruleset_id = int(audit_result.get("ruleset_id") or DEFAULT_RULESET_ID)
    drift = [str(item) for item in (audit_result.get("drift") or [])]

    expected_checks = audit_result.get("expected_required_checks")
    if not isinstance(expected_checks, list) or not expected_checks:
        expected_checks = ruleset_sync.expected_status_checks()

    strict_policy = audit_result.get(
        "strict_required_status_checks_policy",
        ruleset_sync.EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY,
    )

    lines = [
        ISSUE_MARKER,
        f"## Ruleset `{ruleset_id}` Drift Detected (`{repo}`)",
        "",
        f"The read-only ruleset drift audit reported **{len(drift)}** live finding(s).",
        "",
    ]
    if run_url:
        lines.append(f"- Latest audit run: {run_url}")
        lines.append("")

    lines.append("### Live Findings")
    lines.append("")
    for item in drift:
        lines.append(f"- {item}")

    lines.extend(
        [
            "",
            "### Expected Contract",
            "",
            f"- `strict_required_status_checks_policy`: `{strict_policy}`",
            "- Required status checks:",
        ]
    )
    for check in expected_checks:
        if isinstance(check, dict) and "context" in check:
            lines.append(
                f"  - `{check['context']}` (`integration_id`: `{check.get('integration_id')}`)"
            )

    repair_cmd = "python3 scripts/automation/ruleset_sync.py --apply"
    verify_cmd = "python3 scripts/automation/ruleset_sync.py --verify"
    if repo != DEFAULT_REPO:
        repair_cmd += f" --repo {repo}"
        verify_cmd += f" --repo {repo}"
    if ruleset_id != DEFAULT_RULESET_ID:
        repair_cmd += f" --ruleset-id {ruleset_id}"
        verify_cmd += f" --ruleset-id {ruleset_id}"

    lines.extend(
        [
            "",
            "### Maintainer Remediation",
            "",
            "Scheduled and push-triggered CI never mutates live GitHub rulesets automatically.",
            "To remediate after review:",
            "",
            "1. Ensure the protected `ruleset-remediation` GitHub Environment and environment-scoped `RULESET_SYNC_TOKEN` secret are configured per `docs/github-storefront-and-branch-hygiene.md#one-time-ruleset-remediation-environment-setup`.",
            "2. Dispatch **Actions -> Ruleset Sync Remediation** (`.github/workflows/ruleset-sync.yml`) with `apply: true`, review the `ruleset-sync-dry-run-plan` artifact, and approve the `ruleset-remediation` environment gate, or",
            f"3. Run `{repair_cmd}` followed by `{verify_cmd}` locally with admin `gh` credentials.",
            "",
            "This tracking issue will close automatically once `.github/workflows/ruleset-drift.yml` reports zero findings.",
            "",
        ]
    )
    return "\n".join(lines)


def format_resolution_comment(
    audit_result: dict[str, Any],
    *,
    run_url: str | None = None,
) -> str:
    """Render the closing comment when ruleset drift returns to zero."""
    repo = str(audit_result.get("repo") or DEFAULT_REPO)
    ruleset_id = int(audit_result.get("ruleset_id") or DEFAULT_RULESET_ID)

    lines = [
        f"Ruleset `{ruleset_id}` drift audit passed for `{repo}` with **0** findings.",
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
    """Return open non-PR issues containing the ruleset drift tracking marker."""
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
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise RulesetDriftIssueError(
                f"Required environment variable {token_env} is not set or empty."
            )
        return token

    for env_name in ("GITHUB_TOKEN", "GH_TOKEN"):
        token = os.environ.get(env_name, "").strip()
        if token:
            return token

    try:
        output = subprocess.check_output(
            ["gh", "auth", "token"],
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        token = output.decode("utf-8", errors="replace").strip()
        if token:
            return token
    except (OSError, subprocess.SubprocessError):
        pass

    raise RulesetDriftIssueError(
        "No GitHub API token found. Set GITHUB_TOKEN or GH_TOKEN (or authenticate with `gh auth login`)."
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
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "ordinality-ruleset-drift-issue",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)
        raise RulesetDriftIssueError(
            f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RulesetDriftIssueError(
            f"GitHub API {method} {url} network error: {exc.reason}"
        ) from exc


def github_api_get_paginated(
    url: str,
    *,
    token: str,
    max_pages: int = 50,
    timeout: int = 30,
) -> list[Any]:
    """Fetch all pages of a GitHub REST API list endpoint."""
    items: list[Any] = []
    next_url: str | None = url
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "ordinality-ruleset-drift-issue",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    for _ in range(max_pages):
        if not next_url:
            break
        request = urllib.request.Request(next_url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8")
                page_data = json.loads(body) if body.strip() else []
                link_header = response.headers.get("Link") or ""
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
                parsed = json.loads(err_body)
                detail = parsed.get("message") or err_body
            except Exception:
                detail = exc.reason if isinstance(exc.reason, str) else str(exc)
            raise RulesetDriftIssueError(
                f"GitHub API GET {next_url} failed with HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RulesetDriftIssueError(
                f"GitHub API GET {next_url} network error: {exc.reason}"
            ) from exc

        if isinstance(page_data, list):
            items.extend(page_data)
        match = _NEXT_LINK_RE.search(link_header)
        next_url = match.group(1) if match else None

    return items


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
    """Create, update, or close the deduplicated ruleset drift tracking issue."""
    base = api_url.rstrip("/")
    resolved_list = list_open_issues_fn or github_api_get_paginated
    resolved_request = request_fn or github_api_request

    open_issues = resolved_list(
        f"{base}/repos/{repo}/issues?state=open&per_page=100",
        token=token,
    )
    existing = find_open_tracking_issues(open_issues)
    drift = [str(item) for item in (audit_result.get("drift") or [])]
    ruleset_id = int(audit_result.get("ruleset_id") or DEFAULT_RULESET_ID)

    if drift:
        title = build_issue_title(repo, ruleset_id)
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
        created_number = (
            int(created["number"])
            if isinstance(created, dict) and "number" in created
            else 0
        )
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
            "from ruleset_sync.py --verify --json-report output."
        )
    )
    parser.add_argument(
        "--audit-json",
        type=Path,
        required=True,
        help="Path to the JSON report produced by ruleset_sync.py --verify --json-report.",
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
                f"Audit JSON {args.audit_json} not found; skipping ruleset drift tracking issue reconciliation."
            )
            return 0
        print(f"ERROR: audit JSON file not found: {args.audit_json}", file=sys.stderr)
        return 1

    try:
        audit_result = json.loads(args.audit_json.read_text(encoding="utf-8"))
        if not isinstance(audit_result, dict):
            raise ValueError("audit JSON root must be an object")
    except (OSError, ValueError) as exc:
        print(
            f"ERROR: failed to read audit JSON {args.audit_json}: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        token = resolve_token(args.token_env)
        outcome = reconcile_drift_issue(
            audit_result,
            api_url=args.api_url,
            repo=args.repo,
            token=token,
            run_url=args.run_url,
        )
    except RulesetDriftIssueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    issues_str = (
        ", ".join(f"#{n}" for n in outcome.issue_numbers)
        if outcome.issue_numbers
        else "none"
    )
    summary_line = (
        f"Ruleset drift issue reconciliation ({args.repo}): "
        f"action={outcome.action}, findings={outcome.finding_count}, issues={issues_str}."
    )
    if args.step_summary is not None:
        args.step_summary.parent.mkdir(parents=True, exist_ok=True)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(f"### Ruleset Drift Alert\n\n- {summary_line}\n")

    print(summary_line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
