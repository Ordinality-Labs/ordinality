#!/usr/bin/env python3
"""Deduplicated GitHub tracking issue reconciliation for site deploy failures.

Maintains a single open tracking issue identified by ``ISSUE_MARKER`` when
``deploy`` or ``scheduled-parity`` fails on ``main`` in
``.github/workflows/site-deploy.yml``:

- When ``deploy`` or ``scheduled-parity`` fails: creates one tracking issue if
  none is open, or updates the canonical open tracking issue in-place.
- When a subsequent run on ``main`` succeeds: posts a brief resolution comment
  and closes any open tracking issue automatically.

This script only interacts with GitHub Issues (``issues: write``) and never
reads or prints Cloudflare deployment credentials.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_API_URL = "https://api.github.com"
ISSUE_MARKER = "<!-- ordinality-site-deploy-alert -->"
GITHUB_API_ACCEPT_HEADER = "application/vnd.github+json"
GITHUB_API_VERSION_HEADER = "2022-11-28"
USER_AGENT = "ordinality-site-deploy-alert"
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class SiteDeployAlertError(RuntimeError):
    """Raised when GitHub Issues API requests fail or lack authentication."""


@dataclass(frozen=True)
class AlertIssueAction:
    action: str  # "created" | "updated" | "closed" | "noop"
    issue_numbers: tuple[int, ...]
    failed_jobs: tuple[str, ...]


def classify_failed_jobs(
    deploy_result: str,
    scheduled_parity_result: str,
) -> tuple[str, ...]:
    """Return the failed job names from site-deploy.yml job outcomes."""
    failed: list[str] = []
    if deploy_result.strip().lower() == "failure":
        failed.append("deploy")
    if scheduled_parity_result.strip().lower() == "failure":
        failed.append("scheduled-parity")
    return tuple(failed)


def build_issue_title(repo: str) -> str:
    return f"Production site deploy or live parity failed ({repo})"


def format_alert_issue_body(
    repo: str,
    failed_jobs: tuple[str, ...],
    *,
    event_name: str = "",
    commit_sha: str = "",
    run_url: str | None = None,
) -> str:
    """Render the deduplicated tracking issue Markdown body for site deploy alerts."""
    jobs_md = ", ".join(f"`{job}`" for job in failed_jobs)
    lines = [
        ISSUE_MARKER,
        f"## Production Site Deploy / Live Parity Failure (`{repo}`)",
        "",
        f"`.github/workflows/site-deploy.yml` failed on `main` in job(s): {jobs_md}.",
        "",
    ]
    if event_name:
        lines.append(f"- Trigger event: `{event_name}`")
    if commit_sha:
        lines.append(f"- Commit: `{commit_sha}`")
    if run_url:
        lines.append(f"- Latest failed run: {run_url}")
    if event_name or commit_sha or run_url:
        lines.append("")

    lines.extend(
        [
            "### Maintainer Remediation",
            "",
            "1. Inspect the failed workflow run summary and logs above.",
            "2. If deployment failed due to missing or expired Cloudflare credentials, configure `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in the `production-site` GitHub Environment (restricted to `main`) per `site/README.md` (`### production-site GitHub Environment setup`).",
            "3. Ensure the Cloudflare API token has minimum-privilege scopes: Account **Workers Scripts: Edit** and Zone **Zone Routes: Edit** for `ordinality.dev`.",
            "4. Dispatch **Actions -> Deploy Site Worker** (`.github/workflows/site-deploy.yml`) from `main` with `dry_run: false` and verify `node site/live_parity.mjs` and `python3 site/site_audit.py --check-live` pass.",
            "",
            "This tracking issue will close automatically once a subsequent `deploy` or `scheduled-parity` run on `main` succeeds.",
            "",
        ]
    )
    return "\n".join(lines)


def format_resolution_comment(
    repo: str,
    *,
    event_name: str = "",
    commit_sha: str = "",
    run_url: str | None = None,
) -> str:
    """Render the closing comment when site deploy or live parity recovers."""
    lines = [
        f"`.github/workflows/site-deploy.yml` succeeded on `main` for `{repo}`.",
    ]
    if event_name:
        lines.append(f"- Trigger event: `{event_name}`")
    if commit_sha:
        lines.append(f"- Commit: `{commit_sha}`")
    if run_url:
        lines.append(f"- Verified in workflow run: {run_url}")
    lines.append("Closing this tracking issue automatically.")
    return "\n".join(lines)


def find_open_alert_issues(
    open_issues: list[dict[str, Any]],
    *,
    marker: str = ISSUE_MARKER,
) -> list[dict[str, Any]]:
    """Return open non-PR issues containing the site deploy alert marker."""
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
    candidates: list[str] = []
    if token_env:
        candidates.append(token_env)
    candidates.extend(["GITHUB_TOKEN", "GH_TOKEN"])
    for env_name in candidates:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    raise SiteDeployAlertError(
        "No GitHub API token found. Set GITHUB_TOKEN or GH_TOKEN."
    )


def _extract_next_link(headers: Mapping[str, str]) -> str | None:
    link_header = headers.get("link") or headers.get("Link") or ""
    if not link_header:
        for key, value in headers.items():
            if key.lower() == "link":
                link_header = value
                break
    match = NEXT_LINK_RE.search(link_header)
    return match.group(1) if match else None


def _github_api_request_with_headers(
    method: str,
    url: str,
    *,
    token: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
) -> tuple[Any, dict[str, str]]:
    headers = {
        "Accept": GITHUB_API_ACCEPT_HEADER,
        "Authorization": f"Bearer {token}",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": GITHUB_API_VERSION_HEADER,
    }
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            parsed_body = json.loads(body) if body.strip() else {}
            return parsed_body, resp_headers
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)
        raise SiteDeployAlertError(
            f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise SiteDeployAlertError(
            f"GitHub API {method} {url} network error: {exc.reason}"
        ) from exc


def github_api_request(
    method: str,
    url: str,
    *,
    token: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
) -> Any:
    """Perform an authenticated GitHub REST API request."""
    body, _ = _github_api_request_with_headers(
        method,
        url,
        token=token,
        payload=payload,
        timeout=timeout,
    )
    return body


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
    for _ in range(max_pages):
        if not next_url:
            break
        page, headers = _github_api_request_with_headers(
            "GET",
            next_url,
            token=token,
            timeout=timeout,
        )
        if isinstance(page, list):
            items.extend(page)
        next_url = _extract_next_link(headers)
    return items


def reconcile_alert_issue(
    repo: str,
    deploy_result: str,
    scheduled_parity_result: str,
    *,
    api_url: str,
    token: str,
    event_name: str = "",
    commit_sha: str = "",
    run_url: str | None = None,
    list_open_issues_fn: Callable[..., list[Any]] | None = None,
    request_fn: Callable[..., Any] | None = None,
) -> AlertIssueAction:
    """Create, update, or close the deduplicated site deploy alert issue."""
    base = api_url.rstrip("/")
    resolved_list = list_open_issues_fn or github_api_get_paginated
    resolved_request = request_fn or github_api_request

    open_issues = resolved_list(
        f"{base}/repos/{repo}/issues?state=open&per_page=100",
        token=token,
    )
    existing = find_open_alert_issues(open_issues)
    failed_jobs = classify_failed_jobs(deploy_result, scheduled_parity_result)

    if failed_jobs:
        title = build_issue_title(repo)
        body = format_alert_issue_body(
            repo,
            failed_jobs,
            event_name=event_name,
            commit_sha=commit_sha,
            run_url=run_url,
        )
        if existing:
            canonical = existing[0]
            number = int(canonical["number"])
            resolved_request(
                "PATCH",
                f"{base}/repos/{repo}/issues/{number}",
                token=token,
                payload={"title": title, "body": body},
            )
            return AlertIssueAction(
                action="updated",
                issue_numbers=(number,),
                failed_jobs=failed_jobs,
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
        return AlertIssueAction(
            action="created",
            issue_numbers=(created_number,) if created_number else (),
            failed_jobs=failed_jobs,
        )

    if not existing:
        return AlertIssueAction(action="noop", issue_numbers=(), failed_jobs=())

    comment_body = format_resolution_comment(
        repo,
        event_name=event_name,
        commit_sha=commit_sha,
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

    return AlertIssueAction(
        action="closed",
        issue_numbers=tuple(closed_numbers),
        failed_jobs=(),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create, update, or close one deduplicated GitHub tracking issue "
            "for .github/workflows/site-deploy.yml failures on main."
        )
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--deploy-result",
        default="skipped",
        help="Outcome of the deploy job (success, failure, skipped, cancelled).",
    )
    parser.add_argument(
        "--scheduled-parity-result",
        default="skipped",
        help="Outcome of the scheduled-parity job (success, failure, skipped, cancelled).",
    )
    parser.add_argument(
        "--event-name",
        default="",
        help="Optional GitHub Actions event name (push, schedule, workflow_dispatch).",
    )
    parser.add_argument(
        "--commit-sha",
        default="",
        help="Optional Git commit SHA for the workflow run.",
    )
    parser.add_argument(
        "--run-url",
        default=None,
        help="Optional GitHub Actions workflow run URL.",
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
        "--step-summary",
        type=Path,
        default=None,
        help="Optional Markdown file ($GITHUB_STEP_SUMMARY) to append alert status to.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        token = resolve_token(args.token_env)
        outcome = reconcile_alert_issue(
            args.repo,
            args.deploy_result,
            args.scheduled_parity_result,
            api_url=args.api_url,
            token=token,
            event_name=args.event_name,
            commit_sha=args.commit_sha,
            run_url=args.run_url,
        )
    except SiteDeployAlertError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    issues_str = (
        ", ".join(f"#{n}" for n in outcome.issue_numbers)
        if outcome.issue_numbers
        else "none"
    )
    failed_str = ", ".join(outcome.failed_jobs) if outcome.failed_jobs else "none"
    summary_line = (
        f"Site deploy alert reconciliation ({args.repo}): "
        f"action={outcome.action}, failed_jobs={failed_str}, issues={issues_str}."
    )
    if args.step_summary is not None:
        args.step_summary.parent.mkdir(parents=True, exist_ok=True)
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(f"### Site Deploy Alert\n\n- {summary_line}\n")

    print(summary_line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
