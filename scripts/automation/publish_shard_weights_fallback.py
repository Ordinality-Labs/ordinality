#!/usr/bin/env python3
"""Fallback branch-compare and deduplicated tracking issue helpers for shard weights PRs."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

DEFAULT_GITHUB_SERVER_URL = "https://github.com"

CommandRunner = Callable[
    [Sequence[str], Mapping[str, str] | None],
    subprocess.CompletedProcess[str],
]


@dataclass(frozen=True)
class FallbackIssueResult:
    action: str  # "created" | "updated" | "failed" | "skipped"
    issue_number: str = ""
    issue_url: str = ""
    detail: str = ""


def build_compare_url(
    *,
    server_url: str,
    repo: str,
    base_branch: str,
    branch: str,
) -> str:
    if not repo.strip() or not branch.strip():
        return ""
    clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
    return f"{clean_server}/{repo.strip()}/compare/{base_branch}...{branch}?expand=1"


def build_issue_marker(branch: str) -> str:
    return f"<!-- ordinality-shard-weights-drift:{branch} -->"


def _extract_issue_url(
    stdout: str,
    *,
    server_url: str,
    repo: str,
    issue_number: str = "",
) -> str:
    for line in (stdout or "").splitlines():
        match = re.search(r"https?://\S+/issues/\d+", line.strip())
        if match:
            return match.group(0)
    if issue_number.strip() and repo.strip():
        clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
        return f"{clean_server}/{repo.strip()}/issues/{issue_number.strip()}"
    return ""


def _extract_issue_number(issue_url: str, fallback_number: str = "") -> str:
    if fallback_number.strip():
        return fallback_number.strip()
    match = re.search(r"/issues/(\d+)\b", issue_url or "")
    return match.group(1) if match else ""


def format_fallback_issue_body(
    *,
    manifests: Sequence[str],
    branch: str,
    pr_body: str,
    reason: str,
    compare_url: str,
    artifact_name: str | None,
    run_url: str,
) -> str:
    marker = build_issue_marker(branch)
    manifest_display = ", ".join(f"`{item}`" for item in manifests)
    lines = [
        marker,
        "## Automated Shard Weights Refresh (PR Policy Fallback)",
        "",
        "Automated pull request creation was blocked by repository policy. "
        "The refreshed manifest has been prepared and preserved for manual PR creation.",
        "",
        f"- **Manifest:** {manifest_display}",
        f"- **Branch:** `{branch}`",
    ]
    if compare_url:
        lines.append(f"- **Open PR from branch:** {compare_url}")
    if artifact_name:
        artifact_line = f"- **14-day artifact:** `{artifact_name}`"
        if run_url:
            artifact_line += f" (workflow run: {run_url})"
        lines.append(artifact_line)
    elif run_url:
        lines.append(f"- **Workflow run:** {run_url}")
    lines.append(f"- **Policy block detail:** {reason}")
    if pr_body.strip():
        lines.extend(["", "### Refresh Summary", "", pr_body.strip()])
    lines.extend(
        [
            "",
            "### Restore Automated Pull Requests",
            "",
            "Configure either:",
            "1. GitHub App secrets `SHARD_WEIGHTS_APP_ID` and `SHARD_WEIGHTS_APP_PRIVATE_KEY` "
            "(`contents: write`, `pull-requests: write`), or",
            "2. Repository PAT secret `SHARD_WEIGHTS_TOKEN` (`contents: write`, `pull-requests: write`).",
            "",
        ]
    )
    return "\n".join(lines)


def reconcile_fallback_issue(
    *,
    repo: str,
    branch: str,
    manifests: Sequence[str],
    issue_title: str,
    pr_body: str,
    reason: str,
    compare_url: str,
    artifact_name: str | None,
    run_url: str,
    server_url: str,
    runner: CommandRunner,
    gh_env: Mapping[str, str],
) -> FallbackIssueResult:
    """Create or update a single deduplicated drift tracking issue on PR 403 fallback."""
    if not repo.strip():
        return FallbackIssueResult(action="skipped", detail="GITHUB_REPOSITORY is unset.")

    marker = build_issue_marker(branch)
    body = format_fallback_issue_body(
        manifests=manifests,
        branch=branch,
        pr_body=pr_body,
        reason=reason,
        compare_url=compare_url,
        artifact_name=artifact_name,
        run_url=run_url,
    )

    list_cmd = [
        "gh",
        "issue",
        "list",
        "--repo",
        repo,
        "--state",
        "open",
        "--limit",
        "100",
        "--json",
        "number,body,url",
    ]
    list_proc = runner(list_cmd, gh_env)
    if list_proc.returncode != 0:
        detail = (list_proc.stderr or list_proc.stdout or "").strip()
        return FallbackIssueResult(
            action="failed",
            detail=f"Listing open tracking issues failed ({detail or f'exit {list_proc.returncode}'}).",
        )

    existing_number = ""
    existing_url = ""
    try:
        issues = json.loads(list_proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        return FallbackIssueResult(
            action="failed",
            detail=f"Failed to parse open issues JSON: {exc}",
        )
    if isinstance(issues, list):
        matches = [
            item
            for item in issues
            if isinstance(item, dict)
            and isinstance(item.get("body"), str)
            and marker in item["body"]
            and item.get("number") is not None
        ]
        matches.sort(key=lambda item: int(item["number"]))
        if matches:
            existing_number = str(matches[0]["number"])
            existing_url = str(matches[0].get("url") or "")

    if existing_number:
        edit_cmd = [
            "gh",
            "issue",
            "edit",
            existing_number,
            "--repo",
            repo,
            "--title",
            issue_title,
            "--body",
            body,
        ]
        edit_proc = runner(edit_cmd, gh_env)
        if edit_proc.returncode != 0:
            detail = (edit_proc.stderr or edit_proc.stdout or "").strip()
            return FallbackIssueResult(
                action="failed",
                issue_number=existing_number,
                issue_url=existing_url,
                detail=f"Updating tracking issue #{existing_number} failed ({detail or f'exit {edit_proc.returncode}'}).",
            )
        issue_url = existing_url or _extract_issue_url(
            edit_proc.stdout or "",
            server_url=server_url,
            repo=repo,
            issue_number=existing_number,
        )
        return FallbackIssueResult(
            action="updated",
            issue_number=existing_number,
            issue_url=issue_url,
        )

    create_cmd = [
        "gh",
        "issue",
        "create",
        "--repo",
        repo,
        "--title",
        issue_title,
        "--body",
        body,
    ]
    create_proc = runner(create_cmd, gh_env)
    if create_proc.returncode != 0:
        detail = (create_proc.stderr or create_proc.stdout or "").strip()
        return FallbackIssueResult(
            action="failed",
            detail=f"Creating tracking issue failed ({detail or f'exit {create_proc.returncode}'}).",
        )
    issue_url = _extract_issue_url(
        create_proc.stdout or "",
        server_url=server_url,
        repo=repo,
    )
    issue_number = _extract_issue_number(issue_url)
    return FallbackIssueResult(
        action="created",
        issue_number=issue_number,
        issue_url=issue_url,
    )


def append_remediation_summary(
    summary_path: Path | None,
    *,
    manifest: str | Sequence[str],
    branch: str,
    reason: str,
    drift_report: str | None,
    artifact_name: str | None,
    branch_status: str | None = None,
    compare_url: str = "",
    issue_result: FallbackIssueResult | None = None,
    run_url: str = "",
) -> None:
    if summary_path is None:
        return
    manifests = [manifest] if isinstance(manifest, str) else list(manifest)
    manifest_display = ", ".join(f"`{item}`" for item in manifests)
    branch_note = (
        branch_status
        if branch_status is not None
        else f"Skipped pushing `{branch}` so no orphaned remote branch was created."
    )
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "### Shard Weights PR Publication Skipped (Artifact Fallback)",
        "",
        f"- **Reason:** {reason}",
        f"- **Branch protection:** {branch_note}",
        f"- **Updated manifest:** {manifest_display}",
    ]
    if compare_url:
        lines.append(f"- **Branch compare view:** {compare_url}")
    if issue_result is not None and issue_result.action in ("created", "updated"):
        issue_ref = (
            f"[#{issue_result.issue_number}]({issue_result.issue_url})"
            if issue_result.issue_number and issue_result.issue_url
            else (issue_result.issue_url or f"#{issue_result.issue_number}")
        )
        lines.append(f"- **Tracking issue ({issue_result.action}):** {issue_ref}")
    elif issue_result is not None and issue_result.action == "failed" and issue_result.detail:
        lines.append(f"- **Tracking issue fallback:** {issue_result.detail}")
    if drift_report:
        lines.append(f"- **Drift report:** `{drift_report}`")
    if artifact_name:
        artifact_line = f"- **Uploaded artifact:** `{artifact_name}`"
        if run_url:
            artifact_line += f" (workflow run: {run_url})"
        lines.append(artifact_line)
    lines.extend(
        [
            "",
            "#### Enable automated shard weight pull requests",
            "",
            "1. Install a GitHub App on this repository with least-privilege permissions: "
            "`contents: write` and `pull-requests: write`.",
            "2. Configure repository secrets `SHARD_WEIGHTS_APP_ID` and "
            "`SHARD_WEIGHTS_APP_PRIVATE_KEY` (or a repository PAT secret `SHARD_WEIGHTS_TOKEN`) "
            "so automated PRs trigger required `pull_request` workflows automatically.",
            "3. Or enable **Allow GitHub Actions to create and approve pull requests** in "
            "repository settings (**Settings -> Actions -> General -> Workflow permissions**) "
            "so job-scoped `GITHUB_TOKEN` publication succeeds (close and reopen `GITHUB_TOKEN` "
            "PRs to trigger ruleset `29454572` checks).",
            "4. Re-run `.github/workflows/refresh-windows-shard-weights.yml`.",
            "",
        ]
    )
    with summary_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def extract_pr_url(
    stdout: str,
    *,
    server_url: str,
    repo: str,
    pr_number: str = "",
) -> str:
    for line in (stdout or "").splitlines():
        match = re.search(r"https?://\S+/pull/\d+", line.strip())
        if match:
            return match.group(0)
    if pr_number.strip() and repo.strip():
        clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
        return f"{clean_server}/{repo.strip()}/pull/{pr_number.strip()}"
    return ""


def extract_pr_number(pr_url: str, fallback_number: str = "") -> str:
    if fallback_number.strip():
        return fallback_number.strip()
    match = re.search(r"/pull/(\d+)\b", pr_url or "")
    return match.group(1) if match else ""


def append_publish_summary(
    summary_path: Path | None,
    *,
    pr_action: str,
    manifests: Sequence[str],
    branch: str,
    token_source: str,
    pr_url: str,
    pr_number: str,
) -> None:
    if summary_path is None:
        return
    manifest_display = ", ".join(f"`{item}`" for item in manifests)
    checks_auto = token_source in ("github_app", "pat")
    pr_ref = (
        f"[#{pr_number}]({pr_url})"
        if pr_url and pr_number
        else (pr_url or (f"#{pr_number}" if pr_number else f"`{branch}`"))
    )
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "### Shard Weights PR Published",
        "",
        f"- **Action:** `{pr_action}`",
        f"- **Pull request:** {pr_ref}",
        f"- **Branch:** `{branch}`",
        f"- **Updated manifest:** {manifest_display}",
        f"- **Credential source:** `{token_source}`",
        f"- **Required checks auto-triggered:** `{'true' if checks_auto else 'false'}`",
    ]
    if not checks_auto:
        lines.append(
            "- **Next step:** Close and reopen this PR to trigger ruleset `29454572` checks "
            "(or configure `SHARD_WEIGHTS_APP_ID`/`SHARD_WEIGHTS_APP_PRIVATE_KEY` or `SHARD_WEIGHTS_TOKEN` for automatic triggering)."
        )
    lines.append("")
    with summary_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def cleanup_newly_pushed_branch(
    *,
    branch: str,
    created_remote_branch: bool,
    runner: CommandRunner,
    push_env: Mapping[str, str],
) -> str:
    if not created_remote_branch:
        return (
            f"Left pre-existing remote branch `{branch}` in place after pull request "
            "publication was denied."
        )
    delete_proc = runner(["git", "push", "origin", "--delete", branch], push_env)
    if delete_proc.returncode == 0:
        return (
            f"Deleted newly pushed remote branch `{branch}` after pull request "
            "publication was denied so no orphaned branch remains."
        )
    detail = (delete_proc.stderr or delete_proc.stdout or "").strip()
    suffix = f" ({detail})" if detail else ""
    return (
        f"Attempted to delete newly pushed remote branch `{branch}` after pull request "
        f"publication was denied, but deletion failed{suffix}; verify remote cleanup."
    )
