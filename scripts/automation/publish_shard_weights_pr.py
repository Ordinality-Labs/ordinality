#!/usr/bin/env python3
"""Publish refreshed shard weights manifest via branch push and pull request.

Shared helper for `.github/workflows/refresh-windows-shard-weights.yml`
(`refresh`, `refresh_linux`, and `refresh_macos` jobs) and
`.github/workflows/compact-ratchet-baselines.yml`. Prefers a minted GitHub App
token when configured, falls back to job-scoped `GITHUB_TOKEN`, and cleans up
any newly pushed remote branch before falling back to artifact upload if
repository policy denies pull request creation.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.automation.shard_weights_fallback_issue import build_compare_url
except ModuleNotFoundError:
    from shard_weights_fallback_issue import build_compare_url  # type: ignore[no-redef]

BOT_GIT_NAME = "github-actions[bot]"
BOT_GIT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
DEFAULT_GITHUB_SERVER_URL = "https://github.com"
GITHUB_TOKEN_PR_NOTE = (
    "Note: This pull request was opened with the default `GITHUB_TOKEN` because "
    "`SHARD_WEIGHTS_APP_ID` / `SHARD_WEIGHTS_APP_PRIVATE_KEY` are not configured. "
    "GitHub Actions prevents pull requests created with `GITHUB_TOKEN` from "
    "triggering `pull_request` workflows. To run the required status checks from "
    "ruleset `29454572` (`check (linux)`, `check (windows)`, `Gitleaks secret scan`, "
    "and `Privacy & hygiene guard`), close and reopen this pull request."
)

CommandRunner = Callable[
    [Sequence[str], Mapping[str, str] | None],
    subprocess.CompletedProcess[str],
]


@dataclass(frozen=True)
class PreflightResult:
    can_publish: bool
    token: str
    token_source: str
    reason: str


def _default_runner(
    cmd: Sequence[str],
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        env=dict(env) if env is not None else None,
        capture_output=True,
        text=True,
        check=False,
    )


def build_git_auth_env(
    token: str,
    base_env: Mapping[str, str] | None = None,
    server_url: str = DEFAULT_GITHUB_SERVER_URL,
) -> dict[str, str]:
    """Return an env dict that authenticates `git push` with `token` via GIT_CONFIG_*."""
    env = dict(base_env if base_env is not None else os.environ)
    clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
    header_key = f"http.{clean_server}/.extraheader"
    encoded = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")

    try:
        existing_count = max(0, int(env.get("GIT_CONFIG_COUNT", "0")))
    except ValueError:
        existing_count = 0

    env[f"GIT_CONFIG_KEY_{existing_count}"] = header_key
    env[f"GIT_CONFIG_VALUE_{existing_count}"] = ""
    env[f"GIT_CONFIG_KEY_{existing_count + 1}"] = header_key
    env[f"GIT_CONFIG_VALUE_{existing_count + 1}"] = f"AUTHORIZATION: basic {encoded}"
    env["GIT_CONFIG_COUNT"] = str(existing_count + 2)
    return env


def build_gh_env(
    token: str,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return an env dict binding `GH_TOKEN` to `token`."""
    env = dict(base_env if base_env is not None else os.environ)
    env["GH_TOKEN"] = token
    return env


def preflight_pr_permission(
    repo: str,
    app_token: str,
    github_token: str,
    *,
    runner: CommandRunner = _default_runner,
    base_env: Mapping[str, str] | None = None,
) -> PreflightResult:
    """Select the active credential before pushing and publishing a pull request."""
    _ = runner, base_env
    if app_token.strip():
        return PreflightResult(
            can_publish=True,
            token=app_token.strip(),
            token_source="github_app",
            reason="Scoped GitHub App installation token minted.",
        )

    fallback_token = github_token.strip()
    if not fallback_token:
        return PreflightResult(
            can_publish=False,
            token="",
            token_source="none",
            reason=(
                "No GitHub App token was minted (SHARD_WEIGHTS_APP_ID / "
                "SHARD_WEIGHTS_APP_PRIVATE_KEY unset) and GITHUB_TOKEN is empty."
            ),
        )

    if not repo.strip():
        return PreflightResult(
            can_publish=False,
            token="",
            token_source="github_token",
            reason="GITHUB_REPOSITORY is unset; cannot publish pull requests.",
        )

    return PreflightResult(
        can_publish=True,
        token=fallback_token,
        token_source="github_token",
        reason=(
            "No GitHub App token was minted; attempting PR publication with "
            "job-scoped GITHUB_TOKEN."
        ),
    )


def _format_pr_body(pr_body: str, token_source: str) -> str:
    if token_source != "github_token":
        return pr_body
    if GITHUB_TOKEN_PR_NOTE in pr_body:
        return pr_body
    stripped = pr_body.rstrip()
    if not stripped:
        return GITHUB_TOKEN_PR_NOTE
    return f"{stripped}\n\n{GITHUB_TOKEN_PR_NOTE}"


def _is_http_403_error(proc: subprocess.CompletedProcess[str]) -> bool:
    detail = f"{proc.stderr or ''}\n{proc.stdout or ''}".lower()
    return (
        "http 403" in detail
        or "the requested url returned error: 403" in detail
        or "not permitted to create or approve pull requests" in detail
        or "resource not accessible by integration" in detail
        or ("permission to " in detail and "denied" in detail)
        or (
            "403" in detail
            and any(
                token in detail
                for token in ("forbidden", "not accessible", "not permitted", "denied")
            )
        )
    )


def _append_github_output(output_path: Path | None, values: Mapping[str, str]) -> None:
    if output_path is None:
        return
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def _append_remediation_summary(
    summary_path: Path | None,
    *,
    manifest: str | Sequence[str],
    branch: str,
    reason: str,
    drift_report: str | None,
    artifact_name: str | None,
    branch_status: str | None = None,
    compare_url: str = "",
    base_branch: str = "main",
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
    ]
    if compare_url:
        lines.append(
            f"- **Open PR manually:** [Compare `{base_branch}...{branch}`]({compare_url}) ({compare_url})"
        )
    lines.append(f"- **Updated manifest:** {manifest_display}")
    if drift_report:
        lines.append(f"- **Drift report:** `{drift_report}`")
    if artifact_name:
        lines.append(f"- **Uploaded artifact:** `{artifact_name}`")
    lines.extend(
        [
            "",
            "#### Enable automated shard weight pull requests",
            "",
            "1. Install a GitHub App on this repository with least-privilege permissions: "
            "`contents: write` and `pull-requests: write`.",
            "2. Configure repository secrets `SHARD_WEIGHTS_APP_ID` and "
            "`SHARD_WEIGHTS_APP_PRIVATE_KEY` so automated PRs trigger required "
            "`pull_request` workflows automatically.",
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


def _extract_pr_url(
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


def _extract_pr_number(pr_url: str, fallback_number: str = "") -> str:
    if fallback_number.strip():
        return fallback_number.strip()
    match = re.search(r"/pull/(\d+)\b", pr_url or "")
    return match.group(1) if match else ""


def _append_publish_summary(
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
    checks_auto = token_source == "github_app"
    pr_ref = f"[#{pr_number}]({pr_url})" if pr_url and pr_number else (pr_url or (f"#{pr_number}" if pr_number else f"`{branch}`"))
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
            "(or configure `SHARD_WEIGHTS_APP_ID` and `SHARD_WEIGHTS_APP_PRIVATE_KEY` for automatic triggering)."
        )
    lines.append("")
    with summary_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _record_artifact_fallback(
    *,
    manifest_label: str,
    manifests: Sequence[str],
    branch: str,
    reason: str,
    drift_report: str | None,
    artifact_name: str | None,
    github_output: Path | None,
    github_step_summary: Path | None,
    branch_status: str | None = None,
    preserve_branch_on_pr_403: bool = False,
    branch_preserved: bool = False,
    compare_url: str = "",
    base_branch: str = "main",
) -> str:
    msg = f"PR publication fell back to artifacts for {manifest_label}: {reason}"
    print(msg)
    print(f"::warning title=Shard weights PR publication fallback::{msg}")
    outputs: dict[str, str] = {
        "published": "false",
        "fallback_artifacts": "true",
        "pr_action": "artifact_fallback",
    }
    if preserve_branch_on_pr_403 or branch_preserved or compare_url:
        outputs["branch_preserved"] = "true" if branch_preserved else "false"
        outputs["issue_alert"] = "true"
        outputs["branch"] = branch
        if compare_url:
            outputs["compare_url"] = compare_url
    _append_github_output(github_output, outputs)
    _append_remediation_summary(
        github_step_summary,
        manifest=manifests,
        branch=branch,
        reason=reason,
        drift_report=drift_report,
        artifact_name=artifact_name,
        branch_status=branch_status,
        compare_url=compare_url,
        base_branch=base_branch,
    )
    return "artifact_fallback"


def _cleanup_newly_pushed_branch(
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


def _run_checked(
    cmd: Sequence[str],
    *,
    runner: CommandRunner,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = runner(cmd, env)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{detail}")
    return proc


def publish_shard_weights_pr(
    *,
    manifest: str | Sequence[str],
    branch: str,
    commit_message: str,
    pr_title: str,
    pr_body: str,
    repo: str,
    base_branch: str = "main",
    app_token: str = "",
    github_token: str = "",
    drift_report: str | None = None,
    artifact_name: str | None = None,
    github_output: Path | None = None,
    github_step_summary: Path | None = None,
    server_url: str = DEFAULT_GITHUB_SERVER_URL,
    preserve_branch_on_pr_403: bool = False,
    runner: CommandRunner = _default_runner,
    base_env: Mapping[str, str] | None = None,
) -> str:
    """Run preflight, push branch, and create or update the automated PR.

    Returns one of: ``no_diff``, ``artifact_fallback``, ``created``, ``updated``.
    """
    manifests = [manifest] if isinstance(manifest, str) else list(manifest)
    manifest_label = ", ".join(manifests)
    diff_proc = runner(["git", "diff", "--quiet", "--", *manifests], base_env)
    if diff_proc.returncode == 0:
        print(f"No effective diff in {manifest_label}; skipping PR.")
        _append_github_output(
            github_output,
            {
                "published": "false",
                "fallback_artifacts": "false",
                "pr_action": "no_diff",
            },
        )
        return "no_diff"

    preflight = preflight_pr_permission(
        repo=repo,
        app_token=app_token,
        github_token=github_token,
        runner=runner,
        base_env=base_env,
    )
    if not preflight.can_publish:
        return _record_artifact_fallback(
            manifest_label=manifest_label, manifests=manifests, branch=branch,
            reason=preflight.reason, drift_report=drift_report, artifact_name=artifact_name,
            github_output=github_output, github_step_summary=github_step_summary,
            preserve_branch_on_pr_403=preserve_branch_on_pr_403, base_branch=base_branch,
        )

    _run_checked(["git", "config", "user.name", BOT_GIT_NAME], runner=runner, env=base_env)
    _run_checked(["git", "config", "user.email", BOT_GIT_EMAIL], runner=runner, env=base_env)
    _run_checked(["git", "checkout", "-B", branch], runner=runner, env=base_env)
    _run_checked(["git", "add", *manifests], runner=runner, env=base_env)
    _run_checked(["git", "commit", "-m", commit_message], runner=runner, env=base_env)

    push_env = build_git_auth_env(preflight.token, base_env=base_env, server_url=server_url)
    ls_remote = _run_checked(
        ["git", "ls-remote", "--heads", "origin", branch],
        runner=runner,
        env=push_env,
    )
    remote_sha = ""
    for line in (ls_remote.stdout or "").splitlines():
        parts = line.split()
        if parts:
            remote_sha = parts[0]
            break
    created_remote_branch = not bool(remote_sha)
    if remote_sha:
        push_cmd = [
            "git",
            "push",
            f"--force-with-lease=refs/heads/{branch}:{remote_sha}",
            "origin",
            f"HEAD:refs/heads/{branch}",
        ]
    else:
        push_cmd = ["git", "push", "origin", f"HEAD:refs/heads/{branch}"]
    push_proc = runner(push_cmd, push_env)
    if push_proc.returncode != 0:
        detail = (push_proc.stderr or push_proc.stdout or "").strip()
        if _is_http_403_error(push_proc):
            return _record_artifact_fallback(
                manifest_label=manifest_label, manifests=manifests, branch=branch,
                reason=(
                    f"Remote push to `{branch}` was denied ({detail or 'HTTP 403'}). "
                    "Ensure the job grants `contents: write` or configure GitHub App secrets."
                ),
                drift_report=drift_report, artifact_name=artifact_name,
                github_output=github_output, github_step_summary=github_step_summary,
                preserve_branch_on_pr_403=preserve_branch_on_pr_403, base_branch=base_branch,
            )
        raise RuntimeError(f"Command failed ({push_proc.returncode}): {' '.join(push_cmd)}\n{detail}")

    gh_env = build_gh_env(preflight.token, base_env=base_env)
    list_cmd = [
        "gh",
        "pr",
        "list",
        "--repo",
        repo,
        "--head",
        branch,
        "--state",
        "open",
        "--json",
        "number",
        "--jq",
        '.[0].number // ""',
    ]
    existing_proc = runner(list_cmd, gh_env)
    if existing_proc.returncode != 0:
        detail = (existing_proc.stderr or existing_proc.stdout or "").strip()
        if _is_http_403_error(existing_proc):
            compare_url = build_compare_url(server_url=server_url, repo=repo, base_branch=base_branch, branch=branch) if preserve_branch_on_pr_403 else ""
            branch_status = (
                f"Preserved pushed remote branch `{branch}` for manual PR creation."
                if preserve_branch_on_pr_403
                else _cleanup_newly_pushed_branch(branch=branch, created_remote_branch=created_remote_branch, runner=runner, push_env=push_env)
            )
            return _record_artifact_fallback(
                manifest_label=manifest_label, manifests=manifests, branch=branch,
                reason=f"Listing pull requests for `{branch}` was denied ({detail or 'HTTP 403'}).",
                drift_report=drift_report, artifact_name=artifact_name,
                github_output=github_output, github_step_summary=github_step_summary,
                branch_status=branch_status, preserve_branch_on_pr_403=preserve_branch_on_pr_403,
                branch_preserved=preserve_branch_on_pr_403, compare_url=compare_url, base_branch=base_branch,
            )
        raise RuntimeError(
            f"Command failed ({existing_proc.returncode}): {' '.join(list_cmd)}\n{detail}"
        )
    existing_pr = (existing_proc.stdout or "").strip()
    effective_pr_body = _format_pr_body(pr_body, preflight.token_source)

    if existing_pr:
        edit_cmd = [
            "gh",
            "pr",
            "edit",
            existing_pr,
            "--repo",
            repo,
            "--title",
            pr_title,
            "--body",
            effective_pr_body,
        ]
        edit_proc = runner(edit_cmd, gh_env)
        if edit_proc.returncode != 0:
            detail = (edit_proc.stderr or edit_proc.stdout or "").strip()
            if _is_http_403_error(edit_proc):
                compare_url = build_compare_url(server_url=server_url, repo=repo, base_branch=base_branch, branch=branch) if preserve_branch_on_pr_403 else ""
                return _record_artifact_fallback(
                    manifest_label=manifest_label, manifests=manifests, branch=branch,
                    reason=f"Updating pull request #{existing_pr} was denied ({detail or 'HTTP 403'}).",
                    drift_report=drift_report, artifact_name=artifact_name,
                    github_output=github_output, github_step_summary=github_step_summary,
                    branch_status=f"Kept remote branch `{branch}` because pull request #{existing_pr} is open.",
                    preserve_branch_on_pr_403=preserve_branch_on_pr_403,
                    branch_preserved=preserve_branch_on_pr_403, compare_url=compare_url, base_branch=base_branch,
                )
            raise RuntimeError(
                f"Command failed ({edit_proc.returncode}): {' '.join(edit_cmd)}\n{detail}"
            )
        pr_action = "updated"
        pr_url = _extract_pr_url(
            edit_proc.stdout or "",
            server_url=server_url,
            repo=repo,
            pr_number=existing_pr,
        )
        pr_number = _extract_pr_number(pr_url, existing_pr)
    else:
        create_cmd = [
            "gh",
            "pr",
            "create",
            "--repo",
            repo,
            "--base",
            base_branch,
            "--head",
            branch,
            "--title",
            pr_title,
            "--body",
            effective_pr_body,
        ]
        create_proc = runner(create_cmd, gh_env)
        if create_proc.returncode != 0:
            detail = (create_proc.stderr or create_proc.stdout or "").strip()
            if _is_http_403_error(create_proc):
                compare_url = build_compare_url(server_url=server_url, repo=repo, base_branch=base_branch, branch=branch) if preserve_branch_on_pr_403 else ""
                branch_status = (
                    f"Preserved pushed remote branch `{branch}` for manual PR creation."
                    if preserve_branch_on_pr_403
                    else _cleanup_newly_pushed_branch(branch=branch, created_remote_branch=created_remote_branch, runner=runner, push_env=push_env)
                )
                return _record_artifact_fallback(
                    manifest_label=manifest_label, manifests=manifests, branch=branch,
                    reason=f"Pull request creation was denied by repository policy ({detail or 'HTTP 403'}).",
                    drift_report=drift_report, artifact_name=artifact_name,
                    github_output=github_output, github_step_summary=github_step_summary,
                    branch_status=branch_status, preserve_branch_on_pr_403=preserve_branch_on_pr_403,
                    branch_preserved=preserve_branch_on_pr_403, compare_url=compare_url, base_branch=base_branch,
                )
            raise RuntimeError(
                f"Command failed ({create_proc.returncode}): {' '.join(create_cmd)}\n{detail}"
            )
        pr_action = "created"
        pr_url = _extract_pr_url(
            create_proc.stdout or "",
            server_url=server_url,
            repo=repo,
        )
        pr_number = _extract_pr_number(pr_url)

    checks_auto = preflight.token_source == "github_app"
    pr_display = pr_url or (f"#{pr_number}" if pr_number else branch)
    print(
        f"Published shard weights PR ({pr_action}): {pr_display} "
        f"[token_source={preflight.token_source}, checks_auto_triggered={'true' if checks_auto else 'false'}]"
    )
    if not checks_auto:
        print(
            f"::warning title=Shard weights PR requires manual check trigger::"
            f"PR {pr_display} ({pr_action}) was published with GITHUB_TOKEN; close and reopen it "
            f"to trigger ruleset 29454572 checks or configure SHARD_WEIGHTS_APP_ID and SHARD_WEIGHTS_APP_PRIVATE_KEY."
        )
        if pr_action == "updated":
            print(
                f"::warning title=Stale shard weights refresh PR::"
                f"Open refresh PR {pr_display} on {branch} was updated via GITHUB_TOKEN and remains unmerged; "
                f"close and reopen to trigger required checks and merge."
            )

    outputs: dict[str, str] = {
        "published": "true",
        "fallback_artifacts": "false",
        "pr_action": pr_action,
        "token_source": preflight.token_source,
        "checks_auto_triggered": "true" if checks_auto else "false",
    }
    if pr_url:
        outputs["pr_url"] = pr_url
    if pr_number:
        outputs["pr_number"] = pr_number
    _append_github_output(github_output, outputs)
    _append_publish_summary(
        github_step_summary,
        pr_action=pr_action,
        manifests=manifests,
        branch=branch,
        token_source=preflight.token_source,
        pr_url=pr_url,
        pr_number=pr_number,
    )
    return pr_action


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Pre-push preflight, branch push, and PR create/update helper for "
            "automated shard weight refreshes."
        )
    )
    parser.add_argument(
        "--manifest",
        action="append",
        required=True,
        help="Repo-relative path to a manifest/baseline file (repeatable).",
    )
    parser.add_argument("--branch", required=True, help="Target chore branch name.")
    parser.add_argument("--commit-message", required=True, help="Git commit message.")
    parser.add_argument("--pr-title", required=True, help="Pull request title.")
    body_group = parser.add_mutually_exclusive_group(required=True)
    body_group.add_argument("--pr-body", default=None, help="Pull request body text.")
    body_group.add_argument(
        "--pr-body-file",
        type=Path,
        default=None,
        help="Path to file containing pull request body text.",
    )
    parser.add_argument("--base", default="main", help="Pull request base branch (default: main).")
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="GitHub repository in owner/repo format.",
    )
    parser.add_argument(
        "--drift-report",
        default=None,
        help="Optional path to drift report JSON for fallback summary.",
    )
    parser.add_argument(
        "--artifact-name",
        default=None,
        help="Optional workflow artifact name for fallback summary.",
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to GITHUB_OUTPUT file.",
    )
    parser.add_argument(
        "--github-step-summary",
        default=os.environ.get("GITHUB_STEP_SUMMARY", ""),
        help="Path to GITHUB_STEP_SUMMARY file.",
    )
    parser.add_argument(
        "--fail-on-fallback",
        action="store_true",
        help="Exit non-zero if PR publication falls back to artifact upload.",
    )
    parser.add_argument(
        "--preserve-branch-on-pr-403",
        action="store_true",
        help="Keep pushed chore branch and emit compare URL + issue-alert outputs on PR HTTP 403.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pr_body = (
        args.pr_body_file.read_text(encoding="utf-8")
        if args.pr_body_file is not None
        else (args.pr_body or "")
    )
    github_output = Path(args.github_output) if args.github_output else None
    github_step_summary = Path(args.github_step_summary) if args.github_step_summary else None

    manifest_arg: str | list[str] = (
        args.manifest[0] if len(args.manifest) == 1 else list(args.manifest)
    )
    try:
        action = publish_shard_weights_pr(
            manifest=manifest_arg,
            branch=args.branch,
            commit_message=args.commit_message,
            pr_title=args.pr_title,
            pr_body=pr_body,
            repo=args.repo,
            base_branch=args.base,
            app_token=os.environ.get("APP_TOKEN", ""),
            github_token=os.environ.get("GITHUB_TOKEN", ""),
            drift_report=args.drift_report,
            artifact_name=args.artifact_name,
            github_output=github_output,
            github_step_summary=github_step_summary,
            server_url=os.environ.get("GITHUB_SERVER_URL", DEFAULT_GITHUB_SERVER_URL),
            preserve_branch_on_pr_403=args.preserve_branch_on_pr_403,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if action == "artifact_fallback" and args.fail_on_fallback:
        manifest_label = ", ".join(args.manifest)
        print(
            f"::error title=Shard weights PR publication fallback::"
            f"PR publication for {manifest_label} fell back to artifact upload.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
