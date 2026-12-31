#!/usr/bin/env python3
"""Publish refreshed shard weights manifest via branch push and pull request.

Shared helper for `.github/workflows/refresh-windows-shard-weights.yml`
(`refresh` and `refresh_linux` jobs). Runs a fail-closed pre-push preflight
check before pushing any remote branch so runs without GitHub App secrets
never leak orphaned `chore/refresh-*-shard-weights` branches.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

BOT_GIT_NAME = "github-actions[bot]"
BOT_GIT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
DEFAULT_GITHUB_SERVER_URL = "https://github.com"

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
    """Verify before pushing that the active token can open or update pull requests."""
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
            reason="GITHUB_REPOSITORY is unset; cannot verify PR creation permissions.",
        )

    probe = runner(
        ["gh", "api", f"repos/{repo}/actions/permissions/workflow"],
        build_gh_env(fallback_token, base_env),
    )
    if probe.returncode != 0:
        return PreflightResult(
            can_publish=False,
            token="",
            token_source="github_token",
            reason=(
                "No GitHub App token was minted and GITHUB_TOKEN could not verify "
                "repository Actions PR-creation permission (failing closed)."
            ),
        )

    try:
        payload = json.loads(probe.stdout or "{}")
    except json.JSONDecodeError:
        return PreflightResult(
            can_publish=False,
            token="",
            token_source="github_token",
            reason=(
                "No GitHub App token was minted and repository Actions workflow "
                "permissions response could not be parsed (failing closed)."
            ),
        )

    can_create_pr = payload.get("can_approve_pull_request_reviews") is True
    default_write = payload.get("default_workflow_permissions") == "write"
    if not (can_create_pr and default_write):
        return PreflightResult(
            can_publish=False,
            token="",
            token_source="github_token",
            reason=(
                "No GitHub App token was minted and repository policy does not allow "
                "GITHUB_TOKEN to create pull requests."
            ),
        )

    return PreflightResult(
        can_publish=True,
        token=fallback_token,
        token_source="github_token",
        reason="Repository policy allows GITHUB_TOKEN pull request creation.",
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
) -> None:
    if summary_path is None:
        return
    manifests = [manifest] if isinstance(manifest, str) else list(manifest)
    manifest_display = ", ".join(f"`{item}`" for item in manifests)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "### Shard Weights PR Publication Skipped (Artifact Fallback)",
        "",
        f"- **Reason:** {reason}",
        f"- **Branch protection:** Skipped pushing `{branch}` so no orphaned remote branch was created.",
        f"- **Updated manifest:** {manifest_display}",
    ]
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
            "`SHARD_WEIGHTS_APP_PRIVATE_KEY`.",
            "3. Re-run `.github/workflows/refresh-windows-shard-weights.yml`.",
            "",
        ]
    )
    with summary_path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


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
        msg = (
            f"Pre-push preflight declined PR publication for {manifest_label}: "
            f"{preflight.reason} Skipping push to {branch}."
        )
        print(msg)
        print(f"::warning title=Shard weights PR publication fallback::{msg}")
        _append_github_output(
            github_output,
            {
                "published": "false",
                "fallback_artifacts": "true",
                "pr_action": "artifact_fallback",
            },
        )
        _append_remediation_summary(
            github_step_summary,
            manifest=manifests,
            branch=branch,
            reason=preflight.reason,
            drift_report=drift_report,
            artifact_name=artifact_name,
        )
        return "artifact_fallback"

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
    _run_checked(push_cmd, runner=runner, env=push_env)

    gh_env = build_gh_env(preflight.token, base_env=base_env)
    existing_proc = _run_checked(
        [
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
        ],
        runner=runner,
        env=gh_env,
    )
    existing_pr = (existing_proc.stdout or "").strip()

    if existing_pr:
        _run_checked(
            [
                "gh",
                "pr",
                "edit",
                existing_pr,
                "--repo",
                repo,
                "--title",
                pr_title,
                "--body",
                pr_body,
            ],
            runner=runner,
            env=gh_env,
        )
        pr_action = "updated"
    else:
        _run_checked(
            [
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
                pr_body,
            ],
            runner=runner,
            env=gh_env,
        )
        pr_action = "created"

    _append_github_output(
        github_output,
        {
            "published": "true",
            "fallback_artifacts": "false",
            "pr_action": pr_action,
        },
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
