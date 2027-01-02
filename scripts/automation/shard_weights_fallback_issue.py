#!/usr/bin/env python3
"""Deduplicated GitHub tracking issue helper for shard-weights PR fallback.

Used by `.github/workflows/refresh-windows-shard-weights.yml` when automated
pull request creation falls back (e.g. HTTP 403 `createPullRequest` policy
denial). Maintains at most one open tracking issue per platform (`windows`,
`linux`, `macos`) matched by an HTML marker or fixed title prefix.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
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
    action: str  # "created" | "updated"
    issue_number: str
    issue_url: str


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


def display_platform_name(platform: str) -> str:
    key = platform.strip().lower()
    if key == "macos":
        return "macOS"
    if key == "windows":
        return "Windows"
    if key == "linux":
        return "Linux"
    return platform.strip() or "Unknown"


def build_compare_url(
    *,
    server_url: str,
    repo: str,
    base_branch: str,
    branch: str,
) -> str:
    """Build a direct GitHub compare URL for one-click manual PR creation."""
    clean_repo = repo.strip().strip("/")
    clean_base = base_branch.strip()
    clean_branch = branch.strip()
    if not clean_repo or not clean_base or not clean_branch:
        return ""
    clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
    quoted_base = urllib.parse.quote(clean_base, safe="/")
    quoted_branch = urllib.parse.quote(clean_branch, safe="/")
    return f"{clean_server}/{clean_repo}/compare/{quoted_base}...{quoted_branch}?expand=1"


def issue_marker_for_platform(platform: str) -> str:
    return f"<!-- ordinality-shard-weights-fallback:{platform.strip().lower()} -->"


def issue_title_for_platform(platform: str) -> str:
    return f"[ci] Shard weights PR publication fallback ({display_platform_name(platform)})"


def format_fallback_issue_body(
    *,
    platform: str,
    max_drift_secs: str,
    changed_keys: str,
    artifact_name: str,
    branch: str,
    compare_url: str = "",
    run_url: str = "",
    drift_threshold_secs: str = "",
) -> str:
    """Render the deduplicated tracking issue Markdown body for a platform fallback."""
    display = display_platform_name(platform)
    marker = issue_marker_for_platform(platform)
    threshold_suffix = f" (threshold: **{drift_threshold_secs}s**)" if drift_threshold_secs.strip() else ""
    lines = [
        marker,
        f"## {display} Shard Weights PR Publication Fallback",
        "",
        f"Automated pull request publication for **{display}** shard weights fell back during `.github/workflows/refresh-windows-shard-weights.yml`.",
        "",
        f"- **Max drift:** **{max_drift_secs}s**{threshold_suffix}",
        f"- **Changed keys:** **{changed_keys}**",
        f"- **Artifact name:** `{artifact_name}`",
        f"- **Chore branch:** `{branch}`",
    ]
    if compare_url.strip():
        lines.append(
            f"- **Open PR manually:** [Compare `{branch}`]({compare_url.strip()}) ({compare_url.strip()})"
        )
    else:
        lines.append(
            "- **Open PR manually:** Branch could not be pushed; download the artifact above to apply the refreshed manifest."
        )
    if run_url.strip():
        lines.append(f"- **Latest workflow run:** {run_url.strip()}")
    lines.extend(
        [
            "",
            "### Remediation",
            "",
            "1. Click the compare link above (if available) to open the refresh PR immediately.",
            "2. Configure repository secrets `SHARD_WEIGHTS_APP_ID` and `SHARD_WEIGHTS_APP_PRIVATE_KEY` "
            "for a least-privilege GitHub App (`contents: write`, `pull-requests: write`) so future "
            "scheduled refreshes open PRs that auto-trigger ruleset `29454572` checks.",
            "",
        ]
    )
    return "\n".join(lines)


def find_existing_fallback_issue(
    open_issues: Sequence[Mapping[str, object]],
    *,
    platform: str,
) -> Mapping[str, object] | None:
    """Return the lowest-numbered open tracking issue matching marker or title prefix."""
    marker = issue_marker_for_platform(platform)
    title_prefix = issue_title_for_platform(platform)
    matches: list[Mapping[str, object]] = []
    for item in open_issues:
        if not isinstance(item, Mapping):
            continue
        body = str(item.get("body") or "")
        title = str(item.get("title") or "")
        if marker in body or title.startswith(title_prefix):
            matches.append(item)
    if not matches:
        return None
    matches.sort(key=lambda issue: int(str(issue.get("number") or 0)))
    return matches[0]


def _extract_issue_url(stdout: str, *, server_url: str, repo: str, issue_number: str = "") -> str:
    for line in (stdout or "").splitlines():
        match = re.search(r"https?://\S+/issues/\d+", line.strip())
        if match:
            return match.group(0)
    if issue_number.strip() and repo.strip():
        clean_server = (server_url or DEFAULT_GITHUB_SERVER_URL).rstrip("/")
        return f"{clean_server}/{repo.strip()}/issues/{issue_number.strip()}"
    return ""


def _extract_issue_number(issue_url: str, fallback: str = "") -> str:
    if fallback.strip():
        return fallback.strip()
    match = re.search(r"/issues/(\d+)\b", issue_url or "")
    return match.group(1) if match else ""


def _append_file(path: Path | None, content: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(content)


def reconcile_fallback_issue(
    *,
    platform: str,
    repo: str,
    max_drift_secs: str,
    changed_keys: str,
    artifact_name: str,
    branch: str,
    compare_url: str = "",
    run_url: str = "",
    drift_threshold_secs: str = "",
    token: str = "",
    server_url: str = DEFAULT_GITHUB_SERVER_URL,
    github_output: Path | None = None,
    github_step_summary: Path | None = None,
    runner: CommandRunner = _default_runner,
    base_env: Mapping[str, str] | None = None,
) -> FallbackIssueResult:
    """Create or update a single deduplicated tracking issue for a platform fallback."""
    gh_env = dict(base_env if base_env is not None else os.environ)
    if token.strip():
        gh_env["GH_TOKEN"] = token.strip()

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
        "number,title,body",
    ]
    list_proc = runner(list_cmd, gh_env)
    if list_proc.returncode != 0:
        detail = (list_proc.stderr or list_proc.stdout or "").strip()
        raise RuntimeError(f"Failed to list open issues ({list_proc.returncode}): {detail}")

    raw_issues = json.loads(list_proc.stdout or "[]")
    open_issues = raw_issues if isinstance(raw_issues, list) else []
    existing = find_existing_fallback_issue(open_issues, platform=platform)

    title = issue_title_for_platform(platform)
    body = format_fallback_issue_body(
        platform=platform,
        max_drift_secs=max_drift_secs,
        changed_keys=changed_keys,
        artifact_name=artifact_name,
        branch=branch,
        compare_url=compare_url,
        run_url=run_url,
        drift_threshold_secs=drift_threshold_secs,
    )

    if existing is not None:
        number = str(existing["number"])
        edit_cmd = [
            "gh",
            "issue",
            "edit",
            number,
            "--repo",
            repo,
            "--title",
            title,
            "--body",
            body,
        ]
        edit_proc = runner(edit_cmd, gh_env)
        if edit_proc.returncode != 0:
            detail = (edit_proc.stderr or edit_proc.stdout or "").strip()
            raise RuntimeError(f"Failed to update issue #{number} ({edit_proc.returncode}): {detail}")
        action = "updated"
        issue_url = _extract_issue_url(edit_proc.stdout or "", server_url=server_url, repo=repo, issue_number=number)
        issue_number = _extract_issue_number(issue_url, number)
    else:
        create_cmd = [
            "gh",
            "issue",
            "create",
            "--repo",
            repo,
            "--title",
            title,
            "--body",
            body,
        ]
        create_proc = runner(create_cmd, gh_env)
        if create_proc.returncode != 0:
            detail = (create_proc.stderr or create_proc.stdout or "").strip()
            raise RuntimeError(f"Failed to create tracking issue ({create_proc.returncode}): {detail}")
        action = "created"
        issue_url = _extract_issue_url(create_proc.stdout or "", server_url=server_url, repo=repo)
        issue_number = _extract_issue_number(issue_url)

    out_lines = [f"issue_action={action}\n"]
    if issue_number:
        out_lines.append(f"issue_number={issue_number}\n")
    if issue_url:
        out_lines.append(f"issue_url={issue_url}\n")
    _append_file(github_output, "".join(out_lines))

    issue_ref = f"[#{issue_number}]({issue_url})" if issue_number and issue_url else (issue_url or f"#{issue_number}")
    _append_file(
        github_step_summary,
        f"- **Fallback tracking issue ({action}):** {issue_ref}\n",
    )
    return FallbackIssueResult(action=action, issue_number=issue_number, issue_url=issue_url)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Open or update one deduplicated GitHub tracking issue on shard-weights PR fallback."
    )
    parser.add_argument("--platform", required=True, help="Platform name (windows, linux, macos).")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""), help="owner/repo.")
    parser.add_argument("--max-drift", required=True, help="Max absolute weight drift in seconds.")
    parser.add_argument("--changed-keys", required=True, help="Number of changed manifest keys.")
    parser.add_argument("--artifact-name", required=True, help="Fallback artifact name.")
    parser.add_argument("--branch", required=True, help="Chore branch name.")
    parser.add_argument("--compare-url", default="", help="Optional direct PR compare URL.")
    parser.add_argument("--run-url", default="", help="Optional workflow run URL.")
    parser.add_argument("--drift-threshold-secs", default="", help="Optional drift threshold in seconds.")
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    parser.add_argument("--github-step-summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        res = reconcile_fallback_issue(
            platform=args.platform,
            repo=args.repo,
            max_drift_secs=args.max_drift,
            changed_keys=args.changed_keys,
            artifact_name=args.artifact_name,
            branch=args.branch,
            compare_url=args.compare_url,
            run_url=args.run_url,
            drift_threshold_secs=args.drift_threshold_secs,
            token=os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN", ""),
            server_url=os.environ.get("GITHUB_SERVER_URL", DEFAULT_GITHUB_SERVER_URL),
            github_output=Path(args.github_output) if args.github_output else None,
            github_step_summary=Path(args.github_step_summary) if args.github_step_summary else None,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Fallback tracking issue ({res.action}): {res.issue_url or res.issue_number}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
