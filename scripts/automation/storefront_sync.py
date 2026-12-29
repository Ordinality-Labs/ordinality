#!/usr/bin/env python3
"""Declarative, idempotent GitHub storefront sync and hygiene CLI.

Reconciles live repository settings, GitHub Pages deployment, safe remote
branch pruning, and stale/superseded bot pull request triage for
Ordinality-Labs/ordinality.

Defaults to ``--dry-run`` (read-only preview). Pass ``--apply`` to execute
mutations after maintainer review.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation import storefront_audit
    from scripts.automation.storefront_sync_support import (
        BOT_PR_KEEP_OPEN_LABELS,
        DEFAULT_BOT_AUTHOR,
        DEFAULT_STALE_DAYS,
        BotPrDecision,
        BotPrTriageResult,
        StorefrontSyncError,
        apply_bot_pr_triage as _apply_bot_pr_triage_impl,
        apply_branch_pruning as _apply_branch_pruning_impl,
        assert_branch_deletable,
        classify_bot_pull_requests,
        resolve_approved_branches,
    )
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]
    from storefront_sync_support import (  # type: ignore[no-redef]
        BOT_PR_KEEP_OPEN_LABELS,
        DEFAULT_BOT_AUTHOR,
        DEFAULT_STALE_DAYS,
        BotPrDecision,
        BotPrTriageResult,
        StorefrontSyncError,
        apply_bot_pr_triage as _apply_bot_pr_triage_impl,
        apply_branch_pruning as _apply_branch_pruning_impl,
        assert_branch_deletable,
        classify_bot_pull_requests,
        resolve_approved_branches,
    )

DEFAULT_REPO = storefront_audit.DEFAULT_REPO
DEFAULT_API_URL = storefront_audit.DEFAULT_API_URL
DEFAULT_HOMEPAGE_URL = storefront_audit.DEFAULT_HOMEPAGE_URL
DEFAULT_WALKTHROUGH_URL = storefront_audit.DEFAULT_WALKTHROUGH_URL
DEFAULT_PAGES_WORKFLOW = "pages.yml"
DEFAULT_PAGES_WAIT_SECONDS = 180
DEFAULT_PAGES_POLL_INTERVAL = 10

DESIRED_DESCRIPTION = (
    "Local-first version control beside Git for parallel coding agents "
    "with signed operation history, offline proof receipts, and "
    "one-command rollback (early preview)."
)

DESIRED_TOPICS: tuple[str, ...] = (
    "rust",
    "version-control",
    "coding-agents",
    "ai-agents",
    "post-quantum",
    "ml-dsa",
    "git-bridge",
    "cryptography",
    "local-first",
)

__all__ = [
    "BOT_PR_KEEP_OPEN_LABELS",
    "DEFAULT_BOT_AUTHOR",
    "DEFAULT_HOMEPAGE_URL",
    "DEFAULT_STALE_DAYS",
    "DEFAULT_WALKTHROUGH_URL",
    "DESIRED_DESCRIPTION",
    "DESIRED_TOPICS",
    "BotPrDecision",
    "BotPrTriageResult",
    "StorefrontSettingsPlan",
    "StorefrontSyncError",
    "apply_bot_pr_triage",
    "apply_branch_pruning",
    "apply_storefront_settings",
    "assert_branch_deletable",
    "classify_bot_pull_requests",
    "fetch_pages_config",
    "format_sync_plan_markdown",
    "github_api_request",
    "main",
    "parse_args",
    "plan_storefront_settings",
    "resolve_approved_branches",
    "resolve_token",
    "validate_desired_metadata",
    "wait_for_walkthrough_http_200",
]


@dataclass(frozen=True)
class StorefrontSettingsPlan:
    enable_pages_method: str | None
    dispatch_pages_workflow: bool
    walkthrough_url: str
    walkthrough_live_before: bool
    desired_homepage: str
    desired_homepage_live_before: bool
    current_homepage: str
    homepage_live_before: bool
    topics_to_set: tuple[str, ...] | None
    repo_patch: dict[str, Any]
    pending_homepage_after_pages: bool


def validate_desired_metadata(
    description: str = DESIRED_DESCRIPTION,
    topics: tuple[str, ...] = DESIRED_TOPICS,
) -> None:
    """Enforce preview-honesty and agent-first rules before any mutation."""
    violations = storefront_audit.find_description_drift(description)
    violations.extend(storefront_audit.find_topic_drift(list(topics)))
    if violations:
        joined = "; ".join(violations)
        raise StorefrontSyncError(f"Desired metadata failed preview-honesty validation: {joined}")


def resolve_token(
    token_env: str | None = None,
    *,
    mode: str = "dry-run",
    allow_anonymous: bool = False,
) -> str | None:
    """Resolve a GitHub API token from environment variables or gh CLI."""
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise StorefrontSyncError(
                f"Required environment variable {token_env} is not set or empty."
            )
        return token

    env_order = (
        ("STOREFRONT_SYNC_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
        if mode == "apply"
        else ("STOREFRONT_SYNC_TOKEN", "STOREFRONT_AUDIT_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
    )
    for env_name in env_order:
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

    if mode != "apply" and allow_anonymous:
        return None

    raise StorefrontSyncError(
        "No GitHub API token found. Set STOREFRONT_SYNC_TOKEN, GH_TOKEN, or "
        "GITHUB_TOKEN (or authenticate with `gh auth login`)."
    )


def github_api_request(
    method: str,
    url: str,
    *,
    token: str | None,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
) -> Any:
    """Perform a GitHub REST API request and parse JSON when present."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ordinality-storefront-sync",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            if not raw.strip():
                return None
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)
        raise StorefrontSyncError(
            f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}",
            status_code=exc.code,
        ) from exc
    except urllib.error.URLError as exc:
        raise StorefrontSyncError(
            f"GitHub API {method} {url} network error: {exc.reason}"
        ) from exc


def fetch_pages_config(
    api_url: str,
    repo: str,
    *,
    token: str | None,
    request_fn: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Return current GitHub Pages config, or None when Pages is disabled (HTTP 404)."""
    resolved_request = request_fn or github_api_request
    url = f"{api_url.rstrip('/')}/repos/{repo}/pages"
    try:
        data = resolved_request("GET", url, token=token)
        return data if isinstance(data, dict) else None
    except StorefrontSyncError as exc:
        if exc.status_code == 404:
            return None
        raise


def plan_storefront_settings(
    repo_data: dict[str, Any],
    pages_data: dict[str, Any] | None,
    *,
    walkthrough_url: str,
    desired_homepage: str = DEFAULT_HOMEPAGE_URL,
    walkthrough_checker: Callable[[str], tuple[bool, str]] | None = None,
    homepage_checker: Callable[[str], tuple[bool, str]] | None = None,
    desired_description: str = DESIRED_DESCRIPTION,
    desired_topics: tuple[str, ...] = DESIRED_TOPICS,
    force_dispatch_pages: bool = False,
) -> StorefrontSettingsPlan:
    """Compute a declarative, idempotent plan for GitHub repository settings.

    Keeps the GitHub repository homepage target (``desired_homepage``, default
    ``https://ordinality.dev/``) separate from the hosted docs and walkthrough
    GitHub Pages target (``walkthrough_url``). Never plans setting ``homepage``
    to an unreachable URL.
    """
    validate_desired_metadata(desired_description, desired_topics)
    resolved_walkthrough_checker = walkthrough_checker or storefront_audit.check_walkthrough_url
    resolved_homepage_checker = homepage_checker or storefront_audit.check_homepage_url

    has_pages = repo_data.get("has_pages") is True
    enable_pages_method: str | None = None
    if not has_pages or pages_data is None:
        enable_pages_method = "POST"
    elif pages_data.get("build_type") != "workflow":
        enable_pages_method = "PUT"

    walkthrough_live, _ = resolved_walkthrough_checker(walkthrough_url)
    dispatch_pages = bool(
        force_dispatch_pages or enable_pages_method is not None or not walkthrough_live
    )

    current_topics_raw = repo_data.get("topics")
    current_topics = (
        {str(t).strip().lower() for t in current_topics_raw if str(t).strip()}
        if isinstance(current_topics_raw, list)
        else set()
    )
    desired_topic_set = {t.lower() for t in desired_topics}
    topics_to_set: tuple[str, ...] | None = (
        desired_topics if current_topics != desired_topic_set else None
    )

    repo_patch: dict[str, Any] = {}
    current_desc = str(repo_data.get("description") or "").strip()
    if current_desc != desired_description:
        repo_patch["description"] = desired_description
    if repo_data.get("has_discussions") is not True:
        repo_patch["has_discussions"] = True
    if repo_data.get("delete_branch_on_merge") is not True:
        repo_patch["delete_branch_on_merge"] = True

    raw_homepage = repo_data.get("homepage")
    current_homepage = raw_homepage.strip() if isinstance(raw_homepage, str) else ""
    homepage_live = False
    if current_homepage:
        homepage_live, _ = resolved_homepage_checker(current_homepage)

    norm_desired_homepage = desired_homepage.strip()
    same_as_walkthrough = norm_desired_homepage.rstrip("/") == walkthrough_url.strip().rstrip("/")
    if same_as_walkthrough:
        desired_homepage_live = walkthrough_live
    elif current_homepage and current_homepage.rstrip("/") == norm_desired_homepage.rstrip("/"):
        desired_homepage_live = homepage_live
    else:
        desired_homepage_live, _ = resolved_homepage_checker(norm_desired_homepage)

    pending_homepage_after_pages = False
    if current_homepage.rstrip("/") != norm_desired_homepage.rstrip("/"):
        if desired_homepage_live:
            repo_patch["homepage"] = norm_desired_homepage
        elif same_as_walkthrough:
            pending_homepage_after_pages = True
            if current_homepage and not homepage_live:
                repo_patch["homepage"] = ""
        else:
            if current_homepage and not homepage_live:
                repo_patch["homepage"] = ""

    return StorefrontSettingsPlan(
        enable_pages_method=enable_pages_method,
        dispatch_pages_workflow=dispatch_pages,
        walkthrough_url=walkthrough_url,
        walkthrough_live_before=walkthrough_live,
        desired_homepage=norm_desired_homepage,
        desired_homepage_live_before=desired_homepage_live,
        current_homepage=current_homepage,
        homepage_live_before=homepage_live,
        topics_to_set=topics_to_set,
        repo_patch=repo_patch,
        pending_homepage_after_pages=pending_homepage_after_pages,
    )


def wait_for_walkthrough_http_200(
    walkthrough_url: str,
    *,
    wait_seconds: int = DEFAULT_PAGES_WAIT_SECONDS,
    poll_interval: int = DEFAULT_PAGES_POLL_INTERVAL,
    walkthrough_checker: Callable[[str], tuple[bool, str]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> tuple[bool, str, int]:
    """Poll the hosted walkthrough URL until HTTP 200 or timeout."""
    resolved_checker = walkthrough_checker or storefront_audit.check_walkthrough_url
    deadline = monotonic_fn() + max(0, wait_seconds)
    attempts = 0
    last_detail = "not probed"
    while True:
        attempts += 1
        ok, detail = resolved_checker(walkthrough_url)
        last_detail = detail
        if ok:
            return True, detail, attempts
        remaining = deadline - monotonic_fn()
        if remaining <= 0:
            return False, last_detail, attempts
        sleep_fn(min(max(1, poll_interval), remaining))


def apply_storefront_settings(
    plan: StorefrontSettingsPlan,
    *,
    api_url: str,
    repo: str,
    token: str,
    pages_workflow: str = DEFAULT_PAGES_WORKFLOW,
    wait_seconds: int = DEFAULT_PAGES_WAIT_SECONDS,
    poll_interval: int = DEFAULT_PAGES_POLL_INTERVAL,
    request_fn: Callable[..., Any] | None = None,
    walkthrough_checker: Callable[[str], tuple[bool, str]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute a planned storefront settings reconciliation idempotently."""
    resolved_request = request_fn or github_api_request
    resolved_checker = walkthrough_checker or storefront_audit.check_walkthrough_url
    base = api_url.rstrip("/")
    actions: list[str] = []
    warnings: list[str] = []

    if plan.enable_pages_method == "POST":
        try:
            resolved_request(
                "POST",
                f"{base}/repos/{repo}/pages",
                token=token,
                payload={"build_type": "workflow"},
            )
            actions.append("Enabled GitHub Pages (build_type=workflow via POST)")
        except StorefrontSyncError as exc:
            if exc.status_code in (409, 422):
                resolved_request(
                    "PUT",
                    f"{base}/repos/{repo}/pages",
                    token=token,
                    payload={"build_type": "workflow"},
                )
                actions.append("Updated existing GitHub Pages site (build_type=workflow via PUT)")
            else:
                raise
    elif plan.enable_pages_method == "PUT":
        resolved_request(
            "PUT",
            f"{base}/repos/{repo}/pages",
            token=token,
            payload={"build_type": "workflow"},
        )
        actions.append("Updated GitHub Pages build source to workflow (PUT)")

    if plan.dispatch_pages_workflow:
        resolved_request(
            "POST",
            f"{base}/repos/{repo}/actions/workflows/{pages_workflow}/dispatches",
            token=token,
            payload={"ref": "main"},
        )
        actions.append(f"Dispatched {pages_workflow} on main")

    walkthrough_live = plan.walkthrough_live_before
    walkthrough_detail = "HTTP 200" if walkthrough_live else "not verified"
    if plan.dispatch_pages_workflow or plan.pending_homepage_after_pages:
        walkthrough_live, walkthrough_detail, attempts = wait_for_walkthrough_http_200(
            plan.walkthrough_url,
            wait_seconds=wait_seconds,
            poll_interval=poll_interval,
            walkthrough_checker=resolved_checker,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
        )
        actions.append(f"Probed walkthrough URL ({attempts} attempt(s)): {walkthrough_detail}")

    if plan.topics_to_set is not None:
        resolved_request(
            "PUT",
            f"{base}/repos/{repo}/topics",
            token=token,
            payload={"names": list(plan.topics_to_set)},
        )
        actions.append(f"Updated repository topics ({len(plan.topics_to_set)} curated topics)")

    final_patch = dict(plan.repo_patch)
    if plan.pending_homepage_after_pages:
        if walkthrough_live:
            final_patch["homepage"] = plan.desired_homepage
        else:
            if final_patch.get("homepage") == plan.desired_homepage:
                final_patch.pop("homepage", None)
            warnings.append(
                f"Walkthrough URL {plan.walkthrough_url!r} did not return HTTP 200 "
                f"({walkthrough_detail}); refused to set homepage to walkthrough URL."
            )
    else:
        if (
            plan.current_homepage.rstrip("/") != plan.desired_homepage.rstrip("/")
            and not plan.desired_homepage_live_before
        ):
            warnings.append(
                f"Homepage URL {plan.desired_homepage!r} did not return HTTP 2xx; "
                "refused to set homepage to unreachable URL."
            )
        if plan.dispatch_pages_workflow and not walkthrough_live:
            warnings.append(
                f"Walkthrough URL {plan.walkthrough_url!r} did not return HTTP 200 "
                f"({walkthrough_detail}) after dispatching {pages_workflow}."
            )

    if final_patch:
        resolved_request("PATCH", f"{base}/repos/{repo}", token=token, payload=final_patch)
        actions.append(f"Patched repository settings ({', '.join(sorted(final_patch))})")

    discussions_url = f"https://github.com/{repo}/discussions"
    discussions_ok, discussions_detail = resolved_checker(discussions_url)
    if not discussions_ok:
        warnings.append(
            f"Discussions URL {discussions_url!r} probe returned {discussions_detail}"
        )

    return {
        "actions": actions,
        "warnings": warnings,
        "walkthrough_live": walkthrough_live,
        "walkthrough_detail": walkthrough_detail,
        "discussions_live": discussions_ok,
        "discussions_detail": discussions_detail,
    }


def apply_bot_pr_triage(
    triage: BotPrTriageResult,
    *,
    api_url: str,
    repo: str,
    token: str,
    max_closures: int = 0,
    comment_on_close: bool = True,
    request_fn: Callable[..., Any] | None = None,
) -> list[int]:
    """Close stale or superseded bot pull requests safely."""
    return _apply_bot_pr_triage_impl(
        triage,
        api_url=api_url,
        repo=repo,
        token=token,
        max_closures=max_closures,
        comment_on_close=comment_on_close,
        request_fn=request_fn or github_api_request,
    )


def apply_branch_pruning(
    approved_branches: list[str],
    classification: storefront_audit.BranchAuditResult,
    *,
    api_url: str,
    repo: str,
    token: str,
    request_fn: Callable[..., Any] | None = None,
) -> list[str]:
    """Delete explicitly approved safe remote branches."""
    return _apply_branch_pruning_impl(
        approved_branches,
        classification,
        api_url=api_url,
        repo=repo,
        token=token,
        request_fn=request_fn or github_api_request,
    )


def format_sync_plan_markdown(
    *,
    repo: str,
    mode: str,
    settings_plan: StorefrontSettingsPlan | None,
    branch_classification: storefront_audit.BranchAuditResult | None,
    approved_branches: list[str] | None,
    bot_triage: BotPrTriageResult | None,
    apply_summary: dict[str, Any] | None = None,
) -> str:
    """Format a human-readable Markdown summary for stdout and $GITHUB_STEP_SUMMARY."""
    lines = [f"## Storefront Sync ({repo}) — `{mode}`", ""]

    if settings_plan is not None:
        lines.extend(["### 1. Repository settings & GitHub Pages", ""])
        if settings_plan.enable_pages_method:
            lines.append(
                f"- GitHub Pages: enable/update `build_type: workflow` via `{settings_plan.enable_pages_method}`"
            )
        else:
            lines.append("- GitHub Pages: already configured (`build_type: workflow`)")
        if settings_plan.dispatch_pages_workflow:
            lines.append(
                f"- Pages workflow: dispatch `{DEFAULT_PAGES_WORKFLOW}` on `main` and wait for HTTP 200 on `{settings_plan.walkthrough_url}`"
            )
        else:
            lines.append(f"- Pages workflow: `{settings_plan.walkthrough_url}` already returns HTTP 200")
        if settings_plan.topics_to_set is not None:
            lines.append(
                f"- Topics: set {len(settings_plan.topics_to_set)} curated preview-honest topics "
                f"(`{', '.join(settings_plan.topics_to_set)}`)"
            )
        else:
            lines.append("- Topics: already in sync")
        if settings_plan.repo_patch:
            lines.append(f"- Repository PATCH fields: `{', '.join(sorted(settings_plan.repo_patch))}`")
        else:
            lines.append("- Repository PATCH fields: already in sync")
        lines.append(
            f"- Homepage target: `{settings_plan.desired_homepage}` "
            f"(live: `{settings_plan.desired_homepage_live_before}`)"
        )
        if settings_plan.pending_homepage_after_pages:
            lines.append(
                f"- Homepage guardrail: will set `homepage` to `{settings_plan.desired_homepage}` "
                "only after HTTP 200 probe succeeds"
            )
        lines.append("")

    if bot_triage is not None:
        lines.extend(
            [
                "### 2. Bot pull request triage",
                "",
                f"- Close candidates (stale/superseded): **{len(bot_triage.close_candidates)}**",
                f"- Keep open (active/protected): **{len(bot_triage.keep_open)}**",
                f"- Non-bot open PRs (untouched): **{bot_triage.skipped_non_bot}**",
            ]
        )
        if bot_triage.close_candidates:
            lines.append("")
            for item in bot_triage.close_candidates[:20]:
                lines.append(f"  - `#{item.number}` `{item.head_ref}` ({item.reason}: {item.detail})")
            if len(bot_triage.close_candidates) > 20:
                lines.append(f"  - ... and {len(bot_triage.close_candidates) - 20} more close candidate(s)")
        lines.append("")

    if branch_classification is not None:
        lines.extend(
            [
                "### 3. Remote branch hygiene",
                "",
                f"- Excluded (protected/`main`/open PR/infra): **{len(branch_classification.excluded)}**",
                f"- Safe prune candidates (merged/closed-PR stale prefix): **{len(branch_classification.candidates)}**",
                f"- Manual review required (unmerged): **{len(branch_classification.manual_review)}**",
            ]
        )
        if approved_branches is not None:
            lines.append(f"- Explicitly approved for deletion: **{len(approved_branches)}**")
        lines.append("")

    if apply_summary:
        lines.extend(["### Execution results", ""])
        for action in apply_summary.get("actions", []):
            lines.append(f"- {action}")
        if "closed_bot_prs" in apply_summary:
            lines.append(f"- Closed bot PRs: **{len(apply_summary['closed_bot_prs'])}**")
        if "deleted_branches" in apply_summary:
            lines.append(f"- Deleted remote branches: **{len(apply_summary['deleted_branches'])}**")
        for warning in apply_summary.get("warnings", []):
            lines.append(f"- WARNING: {warning}")
        lines.append("")

    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Declarative, idempotent GitHub storefront sync, safe branch pruning, "
            "and bot pull request triage CLI (defaults to --dry-run)."
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--dry-run", action="store_true", help="Preview planned changes without mutating GitHub state (default).")
    mode_group.add_argument("--apply", action="store_true", help="Apply planned storefront settings and enabled hygiene actions.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).")
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL), help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).")
    parser.add_argument("--token-env", default=None, help="Read the GitHub token strictly from this environment variable.")
    parser.add_argument("--allow-anonymous", action="store_true", help="Allow unauthenticated GET requests in --dry-run mode only.")
    parser.add_argument("--skip-settings", action="store_true", help="Skip repository metadata, topics, Pages, and Discussions reconciliation.")
    parser.add_argument("--homepage-url", default=DEFAULT_HOMEPAGE_URL, help=f"Desired GitHub repository homepage URL (default: {DEFAULT_HOMEPAGE_URL}).")
    parser.add_argument("--force-dispatch-pages", action="store_true", help="Dispatch pages.yml on main even if walkthrough URL already returns HTTP 200.")
    parser.add_argument("--pages-wait-seconds", type=int, default=DEFAULT_PAGES_WAIT_SECONDS, help=f"Seconds to wait for Pages HTTP 200 (default: {DEFAULT_PAGES_WAIT_SECONDS}).")
    parser.add_argument("--pages-poll-interval", type=int, default=DEFAULT_PAGES_POLL_INTERVAL, help=f"Polling interval in seconds for Pages HTTP 200 (default: {DEFAULT_PAGES_POLL_INTERVAL}).")
    parser.add_argument("--prune-branches", action="store_true", help="Enable safe remote branch pruning (requires explicit approval in --apply mode).")
    parser.add_argument("--approved-branches-file", type=Path, default=None, help="Newline-delimited list of maintainer-approved branch names to delete.")
    parser.add_argument("--approve-candidates", action="store_true", help="Explicitly approve all safe merged/closed-PR stale-prefix candidates for deletion.")
    parser.add_argument("--max-branch-deletions", type=int, default=0, help="Optional cap on remote branch deletions per run (0 = no cap).")
    parser.add_argument("--close-stale-bot-prs", action="store_true", help="Enable closing stale or superseded bot pull requests in --apply mode.")
    parser.add_argument("--bot-author", default=DEFAULT_BOT_AUTHOR, help=f"Automation bot login to triage (default: {DEFAULT_BOT_AUTHOR}).")
    parser.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS, help=f"Days of inactivity before an open bot PR is marked stale (default: {DEFAULT_STALE_DAYS}).")
    parser.add_argument("--max-pr-closures", type=int, default=0, help="Optional cap on bot PR closures per run (0 = no cap).")
    parser.add_argument("--no-comment-on-close", action="store_true", help="Skip posting an explanatory comment when closing stale/superseded bot PRs.")
    parser.add_argument("--report-dir", type=Path, default=None, help="Optional directory to write branch and bot PR triage report files.")
    parser.add_argument("--step-summary", type=Path, default=None, help="Optional Markdown file (e.g. $GITHUB_STEP_SUMMARY) to append summary to.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    mode = "apply" if args.apply else "dry-run"
    base = args.api_url.rstrip("/")

    try:
        token = resolve_token(args.token_env, mode=mode, allow_anonymous=args.allow_anonymous)
        walkthrough_url = storefront_audit.extract_readme_walkthrough_url() or DEFAULT_WALKTHROUGH_URL

        settings_plan: StorefrontSettingsPlan | None = None
        if not args.skip_settings:
            repo_data, _ = storefront_audit.github_api_get_json(f"{base}/repos/{args.repo}", token=token)
            pages_data = fetch_pages_config(base, args.repo, token=token)
            settings_plan = plan_storefront_settings(
                repo_data,
                pages_data,
                walkthrough_url=walkthrough_url,
                desired_homepage=args.homepage_url,
                force_dispatch_pages=args.force_dispatch_pages,
            )

        open_prs = storefront_audit.github_api_get_paginated(
            f"{base}/repos/{args.repo}/pulls?state=open&per_page=100", token=token
        )
        bot_triage = classify_bot_pull_requests(
            open_prs, bot_author=args.bot_author, stale_days=args.stale_days
        )
        branches = storefront_audit.github_api_get_paginated(
            f"{base}/repos/{args.repo}/branches?per_page=100", token=token
        )
        open_refs, merged_refs, closed_refs = storefront_audit._fetch_pr_ref_sets(
            base, args.repo, token=token, open_prs=open_prs
        )
        branch_classification = storefront_audit.classify_remote_branches(
            branches,
            open_pr_refs=open_refs,
            merged_pr_refs=merged_refs,
            closed_pr_refs=closed_refs,
        )
        approved_branches = resolve_approved_branches(
            branch_classification,
            approved_file=args.approved_branches_file,
            approve_candidates=args.approve_candidates,
            max_deletions=args.max_branch_deletions,
        )

        if args.report_dir is not None:
            storefront_audit.write_branch_report(
                args.report_dir,
                repo=args.repo,
                total_branches=len(branches),
                max_branches=storefront_audit.DEFAULT_MAX_BRANCHES,
                result=branch_classification,
            )
            bot_lines = [
                f"#{d.number}\t{d.head_ref}\t{d.reason}\t{d.detail}\t{d.title}"
                for d in bot_triage.close_candidates
            ]
            (args.report_dir / "bot-pr-close-candidates.txt").write_text(
                "\n".join(bot_lines) + ("\n" if bot_lines else ""),
                encoding="utf-8",
            )

        apply_summary: dict[str, Any] | None = None
        exit_code = 0

        if mode == "apply":
            assert token is not None
            apply_summary = {"actions": [], "warnings": []}

            if settings_plan is not None:
                settings_result = apply_storefront_settings(
                    settings_plan,
                    api_url=base,
                    repo=args.repo,
                    token=token,
                    wait_seconds=args.pages_wait_seconds,
                    poll_interval=args.pages_poll_interval,
                )
                apply_summary["actions"].extend(settings_result["actions"])
                apply_summary["warnings"].extend(settings_result["warnings"])
                if settings_result["warnings"]:
                    exit_code = 1

            if args.close_stale_bot_prs:
                closed_prs = apply_bot_pr_triage(
                    bot_triage,
                    api_url=base,
                    repo=args.repo,
                    token=token,
                    max_closures=args.max_pr_closures,
                    comment_on_close=not args.no_comment_on_close,
                )
                apply_summary["closed_bot_prs"] = closed_prs
                if closed_prs and args.prune_branches:
                    open_prs = storefront_audit.github_api_get_paginated(
                        f"{base}/repos/{args.repo}/pulls?state=open&per_page=100", token=token
                    )
                    open_refs, merged_refs, closed_refs = storefront_audit._fetch_pr_ref_sets(
                        base, args.repo, token=token, open_prs=open_prs
                    )
                    branch_classification = storefront_audit.classify_remote_branches(
                        branches,
                        open_pr_refs=open_refs,
                        merged_pr_refs=merged_refs,
                        closed_pr_refs=closed_refs,
                    )
                    approved_branches = resolve_approved_branches(
                        branch_classification,
                        approved_file=args.approved_branches_file,
                        approve_candidates=args.approve_candidates,
                        max_deletions=args.max_branch_deletions,
                    )

            if args.prune_branches:
                if approved_branches is None:
                    raise StorefrontSyncError(
                        "--apply --prune-branches requires explicit approval via "
                        "--approved-branches-file <path> or --approve-candidates."
                    )
                apply_summary["deleted_branches"] = apply_branch_pruning(
                    approved_branches,
                    branch_classification,
                    api_url=base,
                    repo=args.repo,
                    token=token,
                )

    except (StorefrontSyncError, storefront_audit.StorefrontAuditError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    summary_md = format_sync_plan_markdown(
        repo=args.repo,
        mode=mode,
        settings_plan=settings_plan,
        branch_classification=branch_classification,
        approved_branches=approved_branches,
        bot_triage=bot_triage,
        apply_summary=apply_summary,
    )
    if args.step_summary is not None:
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(summary_md + "\n")

    print(summary_md)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
