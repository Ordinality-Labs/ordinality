#!/usr/bin/env python3
"""Automated trunk-fix labeler for Ordinality-Labs/ordinality.

Inspects the latest non-cancelled completed runs on ``main`` for the five
required status checks defined in ``.mergify.yml`` and ``ruleset_sync.py``.
When one or more required checks fail on ``main``, labels up to a bounded cap
(default 3, oldest first) of eligible, passing, non-draft repair PRs targeting
``main`` with ``trunk-fix`` and maintains a deduplicated status comment. When
all five required checks on ``main`` return to green, removes automation-applied
``trunk-fix`` labels while preserving manually applied labels.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from scripts.automation.github_api import (
        extract_next_link,
        github_api_get_paginated,
        github_api_request,
        github_api_request_with_headers,
    )
    from scripts.automation.github_token import resolve_github_token
    from scripts.automation.ruleset_sync import (
        DEFAULT_API_URL,
        DEFAULT_REPO,
        EXPECTED_REQUIRED_CHECKS,
    )
except ModuleNotFoundError:
    from github_api import (  # type: ignore[no-redef]
        extract_next_link,
        github_api_get_paginated,
        github_api_request,
        github_api_request_with_headers,
    )
    from github_token import resolve_github_token  # type: ignore[no-redef]
    from ruleset_sync import (  # type: ignore[no-redef]
        DEFAULT_API_URL,
        DEFAULT_REPO,
        EXPECTED_REQUIRED_CHECKS,
    )

USER_AGENT = "ordinality-trunk-fix-labeler"
TRUNK_FIX_LABEL = "trunk-fix"
HOLD_LABEL = "hold"
DEFAULT_BRANCH = "main"
DEFAULT_MAX_LABELED = 3
DEFAULT_MAX_CHANGED_FILES = 25
DEFAULT_MAX_CHANGED_LINES = 1500

COMMENT_MARKER = "<!-- ordinality-trunk-fix-labeler -->"
STATE_APPLIED_MARKER = "<!-- trunk-fix-state: applied -->"
STATE_REMOVED_MARKER = "<!-- trunk-fix-state: removed -->"
HEAD_SHA_MARKER_RE = re.compile(r"<!--\s*trunk-fix-sha:\s*([0-9a-fA-F]{7,40})\s*-->")

WORKFLOW_REQUIRED_CHECKS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("check.yml", "check", ("check (linux)", "check (windows)", "check (macos apple silicon)")),
    ("gitleaks.yml", "Gitleaks", ("Gitleaks secret scan",)),
    ("privacy-guard.yml", "Privacy Guard", ("Privacy & hygiene guard",)),
)
MAIN_REQUIRED_CHECKS: tuple[str, ...] = tuple(c for _, _, checks in WORKFLOW_REQUIRED_CHECKS for c in checks)

FAILURE_CONCLUSIONS: frozenset[str] = frozenset(
    {"failure", "timed_out", "action_required", "startup_failure", "stale"}
)
IGNORED_RUN_CONCLUSIONS: frozenset[str] = frozenset({"cancelled"})
MERGIFY_LOGINS: frozenset[str] = frozenset({"mergify[bot]", "app/mergify", "mergify"})
MERGIFY_BRANCH_PREFIX = "mergify/merge-queue/"
FULL_CI_CHECK_NAMES: frozenset[str] = frozenset(
    {
        "full-ci / check (linux)",
        "full-ci / check (windows)",
        "full-ci / check (macos apple silicon)",
    }
)

_CORE_CHECK_PREFIXES: tuple[str, ...] = (
    "crates/", "scripts/", ".github/workflows/", "actions/", ".config/",
    ".cargo/", ".githooks/", "sidecars/", "Cargo.toml", "Cargo.lock",
    "deny.toml", "clippy.toml", "rust-toolchain.toml", "rustfmt.toml",
)
CHECK_REPAIR_PATH_PREFIXES: dict[str, tuple[str, ...]] = {
    "check (linux)": (
        *_CORE_CHECK_PREFIXES, "site/", "editors/", "infra/", "docs/",
        "book.toml", "Dockerfile", "pyproject.toml",
    ),
    "check (windows)": _CORE_CHECK_PREFIXES,
    "check (macos apple silicon)": _CORE_CHECK_PREFIXES,
    "Privacy & hygiene guard": (
        "scripts/", ".github/workflows/", "actions/", "crates/", "site/",
        "docs/", "sidecars/", "editors/", "infra/", ".githooks/", ".opencode/",
    ),
    "Gitleaks secret scan": (
        ".gitleaks.toml", ".github/workflows/gitleaks.yml", "scripts/",
        ".github/workflows/", "crates/", "site/", "docs/", "actions/",
        "infra/", "sidecars/", "editors/",
    ),
}


class TrunkFixLabelerError(RuntimeError):
    """Raised when GitHub API requests fail or authentication is missing."""


class _LabelNotFoundError(TrunkFixLabelerError):
    """Internal sentinel for HTTP 404 on label deletion."""


@dataclass(frozen=True)
class CheckStatus:
    name: str
    workflow_file: str
    conclusion: str | None
    run_id: int | None = None
    run_url: str | None = None
    job_url: str | None = None

    @property
    def is_success(self) -> bool:
        return self.conclusion == "success"

    @property
    def is_failure(self) -> bool:
        return self.conclusion in FAILURE_CONCLUSIONS


@dataclass(frozen=True)
class MainStatus:
    branch: str
    checks: dict[str, CheckStatus]

    @property
    def failing_checks(self) -> list[str]:
        return [
            name for name in MAIN_REQUIRED_CHECKS
            if name in self.checks and self.checks[name].is_failure
        ]

    @property
    def all_green(self) -> bool:
        return all(
            name in self.checks and self.checks[name].is_success
            for name in MAIN_REQUIRED_CHECKS
        )

    @property
    def is_broken(self) -> bool:
        return bool(self.failing_checks)

    @property
    def state_label(self) -> str:
        if self.is_broken:
            return "BROKEN"
        return "GREEN" if self.all_green else "INCONCLUSIVE"


@dataclass(frozen=True)
class PullRequestDecision:
    number: int
    title: str
    action: str
    reason: str
    html_url: str = ""


@dataclass
class ReconcileResult:
    repo: str
    dry_run: bool
    main_status: MainStatus
    decisions: list[PullRequestDecision] = field(default_factory=list)
    labeled_prs: list[int] = field(default_factory=list)
    removed_prs: list[int] = field(default_factory=list)


class GitHubClient:
    """Thin GitHub REST API client for the trunk-fix labeler."""

    def __init__(
        self,
        *,
        repo: str,
        token: str,
        api_url: str = DEFAULT_API_URL,
        request_fn: Callable[..., Any] = github_api_request,
        request_with_headers_fn: Callable[..., tuple[Any, dict[str, str]]] = (
            github_api_request_with_headers
        ),
        paginated_fn: Callable[..., list[Any]] = github_api_get_paginated,
    ) -> None:
        self.repo = repo
        self.token = token
        self.api_url = api_url.rstrip("/")
        self._request_fn = request_fn
        self._request_with_headers_fn = request_with_headers_fn
        self._paginated_fn = paginated_fn

    def _paginated_wrapped(self, url: str, key: str, max_pages: int = 20) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        pages = 0
        while next_url and pages < max_pages:
            data, headers = self._request_with_headers_fn(
                "GET", next_url, token=self.token, user_agent=USER_AGENT,
                empty_response={}, error_cls=TrunkFixLabelerError,
            )
            if isinstance(data, dict) and isinstance(data.get(key), list):
                items.extend(entry for entry in data[key] if isinstance(entry, dict))
            pages += 1
            next_url = extract_next_link(headers)
        return items

    def _get_list(self, url: str) -> list[dict[str, Any]]:
        items = self._paginated_fn(
            url, token=self.token, user_agent=USER_AGENT,
            require_list=True, error_cls=TrunkFixLabelerError,
        )
        return [item for item in items if isinstance(item, dict)]

    def list_workflow_runs(
        self, workflow_file: str, *, branch: str = DEFAULT_BRANCH,
        event: str = "push", per_page: int = 20,
    ) -> list[dict[str, Any]]:
        query = urllib.parse.urlencode(
            {"branch": branch, "event": event, "status": "completed", "per_page": per_page}
        )
        wf = urllib.parse.quote(workflow_file, safe="")
        url = f"{self.api_url}/repos/{self.repo}/actions/workflows/{wf}/runs?{query}"
        data = self._request_fn(
            "GET", url, token=self.token, user_agent=USER_AGENT,
            empty_response={}, error_cls=TrunkFixLabelerError,
        )
        runs = data.get("workflow_runs") if isinstance(data, dict) else []
        return [run for run in runs if isinstance(run, dict)] if isinstance(runs, list) else []

    def list_workflow_run_jobs(self, run_id: int) -> list[dict[str, Any]]:
        url = f"{self.api_url}/repos/{self.repo}/actions/runs/{run_id}/jobs?per_page=100"
        return self._paginated_wrapped(url, "jobs")

    def list_open_prs(self, *, base: str = DEFAULT_BRANCH) -> list[dict[str, Any]]:
        query = urllib.parse.urlencode(
            {"state": "open", "base": base, "sort": "created", "direction": "asc", "per_page": 100}
        )
        return self._get_list(f"{self.api_url}/repos/{self.repo}/pulls?{query}")

    def list_check_runs_for_ref(self, ref: str) -> list[dict[str, Any]]:
        encoded = urllib.parse.quote(ref, safe="")
        url = f"{self.api_url}/repos/{self.repo}/commits/{encoded}/check-runs?per_page=100"
        return self._paginated_wrapped(url, "check_runs")

    def list_pr_files(self, pr_number: int) -> list[dict[str, Any]]:
        return self._get_list(f"{self.api_url}/repos/{self.repo}/pulls/{pr_number}/files?per_page=100")

    def list_issue_comments(self, pr_number: int) -> list[dict[str, Any]]:
        return self._get_list(f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/comments?per_page=100")

    def add_labels(self, pr_number: int, labels: Sequence[str]) -> None:
        url = f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/labels"
        self._request_fn(
            "POST", url, token=self.token, user_agent=USER_AGENT,
            payload={"labels": list(labels)}, error_cls=TrunkFixLabelerError,
        )

    def remove_label(self, pr_number: int, label: str) -> None:
        encoded = urllib.parse.quote(label, safe="")
        url = f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/labels/{encoded}"

        def _handle_http_error(exc: urllib.error.HTTPError, message: str) -> Exception:
            return _LabelNotFoundError(message) if exc.code == 404 else TrunkFixLabelerError(message)

        try:
            self._request_fn(
                "DELETE", url, token=self.token, user_agent=USER_AGENT,
                empty_response={}, error_cls=TrunkFixLabelerError,
                http_error_factory=_handle_http_error,
            )
        except _LabelNotFoundError:
            pass

    def create_issue_comment(self, pr_number: int, body: str) -> None:
        url = f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/comments"
        self._request_fn(
            "POST", url, token=self.token, user_agent=USER_AGENT,
            payload={"body": body}, error_cls=TrunkFixLabelerError,
        )

    def update_issue_comment(self, comment_id: int, body: str) -> None:
        url = f"{self.api_url}/repos/{self.repo}/issues/comments/{comment_id}"
        self._request_fn(
            "PATCH", url, token=self.token, user_agent=USER_AGENT,
            payload={"body": body}, error_cls=TrunkFixLabelerError,
        )


def _select_latest_non_cancelled_run(runs: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    eligible = [
        run for run in runs
        if run.get("status") == "completed"
        and run.get("conclusion") not in (None, *IGNORED_RUN_CONCLUSIONS)
    ]
    if not eligible:
        return None
    eligible.sort(
        key=lambda r: (str(r.get("created_at") or ""), int(r.get("run_number") or 0), int(r.get("id") or 0)),
        reverse=True,
    )
    return eligible[0]


def inspect_main_status(client: GitHubClient, *, branch: str = DEFAULT_BRANCH) -> MainStatus:
    """Inspect latest non-cancelled completed runs on ``main`` for all 5 required checks."""
    checks: dict[str, CheckStatus] = {}
    for workflow_file, _workflow_name, expected_checks in WORKFLOW_REQUIRED_CHECKS:
        latest_run = _select_latest_non_cancelled_run(
            client.list_workflow_runs(workflow_file, branch=branch)
        )
        if latest_run is None:
            for check_name in expected_checks:
                checks[check_name] = CheckStatus(name=check_name, workflow_file=workflow_file, conclusion=None)
            continue

        run_id = int(latest_run["id"])
        run_url = str(latest_run.get("html_url") or "")
        run_conclusion = latest_run.get("conclusion")
        jobs_by_name: dict[str, dict[str, Any]] = {}
        for job in client.list_workflow_run_jobs(run_id):
            job_name = job.get("name")
            if not isinstance(job_name, str):
                continue
            existing = jobs_by_name.get(job_name)
            key = (str(job.get("completed_at") or ""), int(job.get("id") or 0))
            prev_key = (
                (str(existing.get("completed_at") or ""), int(existing.get("id") or 0))
                if existing is not None
                else None
            )
            if prev_key is None or key > prev_key:
                jobs_by_name[job_name] = job

        for check_name in expected_checks:
            job = jobs_by_name.get(check_name)
            if job is not None:
                checks[check_name] = CheckStatus(
                    name=check_name, workflow_file=workflow_file,
                    conclusion=job.get("conclusion"), run_id=run_id,
                    run_url=run_url, job_url=str(job.get("html_url") or "") or None,
                )
            else:
                fallback = str(run_conclusion) if run_conclusion in FAILURE_CONCLUSIONS else None
                checks[check_name] = CheckStatus(
                    name=check_name, workflow_file=workflow_file,
                    conclusion=fallback, run_id=run_id, run_url=run_url,
                )

    return MainStatus(branch=branch, checks=checks)


def is_same_repo_pr(pr: dict[str, Any], *, repo: str | None = None) -> bool:
    """Return True iff the PR head repository matches the target repository."""
    base_repo = (pr.get("base") or {}).get("repo") if isinstance(pr.get("base"), dict) else None
    expected = (repo or (base_repo.get("full_name") if isinstance(base_repo, dict) else "") or "").strip().lower()
    head_repo = (pr.get("head") or {}).get("repo") if isinstance(pr.get("head"), dict) else None
    head_full = str(head_repo.get("full_name") or "").strip().lower() if isinstance(head_repo, dict) else ""
    return bool(expected and head_full) and head_full == expected


def is_mergify_pr(pr: dict[str, Any], *, repo: str | None = None) -> bool:
    """Return True if a PR is authored by Mergify or uses a same-repo Mergify merge-queue branch."""
    user = pr.get("user")
    if isinstance(user, dict) and str(user.get("login") or "").strip().lower() in MERGIFY_LOGINS:
        return True
    head = pr.get("head")
    head_ref = str(head.get("ref") or "").strip() if isinstance(head, dict) else ""
    return head_ref.startswith(MERGIFY_BRANCH_PREFIX) and is_same_repo_pr(pr, repo=repo)


def pr_label_names(pr: dict[str, Any]) -> set[str]:
    labels = pr.get("labels")
    if not isinstance(labels, list):
        return set()
    return {
        label["name"] if isinstance(label, dict) else label
        for label in labels
        if (isinstance(label, dict) and isinstance(label.get("name"), str)) or isinstance(label, str)
    }


def has_label(pr: dict[str, Any], target_label: str) -> bool:
    target_lower = target_label.lower()
    return any(name.lower() == target_lower for name in pr_label_names(pr))


def latest_check_conclusions(
    check_runs: Sequence[dict[str, Any]],
) -> dict[str, tuple[str, str | None]]:
    """Map check run name -> ``(status, conclusion)`` using the latest run per name."""
    latest: dict[str, tuple[tuple[str, int], str, str | None]] = {}
    for run in check_runs:
        name = run.get("name")
        if not isinstance(name, str):
            continue
        sort_key = (str(run.get("completed_at") or ""), int(run.get("id") or 0))
        prev = latest.get(name)
        if prev is None or sort_key >= prev[0]:
            latest[name] = (sort_key, str(run.get("status") or ""), run.get("conclusion"))
    return {name: (status, conclusion) for name, (_, status, conclusion) in latest.items()}


def pr_passes_required_checks(check_runs: Sequence[dict[str, Any]]) -> tuple[bool, str]:
    """Return ``(True, '')`` iff all six ``EXPECTED_REQUIRED_CHECKS`` succeeded and no ``full-ci`` check failed."""
    conclusions = latest_check_conclusions(check_runs)
    missing_or_failed: list[str] = []
    for check_name in EXPECTED_REQUIRED_CHECKS:
        entry = conclusions.get(check_name)
        if entry is None:
            missing_or_failed.append(f"{check_name} (missing)")
        elif entry[0] != "completed" or entry[1] != "success":
            missing_or_failed.append(f"{check_name} ({entry[0]}/{entry[1]})")
    if missing_or_failed:
        return False, "required checks not green: " + ", ".join(missing_or_failed)

    for full_ci_name in sorted(FULL_CI_CHECK_NAMES):
        entry = conclusions.get(full_ci_name)
        if entry is not None and entry[1] in FAILURE_CONCLUSIONS:
            return False, f"full-ci guard failed: {full_ci_name} ({entry[1]})"

    return True, ""


def _path_matches_prefix(path: str, prefix: str) -> bool:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if prefix.endswith("/"):
        return normalized.startswith(prefix)
    return normalized == prefix


def check_repair_diff_eligibility(
    files: Sequence[dict[str, Any]],
    failing_checks: Sequence[str],
    *,
    max_changed_files: int = DEFAULT_MAX_CHANGED_FILES,
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
) -> tuple[bool, str]:
    """Check bounded repair diff criteria and overlap with failing check areas."""
    if not files:
        return False, "no changed files reported"
    if len(files) > max_changed_files:
        return False, f"changed files ({len(files)}) exceed cap ({max_changed_files})"

    total_lines = sum(
        int(item.get("additions") or 0) + int(item.get("deletions") or 0)
        for item in files
    )
    if total_lines > max_changed_lines:
        return False, f"changed lines ({total_lines}) exceed cap ({max_changed_lines})"

    allowed_prefixes: set[str] = set()
    for check_name in failing_checks:
        allowed_prefixes.update(CHECK_REPAIR_PATH_PREFIXES.get(check_name, ()))

    filenames = [str(item.get("filename") or "") for item in files if item.get("filename")]
    if allowed_prefixes and not any(
        _path_matches_prefix(filename, prefix)
        for filename in filenames
        for prefix in allowed_prefixes
    ):
        return False, "changed paths do not overlap repair areas for failing main check(s)"

    return True, ""


def find_marker_comment(comments: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    matched = [
        c for c in comments
        if isinstance(c.get("body"), str) and COMMENT_MARKER in c["body"]
    ]
    if not matched:
        return None
    matched.sort(key=lambda c: int(c.get("id") or 0), reverse=True)
    return matched[0]


def is_automation_applied_comment(comment: dict[str, Any] | None) -> bool:
    if comment is None:
        return False
    body = str(comment.get("body") or "")
    return COMMENT_MARKER in body and STATE_APPLIED_MARKER in body


def extract_comment_head_sha(comment: dict[str, Any] | None) -> str | None:
    if comment is None:
        return None
    match = HEAD_SHA_MARKER_RE.search(str(comment.get("body") or ""))
    return match.group(1) if match else None


def format_applied_comment(
    main_status: MainStatus,
    *,
    head_sha: str,
    run_url: str | None = None,
    now_utc: str | None = None,
) -> str:
    timestamp = now_utc or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        COMMENT_MARKER,
        STATE_APPLIED_MARKER,
        f"<!-- trunk-fix-sha: {head_sha} -->",
        f"### Automated `{TRUNK_FIX_LABEL}` priority lane applied",
        "",
        (
            f"Applied `{TRUNK_FIX_LABEL}` at {timestamp} because required check(s) on "
            f"`{main_status.branch}` are currently failing and this PR passes all five "
            "required checks while meeting bounded repair criteria."
        ),
        "",
        "**Failing `main` checks:**",
    ]
    for check_name in main_status.failing_checks:
        status = main_status.checks[check_name]
        link = status.job_url or status.run_url
        lines.append(
            f"- `{check_name}` (`{status.conclusion}`): {link}"
            if link
            else f"- `{check_name}` (`{status.conclusion}`)"
        )
    lines.extend(
        [
            "",
            (
                f"This label will be removed automatically once all five required checks on "
                f"`{main_status.branch}` return to green. Maintainers may override by removing "
                f"`{TRUNK_FIX_LABEL}` or adding `{HOLD_LABEL}`."
            ),
        ]
    )
    if run_url:
        lines.extend(["", f"_Labeler run: {run_url}_"])
    return "\n".join(lines) + "\n"


def format_removed_comment(
    main_status: MainStatus,
    *,
    run_url: str | None = None,
    now_utc: str | None = None,
) -> str:
    timestamp = now_utc or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        COMMENT_MARKER,
        STATE_REMOVED_MARKER,
        f"### Automated `{TRUNK_FIX_LABEL}` priority lane cleared",
        "",
        (
            f"Removed `{TRUNK_FIX_LABEL}` at {timestamp} because all five required checks "
            f"on `{main_status.branch}` have returned to green."
        ),
    ]
    if run_url:
        lines.extend(["", f"_Labeler run: {run_url}_"])
    return "\n".join(lines) + "\n"


def _upsert_comment(
    client: GitHubClient, pr_number: int, existing_comment: dict[str, Any] | None, body: str
) -> None:
    if existing_comment is not None and existing_comment.get("id") is not None:
        client.update_issue_comment(int(existing_comment["id"]), body)
    else:
        client.create_issue_comment(pr_number, body)


def reconcile_trunk_fix_labels(
    client: GitHubClient,
    *,
    branch: str = DEFAULT_BRANCH,
    max_labeled: int = DEFAULT_MAX_LABELED,
    max_changed_files: int = DEFAULT_MAX_CHANGED_FILES,
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES,
    dry_run: bool = False,
    run_url: str | None = None,
    now_utc: str | None = None,
) -> ReconcileResult:
    """Inspect ``main`` health and apply or clean up ``trunk-fix`` labels on open PRs."""
    main_status = inspect_main_status(client, branch=branch)
    result = ReconcileResult(repo=client.repo, dry_run=dry_run, main_status=main_status)

    open_prs = client.list_open_prs(base=branch)
    open_prs.sort(key=lambda pr: (str(pr.get("created_at") or ""), int(pr.get("number") or 0)))

    def _record(pr: dict[str, Any], action: str, reason: str) -> None:
        result.decisions.append(
            PullRequestDecision(
                number=int(pr["number"]),
                title=str(pr.get("title") or ""),
                action=action,
                reason=reason,
                html_url=str(pr.get("html_url") or ""),
            )
        )

    if main_status.all_green:
        for pr in open_prs:
            if not has_label(pr, TRUNK_FIX_LABEL):
                continue
            pr_number = int(pr["number"])
            marker_comment = find_marker_comment(client.list_issue_comments(pr_number))
            if not is_automation_applied_comment(marker_comment):
                _record(pr, "manual_preserved", "trunk-fix was not applied by automation; preserving maintainer label")
                continue
            if not dry_run:
                client.remove_label(pr_number, TRUNK_FIX_LABEL)
                _upsert_comment(
                    client, pr_number, marker_comment,
                    format_removed_comment(main_status, run_url=run_url, now_utc=now_utc),
                )
            result.removed_prs.append(pr_number)
            _record(pr, "removed", f"all required checks green on {branch}")
        return result

    if not main_status.is_broken:
        return result

    currently_labeled = sum(1 for pr in open_prs if has_label(pr, TRUNK_FIX_LABEL))
    remaining_slots = max(0, max_labeled - currently_labeled)

    for pr in open_prs:
        pr_number = int(pr["number"])
        if has_label(pr, TRUNK_FIX_LABEL):
            _record(pr, "already_labeled", f"already carries {TRUNK_FIX_LABEL}")
            continue
        if pr.get("draft"):
            _record(pr, "skipped", "draft PR")
            continue
        if has_label(pr, HOLD_LABEL):
            _record(pr, "skipped", f"carries {HOLD_LABEL} label"); continue
        if not is_same_repo_pr(pr, repo=client.repo):
            _record(pr, "skipped", "cross-repository fork PR"); continue
        if is_mergify_pr(pr, repo=client.repo):
            _record(pr, "skipped", "app/mergify batch PR"); continue

        head = pr.get("head")
        head_sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
        if not head_sha:
            _record(pr, "skipped", "missing head commit SHA")
            continue

        checks_ok, checks_reason = pr_passes_required_checks(client.list_check_runs_for_ref(head_sha))
        if not checks_ok:
            _record(pr, "skipped", checks_reason)
            continue

        diff_ok, diff_reason = check_repair_diff_eligibility(
            client.list_pr_files(pr_number),
            main_status.failing_checks,
            max_changed_files=max_changed_files,
            max_changed_lines=max_changed_lines,
        )
        if not diff_ok:
            _record(pr, "skipped", diff_reason)
            continue

        marker_comment = find_marker_comment(client.list_issue_comments(pr_number))
        if (
            is_automation_applied_comment(marker_comment)
            and extract_comment_head_sha(marker_comment) == head_sha
        ):
            _record(pr, "skipped", "label was manually removed for this commit; respecting maintainer override")
            continue

        if remaining_slots <= 0:
            _record(pr, "cap_reached", f"concurrency cap reached ({max_labeled} active {TRUNK_FIX_LABEL} PRs)")
            continue

        if not dry_run:
            client.add_labels(pr_number, [TRUNK_FIX_LABEL])
            _upsert_comment(
                client, pr_number, marker_comment,
                format_applied_comment(main_status, head_sha=head_sha, run_url=run_url, now_utc=now_utc),
            )
        remaining_slots -= 1
        result.labeled_prs.append(pr_number)
        _record(pr, "labeled", "passes all required checks and meets repair criteria")

    return result


def format_step_summary(result: ReconcileResult) -> str:
    """Render a concise Markdown summary for ``GITHUB_STEP_SUMMARY`` and CLI output."""
    mode = "DRY RUN (no labels or comments mutated)" if result.dry_run else "LIVE"
    lines = [
        "## Trunk-Fix Labeler Summary",
        "",
        f"- **Repository:** `{result.repo}`",
        f"- **Mode:** {mode}",
        f"- **`{result.main_status.branch}` status:** **{result.main_status.state_label}**",
    ]
    if result.main_status.failing_checks:
        failing = ", ".join(f"`{name}`" for name in result.main_status.failing_checks)
        lines.append(f"- **Failing required checks:** {failing}")
    lines.extend(["", "### Required checks on `main`", "", "| Check | Workflow | Conclusion | Run |", "| --- | --- | --- | --- |"])
    for check_name in MAIN_REQUIRED_CHECKS:
        status = result.main_status.checks.get(check_name)
        if status is None:
            lines.append(f"| `{check_name}` | - | `unknown` | - |")
            continue
        link = status.job_url or status.run_url
        run_cell = f"[#{status.run_id}]({link})" if status.run_id and link else "-"
        lines.append(f"| `{check_name}` | `{status.workflow_file}` | `{status.conclusion or 'unknown'}` | {run_cell} |")

    lines.extend(["", "### Pull Request Decisions", ""])
    if not result.decisions:
        lines.append("_No open pull requests required action._")
    else:
        lines.extend(["| PR | Action | Reason |", "| --- | --- | --- |"])
        for d in result.decisions:
            pr_ref = f"[#{d.number}]({d.html_url})" if d.html_url else f"#{d.number}"
            action = f"`{d.action}` (dry-run)" if result.dry_run and d.action in ("labeled", "removed") else f"`{d.action}`"
            lines.append(f"| {pr_ref} | {action} | {d.reason} |")

    return "\n".join(lines) + "\n"


def write_step_summary(path: str | Path | None, summary: str) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(summary)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Automatically label eligible trunk-fix repair PRs when main breaks.")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO)
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--max-labeled", type=int, default=DEFAULT_MAX_LABELED)
    parser.add_argument("--max-changed-files", type=int, default=DEFAULT_MAX_CHANGED_FILES)
    parser.add_argument("--max-changed-lines", type=int, default=DEFAULT_MAX_CHANGED_LINES)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--token-env", default=None)
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL") or DEFAULT_API_URL)
    parser.add_argument("--run-url", default=None)
    parser.add_argument("--step-summary", default=os.environ.get("GITHUB_STEP_SUMMARY") or None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.max_labeled < 0 or args.max_changed_files <= 0 or args.max_changed_lines <= 0:
        print("Error: invalid cap arguments", file=sys.stderr)
        return 2

    try:
        token = resolve_github_token(
            args.token_env,
            fallback_envs=("GITHUB_TOKEN", "GH_TOKEN"),
            error_cls=TrunkFixLabelerError,
            missing_token_message=(
                "No GitHub API token found. Set GITHUB_TOKEN or GH_TOKEN "
                "(requires pull-requests: write, checks: read, actions: read)."
            ),
        )
        client = GitHubClient(repo=args.repo, token=token, api_url=args.api_url)
        result = reconcile_trunk_fix_labels(
            client,
            branch=args.branch,
            max_labeled=args.max_labeled,
            max_changed_files=args.max_changed_files,
            max_changed_lines=args.max_changed_lines,
            dry_run=args.dry_run,
            run_url=args.run_url,
        )
    except TrunkFixLabelerError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    summary = format_step_summary(result)
    write_step_summary(args.step_summary, summary)
    sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
