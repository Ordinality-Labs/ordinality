#!/usr/bin/env python3
"""Bounded GitHub Actions requeue reconciler for stranded clean Mergify PRs.

Inspects open, non-draft pull requests targeting ``main`` that carry the
``dequeued`` label (and not ``hold``), report ``mergeStateStatus`` in
``CLEAN`` or ``UNSTABLE``, pass all five required checks in
``EXPECTED_REQUIRED_CHECKS``, and have no failing ``full-ci`` checks.
Prioritizes unproven stacked-batch failures ahead of other dequeues, enforces
post-dequeue cooldown windows and per-head-SHA / per-run retry caps, tracks
attempts in one deduplicated status comment per PR, and triggers
``@mergifyio queue`` using a configured non-``github-actions[bot]`` token.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from scripts.automation.github_api import (
        extract_next_link, github_api_get_paginated,
        github_api_request, github_api_request_with_headers,
    )
    from scripts.automation.github_token import resolve_github_token
    from scripts.automation.ruleset_sync import DEFAULT_API_URL, DEFAULT_REPO, EXPECTED_REQUIRED_CHECKS
except ModuleNotFoundError:
    from github_api import (  # type: ignore[no-redef]
        extract_next_link, github_api_get_paginated,
        github_api_request, github_api_request_with_headers,
    )
    from github_token import resolve_github_token  # type: ignore[no-redef]
    from ruleset_sync import DEFAULT_API_URL, DEFAULT_REPO, EXPECTED_REQUIRED_CHECKS  # type: ignore[no-redef]

USER_AGENT = "ordinality-mergify-requeue-reconciler"
DEFAULT_BRANCH = "main"
DEQUEUED_LABEL = "dequeued"
HOLD_LABEL = "hold"
REQUEUE_COMMAND = "@mergifyio queue"
DEFAULT_REQUEUE_TOKEN_ENV = "MERGIFY_REQUEUE_TOKEN"

DEFAULT_UNPROVEN_COOLDOWN_MINUTES = 2
DEFAULT_COOLDOWN_MINUTES = 10
DEFAULT_MAX_REQUEUES_PER_RUN = 5
DEFAULT_MAX_UNPROVEN_ATTEMPTS_PER_SHA = 3
DEFAULT_MAX_OTHER_ATTEMPTS_PER_SHA = 2
ALLOWED_MERGE_STATES: frozenset[str] = frozenset({"CLEAN", "UNSTABLE"})

UNPROVEN_FAILURE_NOTICE = "Not proven to be this pull request's failure."

COMMENT_MARKER = "<!-- ordinality-mergify-requeue-reconciler -->"
HEAD_SHA_MARKER_RE = re.compile(r"<!--\s*mergify-requeue-sha:\s*([0-9a-fA-F]{7,40})\s*-->")
ATTEMPTS_MARKER_RE = re.compile(r"<!--\s*mergify-requeue-attempts:\s*(\d+)\s*-->")
EXHAUSTED_MARKER = "<!-- mergify-requeue-exhausted: true -->"

MERGIFY_PAYLOAD_RE = re.compile(
    r"-\*-\s*Mergify Payload\s*-\*-\s*(\{.*?\})\s*-\*-\s*Mergify Payload End\s*-\*-",
    re.DOTALL,
)
MERGIFY_REPORT_PREFIX_RE = re.compile(r"<!--\s*mergify:report\s+")

FAILURE_CONCLUSIONS: frozenset[str] = frozenset(
    {"failure", "timed_out", "action_required", "startup_failure", "stale"}
)
MERGIFY_LOGINS: frozenset[str] = frozenset({"mergify[bot]", "app/mergify", "mergify"})
MARKER_AUTHOR_LOGINS: frozenset[str] = frozenset({"github-actions[bot]"})
MERGIFY_BRANCH_PREFIX = "mergify/merge-queue/"
FULL_CI_CHECK_NAMES: frozenset[str] = frozenset({
    "full-ci / check (linux)", "full-ci / check (windows)", "full-ci / check (macos apple silicon)",
})


class MergifyRequeueError(RuntimeError):
    """Raised when GitHub API requests fail or requeue authentication is missing."""


class RequeueTokenAuthError(MergifyRequeueError):
    """Raised when the non-github-actions[bot] requeue token is missing or rejected."""


@dataclass(frozen=True)
class MergifyStatusInfo:
    state: str | None; left_at: datetime | None; left_at_raw: str | None
    dequeue_reason_code: str | None; is_unproven_stacked_batch: bool
    comment_id: int | None = None


@dataclass(frozen=True)
class RequeueTrackerState:
    head_sha: str | None; attempts: int; exhausted: bool


@dataclass(frozen=True)
class EligibleCandidate:
    pr: dict[str, Any]; number: int; title: str; html_url: str; head_sha: str
    mergify_status: MergifyStatusInfo; marker_comment: dict[str, Any] | None
    tracker_state: RequeueTrackerState; max_attempts: int; merge_state: str = "CLEAN"


@dataclass(frozen=True)
class PullRequestDecision:
    number: int; title: str; action: str; reason: str
    classification: str = "-"; html_url: str = ""


@dataclass
class ReconcileResult:
    repo: str; branch: str; dry_run: bool; cooldown_minutes: int; max_requeues_per_run: int
    unproven_cooldown_minutes: int = DEFAULT_UNPROVEN_COOLDOWN_MINUTES
    decisions: list[PullRequestDecision] = field(default_factory=list)
    requeued_prs: list[int] = field(default_factory=list)
    exhausted_prs: list[int] = field(default_factory=list)


class GitHubClient:
    """Thin GitHub REST API client supporting separate read and requeue tokens."""

    def __init__(
        self, *, repo: str, token: str, requeue_token: str | None = None,
        api_url: str = DEFAULT_API_URL,
        request_fn: Callable[..., Any] = github_api_request,
        request_with_headers_fn: Callable[..., tuple[Any, dict[str, str]]] = github_api_request_with_headers,
        paginated_fn: Callable[..., list[Any]] = github_api_get_paginated,
    ) -> None:
        self.repo = repo
        self.token = token
        self.requeue_token = requeue_token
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
                empty_response={}, error_cls=MergifyRequeueError,
            )
            if isinstance(data, dict) and isinstance(data.get(key), list):
                items.extend(entry for entry in data[key] if isinstance(entry, dict))
            pages += 1
            next_url = extract_next_link(headers)
        return items

    def _get_list(self, url: str) -> list[dict[str, Any]]:
        items = self._paginated_fn(
            url, token=self.token, user_agent=USER_AGENT,
            require_list=True, error_cls=MergifyRequeueError,
        )
        return [item for item in items if isinstance(item, dict)]

    def list_open_prs(self, *, base: str = DEFAULT_BRANCH) -> list[dict[str, Any]]:
        query = urllib.parse.urlencode(
            {"state": "open", "base": base, "sort": "created", "direction": "asc", "per_page": 100}
        )
        return self._get_list(f"{self.api_url}/repos/{self.repo}/pulls?{query}")

    def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        url = f"{self.api_url}/repos/{self.repo}/pulls/{pr_number}"
        data = self._request_fn(
            "GET", url, token=self.token, user_agent=USER_AGENT,
            empty_response={}, error_cls=MergifyRequeueError,
        )
        return data if isinstance(data, dict) else {}

    def list_check_runs_for_ref(self, ref: str) -> list[dict[str, Any]]:
        encoded = urllib.parse.quote(ref, safe="")
        url = f"{self.api_url}/repos/{self.repo}/commits/{encoded}/check-runs?per_page=100"
        return self._paginated_wrapped(url, "check_runs")

    def list_issue_comments(self, pr_number: int) -> list[dict[str, Any]]:
        return self._get_list(
            f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/comments?per_page=100"
        )

    def create_issue_comment(
        self, pr_number: int, body: str, *, use_requeue_token: bool = False
    ) -> None:
        url = f"{self.api_url}/repos/{self.repo}/issues/{pr_number}/comments"
        token = self.requeue_token if use_requeue_token else self.token
        if use_requeue_token and not token:
            raise RequeueTokenAuthError(
                "Missing non-github-actions[bot] requeue token for posting @mergifyio queue."
            )

        def _http_error_factory(exc: urllib.error.HTTPError, message: str) -> Exception:
            if use_requeue_token and exc.code in (401, 403):
                return RequeueTokenAuthError(
                    f"Requeue token rejected while posting @mergifyio queue on PR #{pr_number}: "
                    f"{message}"
                )
            return MergifyRequeueError(message)

        self._request_fn(
            "POST", url, token=token, user_agent=USER_AGENT,
            payload={"body": body}, error_cls=MergifyRequeueError,
            http_error_factory=_http_error_factory,
        )

    def update_issue_comment(self, comment_id: int, body: str) -> None:
        url = f"{self.api_url}/repos/{self.repo}/issues/comments/{comment_id}"
        self._request_fn(
            "PATCH", url, token=self.token, user_agent=USER_AGENT,
            payload={"body": body}, error_cls=MergifyRequeueError,
        )


def parse_iso_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware ``datetime``."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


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


def extract_merge_state_status(pr: dict[str, Any]) -> str | None:
    """Extract normalized uppercase ``mergeStateStatus`` from GraphQL or REST PR payloads."""
    for key in ("mergeStateStatus", "mergeable_state"):
        raw = pr.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip().upper()
    return None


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
    """Return ``(True, '')`` iff all five required checks succeeded and no full-ci check failed."""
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


def _parse_mergify_report_json(body: str) -> dict[str, Any] | None:
    match = MERGIFY_REPORT_PREFIX_RE.search(body)
    if match is None:
        return None
    try:
        parsed, _ = json.JSONDecoder().raw_decode(body, match.end())
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_mergify_payload_json(body: str) -> dict[str, Any] | None:
    match = MERGIFY_PAYLOAD_RE.search(body)
    if match is None:
        return None
    try:
        parsed = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _notes_contain_unproven_notice(notes: Any) -> bool:
    if not isinstance(notes, list):
        return False
    for entry in notes:
        if isinstance(entry, str) and UNPROVEN_FAILURE_NOTICE in entry:
            return True
        if isinstance(entry, dict) and isinstance(entry.get("lines"), list):
            if any(isinstance(line, str) and UNPROVEN_FAILURE_NOTICE in line for line in entry["lines"]):
                return True
    return False


def parse_mergify_comment(comment: dict[str, Any]) -> MergifyStatusInfo | None:
    """Parse a Mergify status comment into structured queue status information."""
    body = comment.get("body")
    if not isinstance(body, str):
        return None
    payload = _parse_mergify_payload_json(body)
    report = _parse_mergify_report_json(body)
    if payload is None and report is None:
        return None

    state_raw = (payload or {}).get("state") or (report or {}).get("state")
    state = str(state_raw).strip().lower() if isinstance(state_raw, str) and state_raw.strip() else None

    left_at_raw_val = (payload or {}).get("left_at") or (report or {}).get("left_at")
    left_at_raw = str(left_at_raw_val).strip() if isinstance(left_at_raw_val, str) else None
    left_at = parse_iso_timestamp(left_at_raw)

    dequeue_reason = (payload or {}).get("dequeue_reason")
    if not isinstance(dequeue_reason, dict):
        dequeue_reason = (report or {}).get("dequeue_reason")
    code_raw = dequeue_reason.get("code") if isinstance(dequeue_reason, dict) else None
    dequeue_reason_code = (
        str(code_raw).strip().upper() if isinstance(code_raw, str) and code_raw.strip() else None
    )

    is_unproven = _notes_contain_unproven_notice((report or {}).get("notes"))
    if not is_unproven and report is None and UNPROVEN_FAILURE_NOTICE in body:
        is_unproven = True

    comment_id = int(comment["id"]) if comment.get("id") is not None else None
    return MergifyStatusInfo(
        state=state, left_at=left_at, left_at_raw=left_at_raw,
        dequeue_reason_code=dequeue_reason_code,
        is_unproven_stacked_batch=is_unproven, comment_id=comment_id,
    )


def find_latest_mergify_status(comments: Sequence[dict[str, Any]]) -> MergifyStatusInfo | None:
    """Find and parse the latest Mergify status comment on a pull request."""
    candidates: list[tuple[tuple[str, int], MergifyStatusInfo]] = []
    for comment in comments:
        user = comment.get("user")
        if isinstance(user, dict):
            login = str(user.get("login") or "").strip().lower()
            if login and login not in MERGIFY_LOGINS:
                continue
        parsed = parse_mergify_comment(comment)
        if parsed is None:
            continue
        sort_key = (str(comment.get("created_at") or ""), int(comment.get("id") or 0))
        candidates.append((sort_key, parsed))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def find_marker_comment(
    comments: Sequence[dict[str, Any]], *, trusted_logins: frozenset[str] = MARKER_AUTHOR_LOGINS
) -> dict[str, Any] | None:
    allowed = {login.strip().lower() for login in trusted_logins if login.strip()}
    matched: list[dict[str, Any]] = []
    for comment in comments:
        if not isinstance(comment.get("body"), str) or COMMENT_MARKER not in comment["body"]:
            continue
        user = comment.get("user")
        login = str(user.get("login") or "").strip().lower() if isinstance(user, dict) else ""
        if not login or login not in allowed:
            continue
        matched.append(comment)
    if not matched:
        return None
    matched.sort(key=lambda c: int(c.get("id") or 0), reverse=True)
    return matched[0]


def parse_tracker_state(comment: dict[str, Any] | None) -> RequeueTrackerState:
    if comment is None:
        return RequeueTrackerState(head_sha=None, attempts=0, exhausted=False)
    body = str(comment.get("body") or "")
    sha_match = HEAD_SHA_MARKER_RE.search(body)
    attempts_match = ATTEMPTS_MARKER_RE.search(body)
    return RequeueTrackerState(
        head_sha=sha_match.group(1) if sha_match else None,
        attempts=int(attempts_match.group(1)) if attempts_match else 0,
        exhausted=EXHAUSTED_MARKER in body,
    )


def attempts_for_head_sha(state: RequeueTrackerState, head_sha: str) -> tuple[int, bool]:
    """Return ``(attempts, exhausted)`` for ``head_sha`` (resets to 0 on a new commit)."""
    if state.head_sha != head_sha:
        return 0, False
    return state.attempts, state.exhausted


def format_status_comment(
    *, head_sha: str, attempts: int, max_attempts: int, status: MergifyStatusInfo,
    exhausted: bool, merge_state: str = "CLEAN", run_url: str | None = None,
    now_utc: datetime | None = None,
) -> str:
    timestamp = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    short_sha = head_sha[:7]
    classification = "unproven stacked-batch failure" if status.is_unproven_stacked_batch else "clean dequeue"
    reason_code = status.dequeue_reason_code or "UNKNOWN"
    lines = [
        COMMENT_MARKER, f"<!-- mergify-requeue-sha: {head_sha} -->",
        f"<!-- mergify-requeue-attempts: {attempts} -->",
    ]
    if exhausted:
        lines.extend([
            EXHAUSTED_MARKER, "### Automated Mergify requeue paused (retry cap reached)", "",
            f"Automatic requeue attempts for commit `{short_sha}` reached the cap (`{attempts}/{max_attempts}` for {classification}; latest Mergify dequeue reason `{reason_code}`) as of {timestamp}.",
            "",
            "No further automatic requeues will be posted for this commit. Push a new commit to reset the retry counter, or comment `@mergifyio queue` manually to retry.",
        ])
    else:
        lines.extend([
            "### Automated Mergify requeue requested", "",
            f"Requested `@mergifyio queue` at {timestamp} for commit `{short_sha}` (attempt `{attempts}/{max_attempts}` for {classification}; latest Mergify dequeue reason `{reason_code}`).",
            "",
            f"This PR is `{merge_state}`, passes all five required checks with no failing `full-ci` checks, and has passed the post-dequeue cooldown window. Add `{HOLD_LABEL}` or convert to draft to pause automatic requeues.",
        ])
    if run_url:
        lines.extend(["", f"_Reconciler run: {run_url}_"])
    return "\n".join(lines) + "\n"


def _upsert_status_comment(
    client: GitHubClient, pr_number: int, existing_comment: dict[str, Any] | None, body: str
) -> None:
    if existing_comment is not None and existing_comment.get("id") is not None:
        client.update_issue_comment(int(existing_comment["id"]), body)
    else:
        client.create_issue_comment(pr_number, body, use_requeue_token=False)


def _classification_label(status: MergifyStatusInfo) -> str:
    if status.is_unproven_stacked_batch:
        return "unproven_stacked_batch"
    return status.dequeue_reason_code or "clean_dequeue"


def reconcile_mergify_requeues(
    client: GitHubClient, *, branch: str = DEFAULT_BRANCH,
    cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
    unproven_cooldown_minutes: int = DEFAULT_UNPROVEN_COOLDOWN_MINUTES,
    max_requeues_per_run: int = DEFAULT_MAX_REQUEUES_PER_RUN,
    max_unproven_attempts_per_sha: int = DEFAULT_MAX_UNPROVEN_ATTEMPTS_PER_SHA,
    max_other_attempts_per_sha: int = DEFAULT_MAX_OTHER_ATTEMPTS_PER_SHA,
    max_attempts_override: int | None = None, dry_run: bool = False,
    run_url: str | None = None, now_utc: datetime | None = None,
) -> ReconcileResult:
    """Inspect stranded eligible dequeued PRs and trigger bounded Mergify requeues."""
    current_time = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    result = ReconcileResult(
        repo=client.repo, branch=branch, dry_run=dry_run, cooldown_minutes=cooldown_minutes,
        max_requeues_per_run=max_requeues_per_run, unproven_cooldown_minutes=unproven_cooldown_minutes,
    )

    def _record(pr: dict[str, Any], action: str, reason: str, *, classification: str = "-") -> None:
        result.decisions.append(
            PullRequestDecision(
                number=int(pr["number"]), title=str(pr.get("title") or ""), action=action,
                reason=reason, classification=classification, html_url=str(pr.get("html_url") or ""),
            )
        )

    eligible: list[EligibleCandidate] = []
    for pr in client.list_open_prs(base=branch):
        pr_number = int(pr["number"])
        if pr.get("draft"):
            _record(pr, "skipped", "draft PR"); continue
        if not is_same_repo_pr(pr, repo=client.repo):
            _record(pr, "skipped", "cross-repository fork PR"); continue
        if is_mergify_pr(pr, repo=client.repo):
            _record(pr, "skipped", "Mergify batch PR"); continue
        if has_label(pr, HOLD_LABEL):
            _record(pr, "skipped", f"carries {HOLD_LABEL} label"); continue
        if not has_label(pr, DEQUEUED_LABEL):
            continue

        head = pr.get("head")
        head_sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
        if not head_sha:
            _record(pr, "skipped", "missing head commit SHA"); continue

        merge_state = extract_merge_state_status(pr)
        if merge_state is None:
            merge_state = extract_merge_state_status(client.get_pull_request(pr_number))
        if merge_state not in ALLOWED_MERGE_STATES:
            _record(pr, "skipped", f"mergeStateStatus is {merge_state or 'UNKNOWN'} (requires CLEAN or UNSTABLE)"); continue

        checks_ok, checks_reason = pr_passes_required_checks(client.list_check_runs_for_ref(head_sha))
        if not checks_ok:
            _record(pr, "skipped", checks_reason); continue

        comments = client.list_issue_comments(pr_number)
        mergify_status = find_latest_mergify_status(comments)
        if mergify_status is None:
            _record(pr, "skipped", "no Mergify status comment payload found"); continue
        if mergify_status.state != "dequeued":
            _record(pr, "skipped", f"latest Mergify state is {mergify_status.state or 'unknown'} (not dequeued)"); continue
        if mergify_status.left_at is None:
            _record(pr, "skipped", "missing or invalid Mergify left_at timestamp"); continue

        classification = _classification_label(mergify_status)
        effective_cooldown = (
            unproven_cooldown_minutes if mergify_status.is_unproven_stacked_batch else cooldown_minutes
        )
        cooldown_delta = timedelta(minutes=effective_cooldown)
        elapsed = current_time - mergify_status.left_at
        if elapsed < cooldown_delta:
            remaining_sec = max(1, int((cooldown_delta - elapsed).total_seconds()))
            _record(
                pr, "cooldown",
                f"left queue {int(max(0, elapsed.total_seconds()))}s ago; "
                f"{remaining_sec}s remaining in {effective_cooldown}m cooldown",
                classification=classification,
            )
            continue

        marker_comment = find_marker_comment(comments)
        tracker_state = parse_tracker_state(marker_comment)
        if max_attempts_override is not None:
            max_attempts = max_attempts_override
        else:
            max_attempts = max_unproven_attempts_per_sha if mergify_status.is_unproven_stacked_batch else max_other_attempts_per_sha

        attempts, already_exhausted = attempts_for_head_sha(tracker_state, head_sha)
        if attempts >= max_attempts:
            if not dry_run and not already_exhausted:
                _upsert_status_comment(
                    client, pr_number, marker_comment,
                    format_status_comment(
                        head_sha=head_sha, attempts=attempts, max_attempts=max_attempts,
                        status=mergify_status, exhausted=True, run_url=run_url, now_utc=current_time,
                    ),
                )
            result.exhausted_prs.append(pr_number)
            _record(pr, "cap_exhausted", f"per-SHA retry cap reached ({attempts}/{max_attempts} on {head_sha[:7]})", classification=classification)
            continue

        eligible.append(
            EligibleCandidate(
                pr=pr, number=pr_number, title=str(pr.get("title") or ""),
                html_url=str(pr.get("html_url") or ""), head_sha=head_sha,
                mergify_status=mergify_status, marker_comment=marker_comment,
                tracker_state=tracker_state, max_attempts=max_attempts,
                merge_state=merge_state,
            )
        )

    eligible.sort(
        key=lambda item: (
            0 if item.mergify_status.is_unproven_stacked_batch else 1,
            item.mergify_status.left_at or datetime.max.replace(tzinfo=timezone.utc),
            item.number,
        )
    )

    requeued_count = 0
    for candidate in eligible:
        classification = _classification_label(candidate.mergify_status)
        if requeued_count >= max_requeues_per_run:
            _record(candidate.pr, "run_cap_reached", f"per-run cap reached ({max_requeues_per_run} requeues/run)", classification=classification)
            continue

        prev_attempts, _ = attempts_for_head_sha(candidate.tracker_state, candidate.head_sha)
        next_attempts = prev_attempts + 1
        if not dry_run:
            client.create_issue_comment(candidate.number, REQUEUE_COMMAND, use_requeue_token=True)
            _upsert_status_comment(
                client, candidate.number, candidate.marker_comment,
                format_status_comment(
                    head_sha=candidate.head_sha, attempts=next_attempts,
                    max_attempts=candidate.max_attempts, status=candidate.mergify_status,
                    exhausted=False, merge_state=candidate.merge_state,
                    run_url=run_url, now_utc=current_time,
                ),
            )

        requeued_count += 1
        result.requeued_prs.append(candidate.number)
        _record(
            candidate.pr, "requeued",
            f"attempt {next_attempts}/{candidate.max_attempts} on {candidate.head_sha[:7]} "
            f"(dequeued at {candidate.mergify_status.left_at_raw})",
            classification=classification,
        )

    return result


def format_step_summary(result: ReconcileResult) -> str:
    """Render a concise Markdown summary for ``GITHUB_STEP_SUMMARY`` and CLI output."""
    mode = "DRY RUN (no comments or requeues posted)" if result.dry_run else "LIVE"
    lines = [
        "## Mergify Requeue Reconciler Summary", "",
        f"- **Repository:** `{result.repo}`", f"- **Target branch:** `{result.branch}`",
        f"- **Mode:** {mode}",
        f"- **Cooldown:** {result.unproven_cooldown_minutes}m unproven / {result.cooldown_minutes}m other | **Per-run cap:** {result.max_requeues_per_run}",
        f"- **Requeued PRs:** {len(result.requeued_prs)} | **Cap-exhausted PRs:** {len(result.exhausted_prs)}",
        "", "### Pull Request Decisions", "",
    ]
    if not result.decisions:
        lines.append("_No stranded clean dequeued pull requests found._")
    else:
        lines.extend(["| PR | Classification | Action | Reason |", "| --- | --- | --- | --- |"])
        for d in result.decisions:
            pr_ref = f"[#{d.number}]({d.html_url})" if d.html_url else f"#{d.number}"
            action = f"`{d.action}` (dry-run)" if result.dry_run and d.action == "requeued" else f"`{d.action}`"
            lines.append(f"| {pr_ref} | `{d.classification}` | {action} | {d.reason} |")
    return "\n".join(lines) + "\n"


def _format_notice_summary(*, heading: str, repo: str, status: str, reason: str) -> str:
    return "\n".join([
        f"## {heading}", "", f"- **Repository:** `{repo}`",
        f"- **Status:** `{status}`", f"- **Reason:** {reason}", "",
        "Configure a non-`github-actions[bot]` GitHub App credential (`MERGIFY_REQUEUE_APP_ID` + `MERGIFY_REQUEUE_APP_PRIVATE_KEY`) or PAT secret (`MERGIFY_REQUEUE_TOKEN`) with `issues: write` / `pull-requests: write` so Mergify accepts `@mergifyio queue` commands.",
    ]) + "\n"


def format_failure_summary(*, repo: str, error_message: str) -> str:
    """Render a clear fail-closed Markdown summary when requeue auth fails."""
    return _format_notice_summary(
        heading="Mergify Requeue Reconciler Failed Closed",
        repo=repo, status="FAILED_CLOSED", reason=error_message,
    )


def format_unconfigured_summary(*, repo: str, token_env: str) -> str:
    """Render a Markdown summary when automated live requeue is unconfigured."""
    return _format_notice_summary(
        heading="Mergify Requeue Reconciler Skipped (Unconfigured)",
        repo=repo, status="SKIPPED_UNCONFIGURED",
        reason=f"Live requeue is disabled because `{token_env}` is not set or empty.",
    )


def write_step_summary(path: str | Path | None, summary: str) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(summary)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Requeue stranded CLEAN/UNSTABLE Mergify pull requests with bounded retries."
    )
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO)
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--cooldown-minutes", type=int, default=DEFAULT_COOLDOWN_MINUTES)
    parser.add_argument("--unproven-cooldown-minutes", type=int, default=DEFAULT_UNPROVEN_COOLDOWN_MINUTES)
    parser.add_argument("--max-requeues-per-run", type=int, default=DEFAULT_MAX_REQUEUES_PER_RUN)
    parser.add_argument("--max-unproven-attempts-per-sha", type=int, default=DEFAULT_MAX_UNPROVEN_ATTEMPTS_PER_SHA)
    parser.add_argument("--max-other-attempts-per-sha", type=int, default=DEFAULT_MAX_OTHER_ATTEMPTS_PER_SHA)
    parser.add_argument("--max-attempts-per-sha", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-if-unconfigured", action="store_true")
    parser.add_argument("--token-env", default=None)
    parser.add_argument("--requeue-token-env", default=DEFAULT_REQUEUE_TOKEN_ENV)
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL") or DEFAULT_API_URL)
    parser.add_argument("--run-url", default=None)
    parser.add_argument("--step-summary", default=os.environ.get("GITHUB_STEP_SUMMARY") or None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if (args.cooldown_minutes < 0 or args.unproven_cooldown_minutes < 0 or args.max_requeues_per_run < 0
            or args.max_unproven_attempts_per_sha <= 0 or args.max_other_attempts_per_sha <= 0
            or (args.max_attempts_per_sha is not None and args.max_attempts_per_sha <= 0)):
        print("Error: invalid cap or cooldown arguments", file=sys.stderr)
        return 2

    if not args.dry_run and args.skip_if_unconfigured and not os.environ.get(args.requeue_token_env, "").strip():
        summary = format_unconfigured_summary(repo=args.repo, token_env=args.requeue_token_env)
        write_step_summary(args.step_summary, summary)
        sys.stdout.write(
            f"::warning title=Mergify requeue unconfigured::Live requeue skipped for {args.repo} "
            f"because {args.requeue_token_env} is not set or empty. Configure "
            "MERGIFY_REQUEUE_APP_ID + MERGIFY_REQUEUE_APP_PRIVATE_KEY or MERGIFY_REQUEUE_TOKEN.\n"
        )
        sys.stdout.write(summary)
        return 0

    try:
        read_token = resolve_github_token(
            args.token_env, fallback_envs=("GITHUB_TOKEN", "GH_TOKEN", DEFAULT_REQUEUE_TOKEN_ENV),
            error_cls=MergifyRequeueError,
            missing_token_message=f"No GitHub API token found. Set GITHUB_TOKEN, GH_TOKEN, or {DEFAULT_REQUEUE_TOKEN_ENV}.",
        )
        requeue_token: str | None = None
        if not args.dry_run:
            requeue_token = resolve_github_token(
                args.requeue_token_env, fallback_envs=(), error_cls=RequeueTokenAuthError,
                missing_env_message=(
                    f"Required requeue credential environment variable {args.requeue_token_env} "
                    "is not set or empty. Mergify ignores @mergifyio commands from "
                    "github-actions[bot]; refusing to run in live mode."
                ),
            )

        client = GitHubClient(
            repo=args.repo, token=read_token, requeue_token=requeue_token, api_url=args.api_url
        )
        result = reconcile_mergify_requeues(
            client, branch=args.branch, cooldown_minutes=args.cooldown_minutes,
            unproven_cooldown_minutes=args.unproven_cooldown_minutes,
            max_requeues_per_run=args.max_requeues_per_run,
            max_unproven_attempts_per_sha=args.max_unproven_attempts_per_sha,
            max_other_attempts_per_sha=args.max_other_attempts_per_sha,
            max_attempts_override=args.max_attempts_per_sha,
            dry_run=args.dry_run, run_url=args.run_url,
        )
    except RequeueTokenAuthError as exc:
        write_step_summary(
            args.step_summary, format_failure_summary(repo=args.repo, error_message=str(exc))
        )
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except MergifyRequeueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    summary = format_step_summary(result)
    write_step_summary(args.step_summary, summary)
    sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
