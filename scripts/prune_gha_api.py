"""GitHub API transport, rate-limit backoff, and pacing helpers for cache pruning.

Wraps `gh api` invocations with bounded exponential backoff + jitter,
`Retry-After` / `x-ratelimit-reset` header parsing, a thread-safe shared
cooldown coordinator across workers, and configurable `DELETE` pacing.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HTTP_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")
GH_HTTP_STATUS_RE = re.compile(r"\bHTTP\s+(\d{3})\b", re.IGNORECASE)
HEADER_LINE_RE = re.compile(
    r"^(retry-after|x-ratelimit-reset|x-ratelimit-remaining)\s*:\s*(.+)$",
    re.IGNORECASE,
)

RATE_LIMIT_TEXT_MARKERS = (
    "secondary rate limit",
    "rate limit",
    "abuse detection",
    "too many requests",
)

DEFAULT_MAX_RETRIES = 5
DEFAULT_INITIAL_BACKOFF_SECS = 1.0
DEFAULT_MAX_BACKOFF_SECS = 30.0
DEFAULT_MAX_RETRY_WAIT_SECS = 60.0
DEFAULT_MAX_TOTAL_BACKOFF_SECS = 120.0
DEFAULT_DELETE_DELAY_MS = 250


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded retry and backoff configuration for `gh api` requests."""

    max_retries: int = DEFAULT_MAX_RETRIES
    initial_backoff_secs: float = DEFAULT_INITIAL_BACKOFF_SECS
    max_backoff_secs: float = DEFAULT_MAX_BACKOFF_SECS
    max_retry_wait_secs: float = DEFAULT_MAX_RETRY_WAIT_SECS
    max_total_backoff_secs: float = DEFAULT_MAX_TOTAL_BACKOFF_SECS
    jitter_ratio: float = 0.25


class RateLimitCoordinator:
    """Thread-safe shared cooldown window and `DELETE` pacing coordinator."""

    def __init__(
        self,
        *,
        delete_delay_secs: float = DEFAULT_DELETE_DELAY_MS / 1000.0,
        policy: RetryPolicy | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        time_fn: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] | None = None,
        random_fn: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.delete_delay_secs = max(0.0, float(delete_delay_secs))
        self.policy = policy if policy is not None else RetryPolicy()
        self._monotonic_fn = monotonic_fn
        self._time_fn = time_fn
        self._sleep_fn = sleep_fn
        self._random_fn = random_fn
        self._lock = threading.Lock()
        self._cooldown_until: float = 0.0
        self._next_delete_at: float = 0.0

    def _sleep(self, secs: float) -> None:
        if secs <= 0.0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(secs)
        else:
            time.sleep(secs)

    def extend_cooldown(self, delay_secs: float) -> float:
        """Advance the shared cooldown window for all workers by at least `delay_secs`."""
        bounded = max(0.0, min(float(delay_secs), self.policy.max_retry_wait_secs))
        with self._lock:
            now = self._monotonic_fn()
            target = now + bounded
            if target > self._cooldown_until:
                self._cooldown_until = target
            return max(0.0, self._cooldown_until - now)

    def cooldown_remaining(self) -> float:
        with self._lock:
            return max(0.0, self._cooldown_until - self._monotonic_fn())

    def _wait_for_cooldown_from(self, waited_until: float = 0.0) -> tuple[float, float]:
        slept = 0.0
        while True:
            with self._lock:
                now = self._monotonic_fn()
                target = self._cooldown_until
            effective_now = max(now, waited_until)
            remaining = target - effective_now
            if remaining <= 0.0:
                return slept, effective_now
            self._sleep(remaining)
            slept += remaining
            waited_until = target

    def wait_for_cooldown(self) -> float:
        """Sleep until any active shared cooldown expires; return total seconds slept."""
        slept, _ = self._wait_for_cooldown_from(0.0)
        return slept

    def wait_for_delete_slot(self) -> float:
        """Reserve a paced `DELETE` dispatch slot and honor any active cooldown."""
        slept, waited_until = self._wait_for_cooldown_from(0.0)
        if self.delete_delay_secs <= 0.0:
            return slept
        with self._lock:
            now = self._monotonic_fn()
            effective_now = max(now, waited_until)
            earliest = max(effective_now, self._cooldown_until, self._next_delete_at)
            self._next_delete_at = earliest + self.delete_delay_secs
            wait = earliest - effective_now
        if wait > 0.0:
            self._sleep(wait)
            slept += wait
            waited_until = earliest
        extra, _ = self._wait_for_cooldown_from(waited_until)
        return slept + extra


def _gh_bin() -> str:
    return shutil.which("gh") or "gh"


def _git_ref_api_path(ref: str) -> str:
    if ref.startswith("refs/"):
        return ref[len("refs/") :]
    if ref.startswith(("heads/", "tags/")):
        return ref
    return f"heads/{ref}"


def parse_gh_api_response(stdout: str, stderr: str) -> tuple[int | None, dict[str, str], str]:
    """Parse optional HTTP status/headers from `gh api --include` output.

    Returns `(status_code, lowercased_headers, body_text)`. When `stdout` does
    not contain `HTTP/<ver>` header blocks (e.g. unit-test mocks without
    headers), `body_text` is returned unchanged.
    """
    status_code: int | None = None
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    saw_http = False
    in_headers = False

    for line in stdout.splitlines():
        if not in_headers:
            status_match = HTTP_STATUS_LINE_RE.match(line)
            if status_match is not None:
                status_code = int(status_match.group(1))
                saw_http = True
                in_headers = True
                continue
            body_lines.append(line)
            continue

        if line == "":
            in_headers = False
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
        else:
            in_headers = False
            body_lines.append(line)

    for line in stderr.splitlines():
        hdr_match = HEADER_LINE_RE.match(line.strip())
        if hdr_match is not None:
            headers.setdefault(hdr_match.group(1).lower(), hdr_match.group(2).strip())

    if status_code is None:
        for text in (stderr, stdout):
            err_match = GH_HTTP_STATUS_RE.search(text)
            if err_match is not None:
                status_code = int(err_match.group(1))
                break

    body = "\n".join(body_lines) if saw_http else stdout
    return status_code, headers, body


def parse_retry_after_secs(
    headers: dict[str, str],
    *,
    now_epoch: float | None = None,
    max_wait_secs: float = DEFAULT_MAX_RETRY_WAIT_SECS,
) -> float | None:
    """Parse `Retry-After` or `x-ratelimit-reset` into a bounded cooldown in seconds."""
    current = time.time() if now_epoch is None else float(now_epoch)

    retry_after_raw = headers.get("retry-after")
    if retry_after_raw:
        text = retry_after_raw.strip()
        try:
            delta = float(text)
            return max(0.0, min(delta, max_wait_secs))
        except ValueError:
            try:
                parsed_dt = parsedate_to_datetime(text)
            except (TypeError, ValueError):
                parsed_dt = None
            if parsed_dt is not None:
                delta = parsed_dt.timestamp() - current
                return max(0.0, min(delta, max_wait_secs))

    reset_raw = headers.get("x-ratelimit-reset")
    if reset_raw:
        try:
            reset_epoch = float(reset_raw.strip())
        except ValueError:
            return None
        delta = reset_epoch - current
        return max(0.0, min(delta, max_wait_secs))

    return None


def is_retryable_gh_error(
    status_code: int | None,
    headers: dict[str, str],
    error_text: str,
) -> tuple[bool, bool]:
    """Return `(retryable, is_rate_limit)` for a failed `gh api` response."""
    lower = error_text.lower()
    has_rate_limit_marker = (
        any(marker in lower for marker in RATE_LIMIT_TEXT_MARKERS)
        or "retry-after" in headers
        or headers.get("x-ratelimit-remaining", "").strip() == "0"
    )
    if status_code == 429:
        return True, True
    if status_code == 403:
        if has_rate_limit_marker:
            return True, True
        return False, False
    if status_code is not None and 500 <= status_code <= 599:
        return True, False
    if status_code is None and has_rate_limit_marker:
        return True, True
    return False, False


def _format_gh_error(stderr: str, body: str) -> str:
    err = stderr.strip()
    if err:
        return err
    return body.strip()


def run_gh_api_with_retry(
    gh_args: list[str],
    *,
    coordinator: RateLimitCoordinator | None = None,
    policy: RetryPolicy | None = None,
    is_delete: bool = False,
) -> tuple[int, str, str, int | None, dict[str, str]]:
    """Run `gh api --include ...` with shared cooldown, pacing, and bounded backoff.

    Returns `(returncode, body_stdout, error_text, status_code, headers)`.
    """
    coord = coordinator if coordinator is not None else RateLimitCoordinator(delete_delay_secs=0.0, policy=policy)
    active_policy = policy if policy is not None else coord.policy
    cmd = [_gh_bin(), "api", "--include", *gh_args]

    total_backoff = 0.0
    max_attempts = max(1, active_policy.max_retries + 1)

    for attempt in range(max_attempts):
        if is_delete:
            coord.wait_for_delete_slot()
        else:
            coord.wait_for_cooldown()

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        status_code, headers, body = parse_gh_api_response(proc.stdout, proc.stderr)
        err_text = _format_gh_error(proc.stderr, body)

        if proc.returncode == 0:
            return 0, body, "", status_code, headers

        retryable, is_rate_limit = is_retryable_gh_error(status_code, headers, f"{proc.stderr}\n{body}")
        if not retryable or attempt >= max_attempts - 1:
            return proc.returncode, body, err_text, status_code, headers

        base_delay = min(
            active_policy.initial_backoff_secs * (2 ** attempt),
            active_policy.max_backoff_secs,
        )
        jitter = (
            coord._random_fn(0.0, base_delay * active_policy.jitter_ratio)
            if active_policy.jitter_ratio > 0.0
            else 0.0
        )
        delay = min(base_delay + jitter, active_policy.max_retry_wait_secs)

        server_wait = parse_retry_after_secs(
            headers,
            now_epoch=coord._time_fn(),
            max_wait_secs=active_policy.max_retry_wait_secs,
        )
        if server_wait is not None and (is_rate_limit or "retry-after" in headers):
            delay = max(delay, server_wait)
        delay = min(delay, active_policy.max_retry_wait_secs)

        remaining_budget = active_policy.max_total_backoff_secs - total_backoff
        if remaining_budget <= 0.0:
            return proc.returncode, body, err_text, status_code, headers
        if delay > remaining_budget:
            if server_wait is not None and server_wait > remaining_budget:
                return proc.returncode, body, err_text, status_code, headers
            delay = remaining_budget

        if is_rate_limit:
            coord.extend_cooldown(delay)
            total_backoff += coord.wait_for_cooldown()
        else:
            coord._sleep(delay)
            total_backoff += delay

    return 1, "", "retry loop exhausted", None, {}


def get_ref_head_sha(
    repo: str,
    ref: str,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> str:
    """Query GitHub API for the current commit SHA at `ref`."""
    git_ref = _git_ref_api_path(ref)
    rc, body, err, _status, _headers = run_gh_api_with_retry(
        [f"repos/{repo}/git/ref/{git_ref}", "--jq", ".object.sha"],
        coordinator=coordinator,
    )
    if rc != 0:
        raise RuntimeError(f"failed to resolve head SHA for {ref} in {repo}: {err}")
    sha = body.strip().lower()
    if not COMMIT_SHA_RE.fullmatch(sha):
        raise RuntimeError(f"unexpected head SHA for {ref} in {repo}: {body.strip()!r}")
    return sha


def list_caches_raw(
    repo: str,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> list[dict[str, Any]]:
    """Query GitHub Actions caches for `repo` as raw parsed dicts."""
    rc, body, err, _status, _headers = run_gh_api_with_retry(
        [
            "--paginate",
            f"repos/{repo}/actions/caches?per_page=100&sort=created_at&direction=desc",
            "--jq",
            ".actions_caches[]",
        ],
        coordinator=coordinator,
    )
    if rc != 0:
        raise RuntimeError(f"failed to list caches for {repo}: {err}")

    caches: list[dict[str, Any]] = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        caches.append(json.loads(line))
    return caches


def list_open_pr_numbers(
    repo: str,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> set[int] | None:
    """List open pull request numbers in one paginated call, or `None` on failure."""
    rc, body, _err, _status, _headers = run_gh_api_with_retry(
        [
            "--paginate",
            f"repos/{repo}/pulls?state=open&per_page=100",
            "--jq",
            ".[].number",
        ],
        coordinator=coordinator,
    )
    if rc != 0:
        return None
    open_prs: set[int] = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            pr_num = int(line)
        except ValueError:
            return None
        if pr_num <= 0:
            return None
        open_prs.add(pr_num)
    return open_prs


def get_pr_state(
    repo: str,
    pr_number: int,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> str | None:
    """Query GitHub API for pull request state (`open`, `closed`, or `None` on unknown)."""
    rc, body, err, status, _headers = run_gh_api_with_retry(
        [f"repos/{repo}/pulls/{pr_number}", "--jq", ".state"],
        coordinator=coordinator,
    )
    if rc != 0:
        if status == 404 or "404" in err or "Not Found" in err:
            return "closed"
        return None
    state = body.strip().lower()
    if state in ("open", "closed"):
        return state
    return None


def fetch_pr_states(
    repo: str,
    pr_numbers: list[int],
    *,
    max_workers: int = 2,
    coordinator: RateLimitCoordinator | None = None,
) -> dict[int, str | None]:
    """Fetch pull request states in bulk, falling back to per-PR lookups on failure."""
    if not pr_numbers:
        return {}
    coord = coordinator if coordinator is not None else RateLimitCoordinator(delete_delay_secs=0.0)
    open_prs = list_open_pr_numbers(repo, coordinator=coord)
    if open_prs is not None:
        return {pr_num: ("open" if pr_num in open_prs else "closed") for pr_num in pr_numbers}
    worker_count = min(max(1, max_workers), len(pr_numbers))
    if worker_count == 1:
        return {pr_num: get_pr_state(repo, pr_num, coordinator=coord) for pr_num in pr_numbers}
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            pr_num: executor.submit(get_pr_state, repo, pr_num, coordinator=coord)
            for pr_num in pr_numbers
        }
        return {pr_num: futures[pr_num].result() for pr_num in pr_numbers}


def delete_cache(
    repo: str,
    cache_id: int,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> tuple[bool, str]:
    """Delete a single GitHub Actions cache entry, tolerating 404 skips."""
    rc, _body, err, status, _headers = run_gh_api_with_retry(
        ["--method", "DELETE", f"repos/{repo}/actions/caches/{cache_id}"],
        coordinator=coordinator,
        is_delete=True,
    )
    if rc == 0:
        return True, ""
    if status == 404 or "404" in err or "Not Found" in err:
        return False, "already deleted (404)"
    raise RuntimeError(f"failed to delete cache {cache_id} in {repo}: {err}")


def _delete_cache_result(
    repo: str,
    cache_id: int,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> tuple[bool, str, str | None]:
    """Delete a cache entry and return `(deleted, skip_reason, error_message)`."""
    try:
        ok, reason = delete_cache(repo, cache_id, coordinator=coordinator)
        return ok, reason, None
    except RuntimeError as exc:
        return False, "", str(exc)
