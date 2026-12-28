"""Bot pull request triage and safe remote branch pruning helpers for storefront_sync.py."""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from scripts.automation import storefront_audit
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]

DEFAULT_BOT_AUTHOR = storefront_audit.DEFAULT_BOT_PR_AUTHOR
DEFAULT_STALE_DAYS = 7

BOT_PR_KEEP_OPEN_LABELS: frozenset[str] = frozenset({"keep-open", "do-not-close"})
STITCH_BRANCH_SUFFIX_RE = re.compile(
    r"(?:-jm\d+)?-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


class StorefrontSyncError(RuntimeError):
    """Raised when a storefront sync validation or GitHub API call fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class BotPrDecision:
    number: int
    head_ref: str
    title: str
    updated_at: str
    action: str
    reason: str
    detail: str


@dataclass(frozen=True)
class BotPrTriageResult:
    close_candidates: tuple[BotPrDecision, ...]
    keep_open: tuple[BotPrDecision, ...]
    skipped_non_bot: int


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_pr_title(title: str) -> str:
    return re.sub(r"\s+", " ", title.strip().lower())


def _extract_stitch_branch_stem(head_ref: str) -> str | None:
    if not head_ref.startswith("stitch/"):
        return None
    stem = STITCH_BRANCH_SUFFIX_RE.sub("", head_ref)
    return stem if stem and stem != head_ref else None


def classify_bot_pull_requests(
    open_prs: list[dict[str, Any]],
    *,
    bot_author: str = DEFAULT_BOT_AUTHOR,
    stale_days: int = DEFAULT_STALE_DAYS,
    now: datetime | None = None,
) -> BotPrTriageResult:
    """Classify open bot pull requests into close candidates (stale/superseded) vs keep-open."""
    reference_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    target_author = bot_author.strip().lower()

    bot_prs: list[dict[str, Any]] = []
    skipped_non_bot = 0
    keep_open: list[BotPrDecision] = []

    for pr in open_prs:
        if not isinstance(pr, dict):
            continue
        login = ((pr.get("user") or {}).get("login") or "").strip().lower()
        if login != target_author:
            skipped_non_bot += 1
            continue

        number = int(pr.get("number") or 0)
        head_ref = str((pr.get("head") or {}).get("ref") or "")
        title = str(pr.get("title") or "")
        updated_raw = str(pr.get("updated_at") or "")
        labels = {
            str(lbl.get("name") or "").strip().lower()
            for lbl in (pr.get("labels") or [])
            if isinstance(lbl, dict)
        }
        if labels & BOT_PR_KEEP_OPEN_LABELS:
            matched = ", ".join(sorted(labels & BOT_PR_KEEP_OPEN_LABELS))
            keep_open.append(
                BotPrDecision(
                    number=number,
                    head_ref=head_ref,
                    title=title,
                    updated_at=updated_raw,
                    action="keep",
                    reason="protected-label",
                    detail=f"labeled {matched}",
                )
            )
            continue

        bot_prs.append(pr)

    def sort_key(pr: dict[str, Any]) -> tuple[datetime, int]:
        dt = _parse_iso_utc(pr.get("updated_at")) or datetime.min.replace(tzinfo=timezone.utc)
        return (dt, int(pr.get("number") or 0))

    title_groups: dict[str, list[dict[str, Any]]] = {}
    stem_groups: dict[str, list[dict[str, Any]]] = {}
    for pr in bot_prs:
        norm_title = _normalize_pr_title(str(pr.get("title") or ""))
        if norm_title:
            title_groups.setdefault(norm_title, []).append(pr)
        stem = _extract_stitch_branch_stem(str((pr.get("head") or {}).get("ref") or ""))
        if stem:
            stem_groups.setdefault(stem, []).append(pr)

    superseded_by: dict[int, int] = {}
    for group in (*title_groups.values(), *stem_groups.values()):
        if len(group) <= 1:
            continue
        ordered = sorted(group, key=sort_key, reverse=True)
        newest_num = int(ordered[0].get("number") or 0)
        for older in ordered[1:]:
            older_num = int(older.get("number") or 0)
            if older_num and older_num != newest_num:
                superseded_by[older_num] = max(superseded_by.get(older_num, 0), newest_num)

    close_candidates: list[BotPrDecision] = []
    stale_cutoff = timedelta(days=max(0, stale_days))

    for pr in sorted(bot_prs, key=lambda item: int(item.get("number") or 0)):
        number = int(pr.get("number") or 0)
        head_ref = str((pr.get("head") or {}).get("ref") or "")
        title = str(pr.get("title") or "")
        updated_raw = str(pr.get("updated_at") or "")
        updated_dt = _parse_iso_utc(updated_raw)

        if number in superseded_by:
            close_candidates.append(
                BotPrDecision(
                    number=number,
                    head_ref=head_ref,
                    title=title,
                    updated_at=updated_raw,
                    action="close",
                    reason="superseded",
                    detail=f"superseded by #{superseded_by[number]}",
                )
            )
            continue

        if updated_dt is not None and (reference_now - updated_dt) >= stale_cutoff:
            age_days = (reference_now - updated_dt).days
            close_candidates.append(
                BotPrDecision(
                    number=number,
                    head_ref=head_ref,
                    title=title,
                    updated_at=updated_raw,
                    action="close",
                    reason="stale",
                    detail=f"inactive for {age_days}d (>= {stale_days}d)",
                )
            )
            continue

        age_days = (reference_now - updated_dt).days if updated_dt is not None else 0
        keep_open.append(
            BotPrDecision(
                number=number,
                head_ref=head_ref,
                title=title,
                updated_at=updated_raw,
                action="keep",
                reason="active-recent",
                detail=f"updated {age_days}d ago (< {stale_days}d)",
            )
        )

    keep_open.sort(key=lambda d: d.number)
    return BotPrTriageResult(
        close_candidates=tuple(close_candidates),
        keep_open=tuple(keep_open),
        skipped_non_bot=skipped_non_bot,
    )


def apply_bot_pr_triage(
    triage: BotPrTriageResult,
    *,
    api_url: str,
    repo: str,
    token: str,
    max_closures: int = 0,
    comment_on_close: bool = True,
    request_fn: Callable[..., Any],
) -> list[int]:
    """Close stale or superseded bot pull requests safely."""
    base = api_url.rstrip("/")
    targets = list(triage.close_candidates)
    if max_closures > 0:
        targets = targets[:max_closures]

    closed_numbers: list[int] = []
    for decision in targets:
        if comment_on_close:
            body = (
                f"Closing automated bot pull request during maintainer storefront hygiene "
                f"({decision.reason}: {decision.detail}). Reopen if this change is still needed."
            )
            request_fn(
                "POST",
                f"{base}/repos/{repo}/issues/{decision.number}/comments",
                token=token,
                payload={"body": body},
            )
        request_fn(
            "PATCH",
            f"{base}/repos/{repo}/pulls/{decision.number}",
            token=token,
            payload={"state": "closed"},
        )
        closed_numbers.append(decision.number)
    return closed_numbers


def assert_branch_deletable(
    branch_name: str,
    *,
    excluded: set[str],
    candidate_names: set[str],
) -> None:
    """Defense-in-depth guard enforcing mandatory branch exclusions before deletion."""
    if (
        not branch_name
        or branch_name in storefront_audit.STATIC_EXCLUDED_BRANCHES
        or branch_name.startswith("entire/")
        or branch_name in excluded
    ):
        raise StorefrontSyncError(
            f"Refused to delete excluded branch {branch_name!r} "
            "(mandatory exclusion guardrail)."
        )
    if branch_name not in candidate_names:
        raise StorefrontSyncError(
            f"Refused to delete non-candidate branch {branch_name!r} "
            "(only merged-pr and closed-pr-stale-prefix candidates may be pruned)."
        )


def resolve_approved_branches(
    classification: storefront_audit.BranchAuditResult,
    *,
    approved_file: Path | None = None,
    approve_candidates: bool = False,
    max_deletions: int = 0,
) -> list[str] | None:
    """Resolve the explicitly approved list of safe branch prune candidates."""
    excluded_set = set(classification.excluded)
    candidate_names = {name for name, _ in classification.candidates}

    if approved_file is not None:
        if not approved_file.is_file():
            raise StorefrontSyncError(f"Approved branches file not found: {approved_file}")
        requested: list[str] = []
        seen: set[str] = set()
        for raw_line in approved_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            branch_name = line.split("\t", 1)[0].strip()
            if branch_name in seen:
                continue
            assert_branch_deletable(
                branch_name,
                excluded=excluded_set,
                candidate_names=candidate_names,
            )
            seen.add(branch_name)
            requested.append(branch_name)
        return requested[:max_deletions] if max_deletions > 0 else requested

    if approve_candidates:
        approved = [name for name, _ in classification.candidates]
        for branch_name in approved:
            assert_branch_deletable(
                branch_name,
                excluded=excluded_set,
                candidate_names=candidate_names,
            )
        return approved[:max_deletions] if max_deletions > 0 else approved

    return None


def apply_branch_pruning(
    approved_branches: list[str],
    classification: storefront_audit.BranchAuditResult,
    *,
    api_url: str,
    repo: str,
    token: str,
    request_fn: Callable[..., Any],
) -> list[str]:
    """Delete explicitly approved safe remote branches."""
    base = api_url.rstrip("/")
    excluded_set = set(classification.excluded)
    candidate_names = {name for name, _ in classification.candidates}
    deleted: list[str] = []

    for branch_name in approved_branches:
        assert_branch_deletable(
            branch_name,
            excluded=excluded_set,
            candidate_names=candidate_names,
        )
        encoded = urllib.parse.quote(branch_name, safe="/")
        request_fn(
            "DELETE",
            f"{base}/repos/{repo}/git/refs/heads/{encoded}",
            token=token,
        )
        deleted.append(branch_name)
    return deleted
