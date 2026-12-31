"""Homepage-only sync, bot PR triage, and safe branch pruning helpers for storefront_sync.py."""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from scripts.automation import storefront_audit
    from scripts.automation.github_token import resolve_github_token
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]
    from github_token import resolve_github_token  # type: ignore[no-redef]

DEFAULT_BOT_AUTHOR = storefront_audit.DEFAULT_BOT_PR_AUTHOR
DEFAULT_STALE_DAYS = 7
DEFAULT_PAGES_WORKFLOW = "pages.yml"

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


@dataclass(frozen=True)
class HomepageSyncPlan:
    desired_homepage: str
    desired_homepage_live_before: bool
    desired_homepage_detail: str
    current_homepage: str
    homepage_live_before: bool
    current_homepage_detail: str
    repo_patch: dict[str, Any]


def plan_homepage_sync(
    repo_data: dict[str, Any],
    *,
    desired_homepage: str = storefront_audit.DEFAULT_HOMEPAGE_URL,
    homepage_checker: Callable[[str], tuple[bool, str]] | None = None,
) -> HomepageSyncPlan:
    """Compute a targeted, idempotent plan for reconciling only the repository homepage URL."""
    resolved_checker = homepage_checker or storefront_audit.check_homepage_url

    raw_homepage = repo_data.get("homepage")
    current_homepage = raw_homepage.strip() if isinstance(raw_homepage, str) else ""
    if current_homepage:
        homepage_live, current_detail = resolved_checker(current_homepage)
    else:
        homepage_live, current_detail = False, "empty"

    norm_desired = desired_homepage.strip()
    if not norm_desired:
        desired_live, desired_detail = False, "empty"
    elif current_homepage and current_homepage.rstrip("/") == norm_desired.rstrip("/"):
        desired_live, desired_detail = homepage_live, current_detail
    else:
        desired_live, desired_detail = resolved_checker(norm_desired)

    repo_patch: dict[str, Any] = {}
    if current_homepage.rstrip("/") != norm_desired.rstrip("/"):
        if desired_live:
            repo_patch["homepage"] = norm_desired
        elif current_homepage and not homepage_live:
            repo_patch["homepage"] = ""

    return HomepageSyncPlan(
        desired_homepage=norm_desired,
        desired_homepage_live_before=desired_live,
        desired_homepage_detail=desired_detail,
        current_homepage=current_homepage,
        homepage_live_before=homepage_live,
        current_homepage_detail=current_detail,
        repo_patch=repo_patch,
    )


def apply_homepage_sync(
    plan: HomepageSyncPlan,
    *,
    api_url: str,
    repo: str,
    token: str,
    request_fn: Callable[..., Any],
) -> dict[str, Any]:
    """Apply a planned homepage-only PATCH to /repos/{repo} without touching other settings."""
    base = api_url.rstrip("/")
    actions: list[str] = []
    warnings: list[str] = []

    if plan.repo_patch:
        request_fn("PATCH", f"{base}/repos/{repo}", token=token, payload=dict(plan.repo_patch))
        patched_value = plan.repo_patch.get("homepage", "")
        if patched_value:
            actions.append(f"Patched repository homepage to {patched_value!r}")
        else:
            actions.append("Cleared unreachable repository homepage to ''")
    elif plan.desired_homepage_live_before:
        actions.append(f"Repository homepage already set to {plan.desired_homepage!r}")

    if not plan.desired_homepage_live_before:
        warnings.append(
            f"Homepage URL {plan.desired_homepage!r} did not return HTTP 2xx "
            f"({plan.desired_homepage_detail}); refused to set homepage to unreachable URL."
        )

    return {
        "actions": actions,
        "warnings": warnings,
        "homepage_live": plan.desired_homepage_live_before,
    }


def format_sync_plan_markdown(
    *,
    repo: str,
    mode: str,
    settings_plan: Any,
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


def format_homepage_sync_markdown(
    *,
    repo: str,
    mode: str,
    plan: HomepageSyncPlan,
    apply_summary: dict[str, Any] | None = None,
) -> str:
    """Format a Markdown summary for --homepage-only storefront sync runs."""
    lines = [
        f"## Storefront Sync ({repo}) — `{mode}` (`--homepage-only`)",
        "",
        "### Repository homepage",
        "",
        f"- Current homepage: `{plan.current_homepage or '(empty)'}` "
        f"(live: `{plan.homepage_live_before}`, detail: `{plan.current_homepage_detail}`)",
        f"- Homepage target: `{plan.desired_homepage}` "
        f"(live: `{plan.desired_homepage_live_before}`, detail: `{plan.desired_homepage_detail}`)",
    ]
    if plan.repo_patch:
        target_val = plan.repo_patch.get("homepage", "")
        lines.append(f"- Repository PATCH fields: `homepage` -> `{target_val or '(empty)'}`")
    else:
        lines.append("- Repository PATCH fields: already in sync")
    lines.append("")

    if apply_summary:
        lines.extend(["### Execution results", ""])
        for action in apply_summary.get("actions", []):
            lines.append(f"- {action}")
        for warning in apply_summary.get("warnings", []):
            lines.append(f"- WARNING: {warning}")
        lines.append("")

    return "\n".join(lines)


def validate_homepage_only_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Reject flags incompatible with --homepage-only."""
    if not getattr(args, "homepage_only", False):
        return
    incompatible = [
        flag
        for flag, enabled in (
            ("--skip-settings", getattr(args, "skip_settings", False)),
            ("--prune-branches", getattr(args, "prune_branches", False)),
            ("--close-stale-bot-prs", getattr(args, "close_stale_bot_prs", False)),
        )
        if enabled
    ]
    if incompatible:
        parser.error(f"--homepage-only cannot be combined with {', '.join(incompatible)}")


def run_homepage_only_sync(
    *,
    repo: str,
    api_url: str,
    mode: str,
    token: str | None,
    desired_homepage: str = storefront_audit.DEFAULT_HOMEPAGE_URL,
    request_fn: Callable[..., Any],
    get_json_fn: Callable[..., tuple[Any, dict[str, str]]] | None = None,
    homepage_checker: Callable[[str], tuple[bool, str]] | None = None,
) -> tuple[str, int]:
    """Execute --homepage-only mode using only GET /repos/{repo} (and PATCH in --apply mode)."""
    base = api_url.rstrip("/")
    resolved_get_json = get_json_fn or storefront_audit.github_api_get_json
    repo_data, _ = resolved_get_json(f"{base}/repos/{repo}", token=token)
    plan = plan_homepage_sync(
        repo_data,
        desired_homepage=desired_homepage,
        homepage_checker=homepage_checker,
    )

    apply_summary: dict[str, Any] | None = None
    exit_code = 0
    if mode == "apply":
        assert token is not None
        apply_summary = apply_homepage_sync(
            plan,
            api_url=base,
            repo=repo,
            token=token,
            request_fn=request_fn,
        )
        if apply_summary["warnings"]:
            exit_code = 1

    summary_md = format_homepage_sync_markdown(
        repo=repo,
        mode=mode,
        plan=plan,
        apply_summary=apply_summary,
    )
    return summary_md, exit_code


def verify_live_homepage(
    api_url: str,
    repo: str,
    *,
    token: str | None,
    desired_homepage: str = storefront_audit.DEFAULT_HOMEPAGE_URL,
    get_json_fn: Callable[..., tuple[Any, dict[str, str]]] | None = None,
    homepage_checker: Callable[[str], tuple[bool, str]] | None = None,
) -> tuple[bool, str]:
    """Verify live repository homepage matches desired_homepage and returns HTTP 2xx."""
    base = api_url.rstrip("/")
    resolved_get_json = get_json_fn or storefront_audit.github_api_get_json
    resolved_checker = homepage_checker or storefront_audit.check_homepage_url
    repo_data, _ = resolved_get_json(f"{base}/repos/{repo}", token=token)
    raw_homepage = repo_data.get("homepage") if isinstance(repo_data, dict) else None
    current_homepage = raw_homepage.strip() if isinstance(raw_homepage, str) else ""
    norm_desired = desired_homepage.strip()

    if not current_homepage:
        return False, f"homepage: expected {norm_desired!r}, got empty"
    if current_homepage.rstrip("/") != norm_desired.rstrip("/"):
        return False, f"homepage: expected {norm_desired!r}, got {current_homepage!r}"
    ok, detail = resolved_checker(current_homepage)
    if not ok:
        return False, f"homepage: {current_homepage!r} is unreachable ({detail})"
    return True, f"homepage: verified {current_homepage!r} ({detail})"


def _main_verify_homepage(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify live repository homepage matches expected URL and returns HTTP 2xx.")
    parser.add_argument("--verify-homepage", action="store_true", required=True)
    parser.add_argument("--repo", default=storefront_audit.DEFAULT_REPO)
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", storefront_audit.DEFAULT_API_URL))
    parser.add_argument("--token-env", default=None)
    parser.add_argument("--homepage-url", default=storefront_audit.DEFAULT_HOMEPAGE_URL)
    parser.add_argument("--step-summary", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        token = resolve_github_token(
            args.token_env,
            fallback_envs=("STOREFRONT_SYNC_TOKEN", "STOREFRONT_AUDIT_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
            allow_anonymous=False,
            error_cls=StorefrontSyncError,
        )
        ok, message = verify_live_homepage(
            args.api_url,
            args.repo,
            token=token,
            desired_homepage=args.homepage_url,
        )
    except (StorefrontSyncError, storefront_audit.StorefrontAuditError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    summary_line = f"### Homepage verification ({args.repo})\n\n- {message}\n"
    if args.step_summary is not None:
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write(summary_line)
    if not ok:
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main_verify_homepage())
