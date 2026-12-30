#!/usr/bin/env python3
"""Read-only GitHub storefront and remote branch hygiene drift audit.

Verifies public repository storefront metadata and health for
Ordinality-Labs/ordinality without ever mutating repository settings or
deleting remote branches (strictly GET/HEAD requests only):

- Curated preview-honest repository topics
- Agent-first, preview-honest repository description aligned with README.md
- Homepage URL reachability (empty/unset or HTTP 2xx)
- GitHub Discussions enabled (has_discussions=true)
- GitHub Pages enabled (has_pages=true) and README.md hosted walkthrough URL
  returns HTTP 200
- Automatic head branch deletion on merge (delete_branch_on_merge=true)
- Community profile health_percentage == 100 with CODE_OF_CONDUCT.md detected
- Latest deciding main-branch workflow conclusions for check.yml, codeql.yml,
  and repro.yml (runs superseded by a newer push are skipped, not treated as
  red)
- Remote branch count against a configurable threshold, with an optional
  read-only dry-run branch candidate report for manual maintainer sign-off
- Open automation bot pull request backlog count against a configurable threshold
- Active DNS MX records for contact email domains published in trust documents
  (SUPPORT.md, deploy/appliance/README.md, LICENSE-COMMERCIAL)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation import site_audit, storefront_workflow_runs
except ModuleNotFoundError:
    import site_audit  # type: ignore[no-redef]
    import storefront_workflow_runs  # type: ignore[no-redef]

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_HOMEPAGE_URL = "https://ordinality.dev/"
DEFAULT_WALKTHROUGH_URL = "https://ordinality-labs.github.io/ordinality/"
DEFAULT_DNS_DOH_URL = "https://dns.google/resolve"
DEFAULT_MAX_BRANCHES = 50
DEFAULT_MAX_OPEN_BOT_PRS = 25
DEFAULT_BOT_PR_AUTHOR = "google-labs-stitch[bot]"
MAX_PAGINATION_PAGES = 50
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_README_PATH = REPO_ROOT / "README.md"
DEFAULT_CONTACT_DOC_PATHS: tuple[Path, ...] = (
    REPO_ROOT / "SUPPORT.md",
    REPO_ROOT / "deploy" / "appliance" / "README.md",
    REPO_ROOT / "LICENSE-COMMERCIAL",
)

EXPECTED_CURATED_TOPICS: tuple[str, ...] = (
    "rust",
    "version-control",
    "post-quantum",
    "ml-dsa",
    "git-bridge",
    "cryptography",
    "local-first",
)

# Main-branch workflow run badge audit, kept in its own module (file-size ratchet);
# re-exported here so existing callers keep using storefront_audit.
REQUIRED_MAIN_WORKFLOWS = storefront_workflow_runs.REQUIRED_MAIN_WORKFLOWS
find_workflow_badge_drift = storefront_workflow_runs.find_workflow_badge_drift

STATIC_EXCLUDED_BRANCHES: frozenset[str] = frozenset(
    {"main", "stitch/pr-assets", "gh-pages"}
)
STALE_BRANCH_PREFIXES: tuple[str, ...] = (
    "SCRUM-",
    "m4-task-",
    "m4/",
    "m5-task-",
    "m8/",
    "stitch/",
    "devin/",
    "cursor/",
    "dependabot/",
)

# Preview honesty rules matching CONTRIBUTING.md and scripts/test_doc_honesty.py.
ALLOWED_FIPS_ALGORITHM_STD_RE = re.compile(
    r"\bFIPS\s+(?:180-4|186-5|197|198-1|202|203|204|205)\b",
    re.IGNORECASE,
)
FORBIDDEN_HONESTY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("FIPS validation claim", re.compile(r"\bfips\b", re.IGNORECASE)),
    ("CNSA 2.0 compliance claim", re.compile(r"\bcnsa\s*2\.0\b|\bcnsa\b", re.IGNORECASE)),
    (
        "cryptographic certification claim",
        re.compile(r"\b(?:cryptographic\s+)?certif(?:ied|ication)\b", re.IGNORECASE),
    ),
    ("hardware-backed key claim", re.compile(r"\bhardware[- ]backed\b", re.IGNORECASE)),
    (
        "frozen file format claim",
        re.compile(r"\bfrozen\s+(?:file\s+)?formats?\b", re.IGNORECASE),
    ),
)
FORBIDDEN_TOPIC_RE = re.compile(
    r"(?:^|-)(?:fips|fips-\d+|cnsa|cnsa-2|certified|certification|hardware-backed|frozen-format)(?:$|-)",
    re.IGNORECASE,
)
AGENT_DESCRIPTION_RE = re.compile(r"\bagents?\b", re.IGNORECASE)
GIT_WORKFLOW_DESCRIPTION_RE = re.compile(
    r"\b(?:git|version\s+control|proof|rollback)\b", re.IGNORECASE
)
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
README_WALKTHROUGH_URL_RE = re.compile(
    r"(?:Launch hosted walkthrough|Hosted docs and interactive walkthrough):\*\*[^\n]*?\[[^\]]+\]\((https?://[^)\s]+)\)",
    re.IGNORECASE,
)
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
CONTACT_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-/])"
    r"([A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}))"
    r"(?![A-Za-z0-9._%+-])"
)


class StorefrontAuditError(RuntimeError):
    """Raised when a read-only GitHub API request fails."""


@dataclass(frozen=True)
class BranchAuditResult:
    excluded: tuple[str, ...]
    candidates: tuple[tuple[str, str], ...]
    manual_review: tuple[tuple[str, str], ...]


def resolve_token(
    token_env: str | None = None,
    *,
    allow_anonymous: bool = False,
) -> str | None:
    """Resolve a read-only GitHub API token from environment or gh CLI."""
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise StorefrontAuditError(
                f"Required environment variable {token_env} is not set or empty."
            )
        return token

    for env_name in ("STOREFRONT_AUDIT_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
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

    if allow_anonymous:
        return None

    raise StorefrontAuditError(
        "No GitHub API token found. Set STOREFRONT_AUDIT_TOKEN, GH_TOKEN, or "
        "GITHUB_TOKEN (or pass --allow-anonymous for unauthenticated read-only checks)."
    )


def github_api_get_json(
    url: str,
    *,
    token: str | None,
    timeout: int = 30,
) -> tuple[Any, dict[str, str]]:
    """Perform a strictly read-only GET request against the GitHub REST API."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ordinality-storefront-audit",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            return json.loads(body), resp_headers
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)
        raise StorefrontAuditError(
            f"GitHub API GET {url} failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise StorefrontAuditError(
            f"GitHub API GET {url} network error: {exc.reason}"
        ) from exc


def _extract_next_link(headers: dict[str, str]) -> str | None:
    link_header = headers.get("link", "")
    match = NEXT_LINK_RE.search(link_header)
    return match.group(1) if match else None


def github_api_get_paginated(
    url: str,
    *,
    token: str | None,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> list[Any]:
    """Fetch a paginated GitHub REST API list endpoint using GET only."""
    items: list[Any] = []
    next_url: str | None = url
    pages = 0
    while next_url and pages < max_pages:
        data, headers = github_api_get_json(next_url, token=token)
        if not isinstance(data, list):
            raise StorefrontAuditError(
                f"Expected list response from {next_url}, got {type(data).__name__}"
            )
        items.extend(data)
        pages += 1
        next_url = _extract_next_link(headers)
    return items


def _probe_http_url(
    url: str,
    *,
    timeout: int = 15,
    require_exact_200: bool = False,
    invalid_label: str = "homepage URL",
) -> tuple[bool, str]:
    """Verify a URL returns HTTP 2xx (or exact HTTP 200) via HEAD (GET fallback)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False, f"invalid {invalid_label} scheme or host: {url!r}"

    headers = {"User-Agent": "ordinality-storefront-audit"}
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(url, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", 200)
                if require_exact_200:
                    if status == 200:
                        return True, f"HTTP {status}"
                    return False, f"HTTP {status}"
                if 200 <= status < 300:
                    return True, f"HTTP {status}"
                return False, f"HTTP {status}"
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (405, 501):
                continue
            return False, f"HTTP {exc.code}"
        except urllib.error.URLError as exc:
            return False, f"network error: {exc.reason}"
    return False, "request failed"


def check_homepage_url(url: str, *, timeout: int = 15) -> tuple[bool, str]:
    """Verify a non-empty homepage URL returns HTTP 2xx via HEAD (GET fallback)."""
    return _probe_http_url(
        url,
        timeout=timeout,
        require_exact_200=False,
        invalid_label="homepage URL",
    )


def check_walkthrough_url(url: str, *, timeout: int = 15) -> tuple[bool, str]:
    """Verify the hosted walkthrough URL returns HTTP 200 via HEAD (GET fallback)."""
    return _probe_http_url(
        url,
        timeout=timeout,
        require_exact_200=True,
        invalid_label="walkthrough URL",
    )


def extract_readme_walkthrough_url(readme_path: Path = DEFAULT_README_PATH) -> str | None:
    """Extract the hosted walkthrough URL from README.md."""
    if not readme_path.is_file():
        return None
    text = readme_path.read_text(encoding="utf-8")
    match = README_WALKTHROUGH_URL_RE.search(text)
    return match.group(1).strip() if match else None


def has_offline_walkthrough_fallback(readme_path: Path = DEFAULT_README_PATH) -> bool:
    """Return True when README.md references the offline prototype fallback."""
    text = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
    return "docs/prototypes/index.html" in text


def extract_contact_email_domains(
    doc_paths: Sequence[Path] = DEFAULT_CONTACT_DOC_PATHS,
) -> dict[str, tuple[str, ...]]:
    """Extract contact email domains outside fenced code blocks from trust documents."""
    sources_by_domain: dict[str, list[str]] = {}
    for path in doc_paths:
        if not path.is_file():
            continue
        try:
            label = path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
        except ValueError:
            label = path.name
        fence_char: str | None = None
        fence_len = 0
        for line in path.read_text(encoding="utf-8").splitlines():
            fence_match = FENCE_RE.match(line)
            if fence_match:
                marker = fence_match.group(1)
                if fence_char is None:
                    fence_char, fence_len = marker[0], len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len and not line[fence_match.end():].strip():
                    fence_char, fence_len = None, 0
                continue
            if fence_char is not None:
                continue
            for match in CONTACT_EMAIL_RE.finditer(line):
                domain = match.group(2).rstrip(".").lower()
                sources = sources_by_domain.setdefault(domain, [])
                if label not in sources:
                    sources.append(label)
    return {domain: tuple(sources_by_domain[domain]) for domain in sorted(sources_by_domain)}


def check_domain_mx_records(
    domain: str,
    *,
    timeout: int = 15,
    doh_url: str = DEFAULT_DNS_DOH_URL,
) -> tuple[bool, str]:
    """Verify a contact email domain has active DNS MX records via read-only DoH GET."""
    normalized = domain.strip().rstrip(".").lower()
    if not normalized or "." not in normalized:
        return False, f"invalid domain: {domain!r}"
    query = urllib.parse.urlencode({"name": normalized, "type": "MX"})
    request = urllib.request.Request(
        f"{doh_url}?{query}",
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "ordinality-storefront-audit",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return False, f"DNS-over-HTTPS HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return False, f"DNS-over-HTTPS network error: {exc.reason}"
    except (TimeoutError, json.JSONDecodeError, ValueError) as exc:
        return False, f"DNS-over-HTTPS response error: {exc}"

    status = payload.get("Status") if isinstance(payload, dict) else None
    if status == 3:
        return False, "DNS NXDOMAIN (no MX records)"
    if status != 0:
        return False, f"DNS query returned status {status!r}"

    answers = payload.get("Answer") if isinstance(payload, dict) else None
    mx_targets: list[str] = []
    if isinstance(answers, list):
        for record in answers:
            if not isinstance(record, dict) or record.get("type") != 15:
                continue
            data = str(record.get("data", "")).strip()
            # RFC 7505 null MX ("0 .") explicitly signals the domain accepts no mail.
            if data and data != "0 .":
                mx_targets.append(data)
    if not mx_targets:
        return False, "no active MX records"
    return True, f"{len(mx_targets)} MX record(s)"


def find_contact_email_mx_drift(
    *,
    doc_paths: Sequence[Path] = DEFAULT_CONTACT_DOC_PATHS,
    mx_checker: Callable[[str], tuple[bool, str]] | None = None,
) -> list[str]:
    """Audit live DNS MX records for contact email domains published in trust documents."""
    resolved_checker = mx_checker or check_domain_mx_records
    domains = extract_contact_email_domains(doc_paths)
    if not domains:
        return ["contact_email_mx: no contact email domains found in trust documents"]
    drift: list[str] = []
    for domain, sources in domains.items():
        ok, detail = resolved_checker(domain)
        if not ok:
            drift.append(
                f"contact_email_mx({domain}): missing active MX records ({detail}) "
                f"[referenced in {', '.join(sources)}]"
            )
    return drift


def find_topic_drift(topics: Any) -> list[str]:
    """Verify repository topics are non-empty, curated, and preview-honest."""
    drift: list[str] = []
    if not isinstance(topics, list) or not topics:
        return ["topics: repository has no topics configured"]

    normalized = [str(t).strip().lower() for t in topics if str(t).strip()]
    topic_set = set(normalized)

    missing = [t for t in EXPECTED_CURATED_TOPICS if t not in topic_set]
    if missing:
        drift.append(
            f"topics: missing curated preview-honest topics: {', '.join(missing)}"
        )

    for topic in sorted(topic_set):
        if FORBIDDEN_TOPIC_RE.search(topic):
            drift.append(
                f"topics: preview-honesty violation in topic {topic!r}"
            )

    return drift


def find_description_drift(description: Any) -> list[str]:
    """Verify repository description is agent-first and preview-honest."""
    if not isinstance(description, str) or not description.strip():
        return ["description: repository description is empty"]

    text = description.strip()
    drift: list[str] = []

    if not AGENT_DESCRIPTION_RE.search(text):
        drift.append(
            "description: must reflect agent-first positioning aligned with README.md "
            f"(got {text!r})"
        )

    if not GIT_WORKFLOW_DESCRIPTION_RE.search(text):
        drift.append(
            "description: must mention Git, version control, proof, or rollback "
            f"(got {text!r})"
        )

    cleaned = ALLOWED_FIPS_ALGORITHM_STD_RE.sub("", text)
    for label, pattern in FORBIDDEN_HONESTY_PATTERNS:
        if pattern.search(cleaned):
            drift.append(
                f"description: preview-honesty violation ({label}) in {text!r}"
            )

    return drift


def find_repo_settings_drift(
    repo_data: dict[str, Any],
    *,
    expected_homepage: str | None = DEFAULT_HOMEPAGE_URL,
    homepage_checker: Callable[[str], tuple[bool, str]] | None = None,
    walkthrough_url: str | None = None,
    walkthrough_checker: Callable[[str], tuple[bool, str]] | None = None,
    readme_path: Path = DEFAULT_README_PATH,
) -> list[str]:
    """Audit repository metadata: topics, description, homepage, Pages, walkthrough, Discussions, auto-delete."""
    resolved_homepage_checker = homepage_checker or check_homepage_url
    resolved_walkthrough_checker = walkthrough_checker or check_walkthrough_url

    drift: list[str] = []
    drift.extend(find_topic_drift(repo_data.get("topics")))
    drift.extend(find_description_drift(repo_data.get("description")))

    raw_homepage = repo_data.get("homepage")
    homepage = raw_homepage.strip() if isinstance(raw_homepage, str) else ""
    if expected_homepage:
        if not homepage:
            drift.append(f"homepage: expected {expected_homepage!r}, got empty")
        elif homepage.rstrip("/") != expected_homepage.strip().rstrip("/"):
            drift.append(f"homepage: expected {expected_homepage!r}, got {homepage!r}")
    if homepage:
        ok, detail = resolved_homepage_checker(homepage)
        if not ok:
            drift.append(f"homepage: {homepage!r} is unreachable ({detail})")

    has_pages = repo_data.get("has_pages")
    if has_pages is not True:
        drift.append(f"has_pages: expected True, got {has_pages!r}")

    if walkthrough_url is None:
        resolved_walkthrough_url = extract_readme_walkthrough_url(readme_path)
        if not resolved_walkthrough_url and has_offline_walkthrough_fallback(readme_path):
            resolved_walkthrough_url = DEFAULT_WALKTHROUGH_URL
    else:
        resolved_walkthrough_url = walkthrough_url.strip()

    if not resolved_walkthrough_url:
        drift.append(f"walkthrough_url: hosted walkthrough URL not found in {readme_path.name}")
    else:
        ok, detail = resolved_walkthrough_checker(resolved_walkthrough_url)
        if not ok:
            drift.append(f"walkthrough_url: {resolved_walkthrough_url!r} is unreachable ({detail})")

    has_discussions = repo_data.get("has_discussions")
    if has_discussions is not True:
        drift.append(f"has_discussions: expected True, got {has_discussions!r}")

    delete_on_merge = repo_data.get("delete_branch_on_merge")
    if delete_on_merge is not True:
        hint = (
            " (disabled or not visible to current token scope)"
            if delete_on_merge is None
            else ""
        )
        drift.append(f"delete_branch_on_merge: expected True, got {delete_on_merge!r}{hint}")

    return drift


def find_community_health_drift(profile_data: dict[str, Any]) -> list[str]:
    """Audit GitHub community profile health percentage, CODE_OF_CONDUCT.md, and issue_template."""
    drift: list[str] = []
    health = profile_data.get("health_percentage")
    if health != 100:
        drift.append(f"community_profile: health_percentage expected 100, got {health!r}")

    files = profile_data.get("files")
    coc = files.get("code_of_conduct") if isinstance(files, dict) else None
    if not coc:
        drift.append("community_profile: CODE_OF_CONDUCT.md not detected (code_of_conduct is null)")

    if isinstance(files, dict) and "issue_template" in files and not files.get("issue_template"):
        drift.append(
            "community_profile: Markdown issue template not detected (issue_template is null)"
        )

    return drift


def find_branch_count_drift(
    branches: list[dict[str, Any]],
    *,
    max_branches: int = DEFAULT_MAX_BRANCHES,
) -> list[str]:
    """Check remote branch count against the configured alert threshold."""
    count = len(branches)
    if count > max_branches:
        return [
            f"branches: {count} remote branches exceeds threshold of {max_branches}"
        ]
    return []


def count_open_bot_prs(
    open_prs: list[dict[str, Any]],
    *,
    bot_author: str = DEFAULT_BOT_PR_AUTHOR,
) -> int:
    """Count open pull requests authored by the configured automation bot."""
    target = bot_author.strip().lower()
    if not target:
        return 0
    count = 0
    for pr in open_prs:
        if not isinstance(pr, dict):
            continue
        login = ((pr.get("user") or {}).get("login") or "").strip().lower()
        if login == target:
            count += 1
    return count


def find_bot_pr_backlog_drift(
    open_prs: list[dict[str, Any]],
    *,
    max_open_bot_prs: int = DEFAULT_MAX_OPEN_BOT_PRS,
    bot_author: str = DEFAULT_BOT_PR_AUTHOR,
) -> list[str]:
    """Check open bot pull request backlog count against the configured threshold."""
    count = count_open_bot_prs(open_prs, bot_author=bot_author)
    if count > max_open_bot_prs:
        return [
            f"bot_prs: {count} open {bot_author} pull requests exceeds threshold of {max_open_bot_prs}"
        ]
    return []


def classify_remote_branches(
    branches: list[dict[str, Any]],
    *,
    open_pr_refs: set[str],
    merged_pr_refs: set[str],
    closed_pr_refs: set[str],
) -> BranchAuditResult:
    """Classify remote branches into excluded, prune candidates, and manual review.

    Strictly mirrors the mandatory exclusion rules in
    docs/github-storefront-and-branch-hygiene.md. Never deletes anything.
    """
    excluded: list[str] = []
    candidates: list[tuple[str, str]] = []
    manual_review: list[tuple[str, str]] = []

    for branch in branches:
        name = str(branch.get("name", "")).strip()
        if not name:
            continue
        protected = bool(branch.get("protected"))
        if (
            name in STATIC_EXCLUDED_BRANCHES
            or protected
            or name in open_pr_refs
            or name.startswith("entire/")
        ):
            excluded.append(name)
            continue

        if name in merged_pr_refs:
            candidates.append((name, "merged-pr"))
        elif name in closed_pr_refs and name.startswith(STALE_BRANCH_PREFIXES):
            candidates.append((name, "closed-pr-stale-prefix"))
        elif name.startswith(STALE_BRANCH_PREFIXES):
            manual_review.append((name, "unmerged-stale-prefix-needs-review"))
        else:
            manual_review.append((name, "unmerged-other-needs-review"))

    return BranchAuditResult(
        excluded=tuple(sorted(excluded)),
        candidates=tuple(sorted(candidates)),
        manual_review=tuple(sorted(manual_review)),
    )


def write_branch_report(
    report_dir: Path,
    *,
    repo: str,
    total_branches: int,
    max_branches: int,
    result: BranchAuditResult,
) -> Path:
    """Write read-only dry-run branch candidate artifacts for manual sign-off."""
    report_dir.mkdir(parents=True, exist_ok=True)

    (report_dir / "excluded.txt").write_text(
        "\n".join(result.excluded) + ("\n" if result.excluded else ""),
        encoding="utf-8",
    )
    (report_dir / "candidates.txt").write_text(
        "\n".join(f"{name}\t{reason}" for name, reason in result.candidates)
        + ("\n" if result.candidates else ""),
        encoding="utf-8",
    )
    (report_dir / "manual-review.txt").write_text(
        "\n".join(f"{name}\t{reason}" for name, reason in result.manual_review)
        + ("\n" if result.manual_review else ""),
        encoding="utf-8",
    )

    summary_lines = [
        f"# Dry-Run Remote Branch Hygiene Summary ({repo})",
        "",
        "> **Read-only audit:** No remote branches were deleted by this job.",
        "> Follow `docs/github-storefront-and-branch-hygiene.md` for manual",
        "> maintainer review and sign-off before deleting any remote ref.",
        "",
        f"- Total remote branches: **{total_branches}** (threshold: {max_branches})",
        f"- Excluded (protected / `main` / open PR / infra): **{len(result.excluded)}**",
        f"- Prune candidates (merged PR or closed-PR stale prefix): **{len(result.candidates)}**",
        f"- Manual review required (unmerged): **{len(result.manual_review)}**",
        "",
    ]
    if result.candidates:
        summary_lines.append("## Sample prune candidates (up to 25)")
        summary_lines.append("")
        for name, reason in result.candidates[:25]:
            summary_lines.append(f"- `{name}` ({reason})")
        if len(result.candidates) > 25:
            summary_lines.append(f"- ... and {len(result.candidates) - 25} more in `candidates.txt`")
        summary_lines.append("")

    summary_path = report_dir / "summary.md"
    summary_path.write_text("\n".join(summary_lines), encoding="utf-8")
    return summary_path


def format_audit_report(
    drift: list[str],
    *,
    repo: str,
    branch_count: int,
    max_branches: int,
    open_bot_pr_count: int | None = None,
    max_open_bot_prs: int | None = None,
) -> str:
    """Format a human-readable storefront drift report."""
    if not drift:
        extra = ""
        if open_bot_pr_count is not None and max_open_bot_prs is not None:
            extra = f", open bot PRs: {open_bot_pr_count}/{max_open_bot_prs}"
        return (
            f"Storefront audit passed for {repo}: 0 drift findings "
            f"(remote branches: {branch_count}/{max_branches}{extra})."
        )
    lines = [
        f"Storefront drift detected in {repo} ({len(drift)} finding(s)):",
    ]
    for item in drift:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append(
        "Remediation runbook: docs/github-storefront-and-branch-hygiene.md"
    )
    return "\n".join(lines)


def _fetch_pr_ref_sets(
    api_url: str,
    repo: str,
    *,
    token: str | None,
    open_prs: list[dict[str, Any]] | None = None,
) -> tuple[set[str], set[str], set[str]]:
    base = api_url.rstrip("/")
    if open_prs is None:
        open_prs = github_api_get_paginated(
            f"{base}/repos/{repo}/pulls?state=open&per_page=100",
            token=token,
        )
    closed_prs = github_api_get_paginated(
        f"{base}/repos/{repo}/pulls?state=closed&per_page=100",
        token=token,
    )

    open_refs: set[str] = set()
    for pr in open_prs:
        if not isinstance(pr, dict):
            continue
        head_ref = (pr.get("head") or {}).get("ref")
        base_ref = (pr.get("base") or {}).get("ref")
        if isinstance(head_ref, str) and head_ref:
            open_refs.add(head_ref)
        if isinstance(base_ref, str) and base_ref:
            open_refs.add(base_ref)

    merged_refs: set[str] = set()
    closed_only_refs: set[str] = set()
    for pr in closed_prs:
        if not isinstance(pr, dict):
            continue
        head_ref = (pr.get("head") or {}).get("ref")
        if not isinstance(head_ref, str) or not head_ref:
            continue
        if pr.get("merged_at"):
            merged_refs.add(head_ref)
        else:
            closed_only_refs.add(head_ref)

    return open_refs, merged_refs, closed_only_refs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only audit of GitHub storefront metadata, community health, "
            "main-branch workflow badges, and remote branch count."
        )
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token-env",
        default=None,
        help="Read the GitHub token strictly from this environment variable.",
    )
    parser.add_argument(
        "--allow-anonymous",
        action="store_true",
        help="Allow unauthenticated GET requests when no token is configured.",
    )
    parser.add_argument(
        "--max-branches",
        type=int,
        default=DEFAULT_MAX_BRANCHES,
        help=f"Maximum allowed remote branches before flagging drift (default: {DEFAULT_MAX_BRANCHES}).",
    )
    parser.add_argument(
        "--max-open-bot-prs",
        type=int,
        default=DEFAULT_MAX_OPEN_BOT_PRS,
        help=(
            "Maximum allowed open bot pull requests before flagging drift "
            f"(default: {DEFAULT_MAX_OPEN_BOT_PRS})."
        ),
    )
    parser.add_argument(
        "--bot-pr-author",
        default=DEFAULT_BOT_PR_AUTHOR,
        help=f"Bot author login to audit for open PR backlog (default: {DEFAULT_BOT_PR_AUTHOR}).",
    )
    parser.add_argument(
        "--branch-report-dir",
        type=Path,
        default=None,
        help=(
            "Directory to write read-only dry-run branch candidate files when "
            "remote branches exceed --max-branches."
        ),
    )
    parser.add_argument(
        "--always-write-branch-report",
        action="store_true",
        help="Always write the dry-run branch report when --branch-report-dir is set.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Optional Markdown file (e.g. $GITHUB_STEP_SUMMARY) to append audit summary to.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional JSON file path to write structured audit findings for downstream alerting.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    base = args.api_url.rstrip("/")

    try:
        token = resolve_token(args.token_env, allow_anonymous=args.allow_anonymous)
        repo_data, _ = github_api_get_json(f"{base}/repos/{args.repo}", token=token)
        profile_data, _ = github_api_get_json(
            f"{base}/repos/{args.repo}/community/profile", token=token
        )
        workflow_runs: dict[str, list[dict[str, Any]]] = {}
        for wf in REQUIRED_MAIN_WORKFLOWS:
            wf_data, _ = github_api_get_json(
                f"{base}/repos/{args.repo}/{storefront_workflow_runs.main_workflow_runs_path(wf)}",
                token=token,
            )
            runs = wf_data.get("workflow_runs") if isinstance(wf_data, dict) else []
            workflow_runs[wf] = runs if isinstance(runs, list) else []

        branches = github_api_get_paginated(
            f"{base}/repos/{args.repo}/branches?per_page=100",
            token=token,
        )
        open_prs = github_api_get_paginated(
            f"{base}/repos/{args.repo}/pulls?state=open&per_page=100",
            token=token,
        )
    except StorefrontAuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    open_bot_pr_count = count_open_bot_prs(open_prs, bot_author=args.bot_pr_author)

    drift: list[str] = []
    drift.extend(find_repo_settings_drift(repo_data))
    drift.extend(find_community_health_drift(profile_data))
    drift.extend(find_workflow_badge_drift(workflow_runs))
    drift.extend(find_branch_count_drift(branches, max_branches=args.max_branches))
    drift.extend(
        find_bot_pr_backlog_drift(
            open_prs,
            max_open_bot_prs=args.max_open_bot_prs,
            bot_author=args.bot_pr_author,
        )
    )
    drift.extend(find_contact_email_mx_drift())
    drift.extend(site_audit.find_site_drift(check_live=True))

    branch_summary_path: Path | None = None
    if args.branch_report_dir is not None and (
        args.always_write_branch_report or len(branches) > args.max_branches
    ):
        try:
            open_refs, merged_refs, closed_refs = _fetch_pr_ref_sets(
                base, args.repo, token=token, open_prs=open_prs
            )
            classification = classify_remote_branches(
                branches,
                open_pr_refs=open_refs,
                merged_pr_refs=merged_refs,
                closed_pr_refs=closed_refs,
            )
            branch_summary_path = write_branch_report(
                args.branch_report_dir,
                repo=args.repo,
                total_branches=len(branches),
                max_branches=args.max_branches,
                result=classification,
            )
        except StorefrontAuditError as exc:
            print(f"ERROR: failed to build dry-run branch report: {exc}", file=sys.stderr)
            return 1

    report = format_audit_report(
        drift,
        repo=args.repo,
        branch_count=len(branches),
        max_branches=args.max_branches,
        open_bot_pr_count=open_bot_pr_count,
        max_open_bot_prs=args.max_open_bot_prs,
    )

    if args.step_summary is not None:
        summary_md = [f"## Storefront Drift Audit ({args.repo})", ""]
        if drift:
            summary_md.append(f"Found **{len(drift)}** drift finding(s):")
            summary_md.append("")
            for item in drift:
                summary_md.append(f"- {item}")
        else:
            summary_md.append(
                f"Passed with **0** drift findings "
                f"(remote branches: {len(branches)}/{args.max_branches}, "
                f"open bot PRs: {open_bot_pr_count}/{args.max_open_bot_prs})."
            )
        summary_md.append("")
        if branch_summary_path is not None:
            summary_md.append(branch_summary_path.read_text(encoding="utf-8"))
        with args.step_summary.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(summary_md) + "\n")

    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "repo": args.repo,
            "passed": not drift,
            "drift": drift,
            "branch_count": len(branches),
            "max_branches": args.max_branches,
            "open_bot_pr_count": open_bot_pr_count,
            "max_open_bot_prs": args.max_open_bot_prs,
        }
        args.json_report.write_text(
            json.dumps(payload, indent=2) + "\n",
            encoding="utf-8",
        )

    if drift:
        print(report, file=sys.stderr)
        return 1

    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
