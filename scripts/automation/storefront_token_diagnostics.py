#!/usr/bin/env python3
"""Token-source resolution and diagnostic formatting for storefront_audit.py.

Kept in its own module to satisfy the repository file-size ratchet while
re-exporting the public helpers from ``scripts/automation/storefront_audit.py``.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

DEFAULT_TOKEN_ENV_ORDER: tuple[str, ...] = (
    "STOREFRONT_AUDIT_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
)


def resolve_token_with_source(
    token_env: str | None = None,
    *,
    allow_anonymous: bool = False,
    error_cls: type[Exception] = RuntimeError,
) -> tuple[str | None, str]:
    """Resolve a read-only GitHub API token and record its source."""
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise error_cls(
                f"Required environment variable {token_env} is not set or empty."
            )
        return token, token_env

    for env_name in DEFAULT_TOKEN_ENV_ORDER:
        token = os.environ.get(env_name, "").strip()
        if token:
            return token, env_name

    try:
        output = subprocess.check_output(
            ["gh", "auth", "token"],
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        token = output.decode("utf-8", errors="replace").strip()
        if token:
            return token, "gh_cli"
    except (OSError, subprocess.SubprocessError):
        pass

    if allow_anonymous:
        return None, "anonymous"

    raise error_cls(
        "No GitHub API token found. Set STOREFRONT_AUDIT_TOKEN, GH_TOKEN, or "
        "GITHUB_TOKEN (or pass --allow-anonymous for unauthenticated read-only checks)."
    )


def format_delete_branch_scope_error(token_source: str | None = None) -> str:
    """Format an explicit token-scope error when delete_branch_on_merge is None."""
    if token_source == "STOREFRONT_AUDIT_TOKEN":
        return (
            "token_scope(delete_branch_on_merge): STOREFRONT_AUDIT_TOKEN cannot read "
            "delete_branch_on_merge (got None); grant read-only repository administration scope"
        )
    source_desc = token_source or "unknown"
    return (
        f"token_scope(delete_branch_on_merge): active token ({source_desc}) cannot read "
        "delete_branch_on_merge (got None); configure STOREFRONT_AUDIT_TOKEN with "
        "read-only repository administration scope"
    )


def build_step_summary_markdown(
    *,
    repo: str,
    drift: Sequence[str],
    token_scope_errors: Sequence[str],
    token_source: str | None,
    branch_count: int,
    max_branches: int,
    open_bot_pr_count: int,
    max_open_bot_prs: int,
    branch_summary_path: Path | None = None,
) -> str:
    """Render GITHUB_STEP_SUMMARY Markdown separating token-scope errors from drift."""
    lines = [f"## Storefront Drift Audit ({repo})", ""]
    if token_source:
        lines.append(f"- Active token source: `{token_source}`")
        lines.append("")

    if token_scope_errors:
        lines.append(f"### Token Scope Errors ({len(token_scope_errors)})")
        lines.append("")
        for item in token_scope_errors:
            lines.append(f"- {item}")
        lines.append("")

    if drift:
        lines.append(f"### Configuration Drift ({len(drift)} finding(s))")
        lines.append("")
        for item in drift:
            lines.append(f"- {item}")
    elif not token_scope_errors:
        lines.append(
            f"Passed with **0** drift findings "
            f"(remote branches: {branch_count}/{max_branches}, "
            f"open bot PRs: {open_bot_pr_count}/{max_open_bot_prs})."
        )
    else:
        lines.append(
            f"Configuration drift: **0** finding(s), but **{len(token_scope_errors)}** "
            "token-scope error(s) prevented full verification."
        )
    lines.append("")
    if branch_summary_path is not None:
        lines.append(branch_summary_path.read_text(encoding="utf-8"))
    return "\n".join(lines) + "\n"


def format_audit_report(
    drift: Sequence[str],
    *,
    repo: str,
    branch_count: int,
    max_branches: int,
    open_bot_pr_count: int | None = None,
    max_open_bot_prs: int | None = None,
    token_source: str | None = None,
    token_scope_errors: Sequence[str] | None = None,
) -> str:
    """Format a human-readable storefront drift report."""
    scope_errs = list(token_scope_errors or ())
    if not drift and not scope_errs:
        extra = ""
        if open_bot_pr_count is not None and max_open_bot_prs is not None:
            extra = f", open bot PRs: {open_bot_pr_count}/{max_open_bot_prs}"
        return (
            f"Storefront audit passed for {repo}: 0 drift findings "
            f"(remote branches: {branch_count}/{max_branches}{extra})."
        )
    lines: list[str] = []
    if token_source:
        lines.append(f"Active token source: {token_source}")
    if scope_errs:
        lines.append(f"Storefront token-scope errors in {repo} ({len(scope_errs)}):")
        lines.extend(f"  - {item}" for item in scope_errs)
    if drift:
        lines.append(f"Storefront drift detected in {repo} ({len(drift)} finding(s)):")
        lines.extend(f"  - {item}" for item in drift)
    lines.append("")
    lines.append("Remediation runbook: docs/github-storefront-and-branch-hygiene.md")
    return "\n".join(lines)
