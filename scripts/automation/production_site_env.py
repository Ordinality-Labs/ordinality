#!/usr/bin/env python3
"""Verify or synchronize the GitHub `production-site` Environment policy.

Provides a strictly read-only `--verify` mode (GET requests only) and an
idempotent `--sync-policy` mode for the `production-site` GitHub Environment
used by `.github/workflows/site-deploy.yml`:

- Verifies the `production-site` GitHub Environment exists.
- Verifies `deployment_branch_policy` uses custom branch policies restricted
  exclusively to branch `main` (`protected_branches: false`,
  `custom_branch_policies: true`, and a single `branch` policy named `main`).
- Verifies required Cloudflare secret names (`CLOUDFLARE_API_TOKEN`,
  `CLOUDFLARE_ACCOUNT_ID`) are present in the environment via metadata listing
  (`GET /repos/{owner}/{repo}/environments/{env}/secrets`).

Never reads, logs, prints, or stores secret values.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation.github_api import (
        extract_next_link,
        github_api_request,
        github_api_request_with_headers,
    )
    from scripts.automation.github_token import resolve_github_token
except ModuleNotFoundError:
    from github_api import (  # type: ignore[no-redef]
        extract_next_link,
        github_api_request,
        github_api_request_with_headers,
    )
    from github_token import resolve_github_token  # type: ignore[no-redef]

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_ENVIRONMENT = "production-site"
DEFAULT_BRANCH = "main"
DEFAULT_API_URL = "https://api.github.com"
MAX_PAGINATION_PAGES = 20
USER_AGENT = "ordinality-production-site-env"

REQUIRED_SECRET_NAMES: tuple[str, ...] = (
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
)


class ProductionSiteEnvError(RuntimeError):
    """Raised when the GitHub Environments API request fails."""


class ProductionSiteEnvPermissionError(ProductionSiteEnvError):
    """Raised when the GitHub token lacks scope to query or update the environment."""


class ProductionSiteEnvNotFoundError(ProductionSiteEnvError):
    """Raised when the requested GitHub Environment does not exist (HTTP 404)."""


@dataclass(frozen=True)
class EnvironmentAuditResult:
    repo: str
    environment: str
    exists: bool | None
    drift: tuple[str, ...]
    permission_warnings: tuple[str, ...]
    checked_branch_policy: bool
    checked_secrets: bool


def _env_base_url(api_url: str, repo: str, environment: str) -> str:
    encoded_env = urllib.parse.quote(environment, safe="")
    return f"{api_url.rstrip('/')}/repos/{repo}/environments/{encoded_env}"


def _build_http_error_factory(
    *,
    repo: str,
    required_perm: str,
    treat_404_as_not_found: bool = False,
) -> Any:
    def _factory(exc: urllib.error.HTTPError, message: str) -> ProductionSiteEnvError:
        if exc.code in (401, 403):
            return ProductionSiteEnvPermissionError(
                f"{message}. Ensure the token grants repository permission "
                f"'{required_perm}' on {repo}."
            )
        if exc.code == 404 and treat_404_as_not_found:
            return ProductionSiteEnvNotFoundError(message)
        return ProductionSiteEnvError(message)

    return _factory


def resolve_token(
    token_env: str | None = None,
    *,
    mode: str = "verify",
    allow_anonymous: bool = False,
) -> str | None:
    """Resolve a GitHub API token from environment variables or gh CLI."""
    required_perm = (
        "environments: write / administration: write"
        if mode == "sync-policy"
        else "environments: read / administration: read"
    )
    missing_env_message = (
        f"Required environment variable {token_env} is not set or empty. "
        f"Configure a token with repository permission '{required_perm}'."
        if token_env
        else None
    )
    return resolve_github_token(
        token_env,
        fallback_envs=("STOREFRONT_AUDIT_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"),
        allow_anonymous=allow_anonymous,
        error_cls=ProductionSiteEnvError,
        missing_env_message=missing_env_message,
        missing_token_message=(
            "No GitHub API token found. Set STOREFRONT_AUDIT_TOKEN, GH_TOKEN, or "
            "GITHUB_TOKEN (or authenticate with `gh auth login`) using a token "
            f"with repository permission '{required_perm}'."
        ),
    )


def fetch_environment(
    repo: str,
    environment: str = DEFAULT_ENVIRONMENT,
    *,
    token: str,
    api_url: str = DEFAULT_API_URL,
) -> dict[str, Any]:
    """Fetch GitHub Environment metadata via strictly read-only GET."""
    url = _env_base_url(api_url, repo, environment)
    payload = github_api_request(
        "GET",
        url,
        token=token,
        user_agent=USER_AGENT,
        timeout=30,
        error_cls=ProductionSiteEnvError,
        http_error_factory=_build_http_error_factory(
            repo=repo,
            required_perm="environments: read",
            treat_404_as_not_found=True,
        ),
    )
    if not isinstance(payload, dict):
        raise ProductionSiteEnvError(
            f"Unexpected GitHub API response from {url}: expected JSON object."
        )
    return payload


def _fetch_paginated_envelope(
    start_url: str,
    *,
    list_key: str,
    repo: str,
    required_perm: str,
    token: str,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> list[dict[str, Any]]:
    """Fetch all pages of a GitHub REST object-wrapped list endpoint (GET only)."""
    items: list[dict[str, Any]] = []
    next_url: str | None = start_url
    pages = 0
    error_factory = _build_http_error_factory(repo=repo, required_perm=required_perm)

    while next_url and pages < max_pages:
        payload, headers = github_api_request_with_headers(
            "GET",
            next_url,
            token=token,
            user_agent=USER_AGENT,
            timeout=30,
            error_cls=ProductionSiteEnvError,
            http_error_factory=error_factory,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get(list_key), list):
            raise ProductionSiteEnvError(
                f"Unexpected GitHub API response from {next_url}: "
                f"expected object with '{list_key}' list."
            )
        for entry in payload[list_key]:
            if isinstance(entry, dict):
                items.append(entry)
        pages += 1
        next_url = extract_next_link(headers)

    return items


def fetch_deployment_branch_policies(
    repo: str,
    environment: str = DEFAULT_ENVIRONMENT,
    *,
    token: str,
    api_url: str = DEFAULT_API_URL,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> list[dict[str, Any]]:
    """Fetch custom deployment branch policies for an environment (GET only)."""
    url = f"{_env_base_url(api_url, repo, environment)}/deployment-branch-policies?per_page=100"
    return _fetch_paginated_envelope(
        url,
        list_key="branch_policies",
        repo=repo,
        required_perm="environments: read",
        token=token,
        max_pages=max_pages,
    )


def fetch_environment_secret_names(
    repo: str,
    environment: str = DEFAULT_ENVIRONMENT,
    *,
    token: str,
    api_url: str = DEFAULT_API_URL,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> set[str]:
    """Fetch environment secret names only (GET only; GitHub API never returns values)."""
    url = f"{_env_base_url(api_url, repo, environment)}/secrets?per_page=100"
    entries = _fetch_paginated_envelope(
        url,
        list_key="secrets",
        repo=repo,
        required_perm="secrets: read / environments: read",
        token=token,
        max_pages=max_pages,
    )
    return {
        entry["name"]
        for entry in entries
        if isinstance(entry.get("name"), str) and entry["name"]
    }


def find_branch_policy_drift(
    environment_data: dict[str, Any],
    branch_policies: Sequence[dict[str, Any]] | None = None,
    *,
    environment: str = DEFAULT_ENVIRONMENT,
    expected_branch: str = DEFAULT_BRANCH,
) -> list[str]:
    """Compare live environment deployment_branch_policy against the main-only contract."""
    drift: list[str] = []
    policy = environment_data.get("deployment_branch_policy")
    if policy is None:
        return [
            f"{environment}: deployment_branch_policy is null (unrestricted); "
            f"expected custom_branch_policies=True restricted to branch {expected_branch!r}"
        ]
    if not isinstance(policy, dict):
        return [
            f"{environment}: deployment_branch_policy expected object, "
            f"got {type(policy).__name__}"
        ]

    protected_branches = policy.get("protected_branches")
    custom_branch_policies = policy.get("custom_branch_policies")
    if protected_branches is not False:
        drift.append(
            f"{environment}: deployment_branch_policy.protected_branches expected False, "
            f"got {protected_branches!r}"
        )
    if custom_branch_policies is not True:
        drift.append(
            f"{environment}: deployment_branch_policy.custom_branch_policies expected True, "
            f"got {custom_branch_policies!r}"
        )

    if branch_policies is None or custom_branch_policies is not True:
        return drift

    has_expected_branch = False
    for entry in branch_policies:
        name = entry.get("name")
        policy_type = entry.get("type") or "branch"
        if name == expected_branch and policy_type == "branch":
            has_expected_branch = True
        else:
            drift.append(
                f"{environment}: unexpected deployment branch policy "
                f"(name={name!r}, type={policy_type!r}); only branch {expected_branch!r} is allowed"
            )

    if not has_expected_branch:
        drift.append(
            f"{environment}: missing custom deployment branch policy for branch {expected_branch!r}"
        )

    return drift


def find_secret_names_drift(
    secret_names: Collection[str],
    *,
    environment: str = DEFAULT_ENVIRONMENT,
    required_secrets: Sequence[str] = REQUIRED_SECRET_NAMES,
) -> list[str]:
    """Verify all required secret names exist in the environment metadata."""
    present = set(secret_names)
    return [
        f"{environment}: missing required environment secret {name!r}"
        for name in required_secrets
        if name not in present
    ]


def audit_environment(
    repo: str = DEFAULT_REPO,
    environment: str = DEFAULT_ENVIRONMENT,
    *,
    token: str | None,
    api_url: str = DEFAULT_API_URL,
    expected_branch: str = DEFAULT_BRANCH,
    required_secrets: Sequence[str] = REQUIRED_SECRET_NAMES,
) -> EnvironmentAuditResult:
    """Run strictly read-only verification of environment existence, policy, and secret names."""
    if not token:
        return EnvironmentAuditResult(
            repo=repo,
            environment=environment,
            exists=None,
            drift=(),
            permission_warnings=(
                f"{environment}: skipped GitHub Environments API check (no token available)",
            ),
            checked_branch_policy=False,
            checked_secrets=False,
        )

    try:
        env_data = fetch_environment(repo, environment, token=token, api_url=api_url)
    except ProductionSiteEnvNotFoundError:
        return EnvironmentAuditResult(
            repo=repo,
            environment=environment,
            exists=False,
            drift=(
                f"{environment}: GitHub Environment {environment!r} does not exist in {repo}",
            ),
            permission_warnings=(),
            checked_branch_policy=False,
            checked_secrets=False,
        )
    except ProductionSiteEnvPermissionError as exc:
        return EnvironmentAuditResult(
            repo=repo,
            environment=environment,
            exists=None,
            drift=(),
            permission_warnings=(str(exc),),
            checked_branch_policy=False,
            checked_secrets=False,
        )

    drift: list[str] = []
    permission_warnings: list[str] = []

    branch_policies: list[dict[str, Any]] | None = None
    checked_branch_policy = True
    policy = env_data.get("deployment_branch_policy")
    if isinstance(policy, dict) and policy.get("custom_branch_policies") is True:
        try:
            branch_policies = fetch_deployment_branch_policies(
                repo, environment, token=token, api_url=api_url
            )
        except ProductionSiteEnvPermissionError as exc:
            permission_warnings.append(str(exc))
            checked_branch_policy = False

    drift.extend(
        find_branch_policy_drift(
            env_data,
            branch_policies,
            environment=environment,
            expected_branch=expected_branch,
        )
    )

    checked_secrets = False
    try:
        secret_names = fetch_environment_secret_names(
            repo, environment, token=token, api_url=api_url
        )
    except ProductionSiteEnvPermissionError as exc:
        permission_warnings.append(str(exc))
    else:
        checked_secrets = True
        drift.extend(
            find_secret_names_drift(
                secret_names,
                environment=environment,
                required_secrets=required_secrets,
            )
        )

    return EnvironmentAuditResult(
        repo=repo,
        environment=environment,
        exists=True,
        drift=tuple(drift),
        permission_warnings=tuple(permission_warnings),
        checked_branch_policy=checked_branch_policy,
        checked_secrets=checked_secrets,
    )


def find_production_site_env_drift(
    *,
    repo: str = DEFAULT_REPO,
    environment: str = DEFAULT_ENVIRONMENT,
    token: str | None = None,
    api_url: str = DEFAULT_API_URL,
) -> list[str]:
    """Read-only drift check for storefront_audit.py with graceful scope degradation."""
    result = audit_environment(
        repo,
        environment,
        token=token,
        api_url=api_url,
    )
    return list(result.drift)


def _extract_preserved_env_fields(env_data: dict[str, Any] | None) -> dict[str, Any]:
    """Extract existing environment protection settings to preserve during PUT."""
    payload: dict[str, Any] = {
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        }
    }
    if not isinstance(env_data, dict):
        return payload

    rules = env_data.get("protection_rules")
    if not isinstance(rules, list):
        return payload

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_type = rule.get("type")
        if rule_type == "wait_timer" and isinstance(rule.get("wait_timer"), int):
            payload["wait_timer"] = rule["wait_timer"]
        elif rule_type == "required_reviewers":
            if isinstance(rule.get("prevent_self_review"), bool):
                payload["prevent_self_review"] = rule["prevent_self_review"]
            reviewers = rule.get("reviewers")
            if isinstance(reviewers, list):
                preserved_reviewers: list[dict[str, Any]] = []
                for entry in reviewers:
                    if not isinstance(entry, dict):
                        continue
                    rev_type = entry.get("type")
                    rev_obj = entry.get("reviewer")
                    rev_id = rev_obj.get("id") if isinstance(rev_obj, dict) else None
                    if isinstance(rev_type, str) and isinstance(rev_id, int):
                        preserved_reviewers.append({"type": rev_type, "id": rev_id})
                if preserved_reviewers:
                    payload["reviewers"] = preserved_reviewers
    return payload


def sync_branch_policy(
    repo: str = DEFAULT_REPO,
    environment: str = DEFAULT_ENVIRONMENT,
    *,
    token: str,
    api_url: str = DEFAULT_API_URL,
    expected_branch: str = DEFAULT_BRANCH,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Idempotently enforce a main-only custom deployment branch policy."""
    env_url = _env_base_url(api_url, repo, environment)
    policies_url = f"{env_url}/deployment-branch-policies"
    write_error_factory = _build_http_error_factory(
        repo=repo,
        required_perm="environments: write / administration: write",
    )

    env_exists = True
    try:
        env_data: dict[str, Any] | None = fetch_environment(
            repo, environment, token=token, api_url=api_url
        )
    except ProductionSiteEnvNotFoundError:
        env_exists = False
        env_data = None

    current_policy = env_data.get("deployment_branch_policy") if isinstance(env_data, dict) else None
    needs_env_put = not env_exists or not (
        isinstance(current_policy, dict)
        and current_policy.get("protected_branches") is False
        and current_policy.get("custom_branch_policies") is True
    )

    existing_policies: list[dict[str, Any]] = []
    if env_exists and isinstance(current_policy, dict) and current_policy.get("custom_branch_policies") is True:
        existing_policies = fetch_deployment_branch_policies(
            repo, environment, token=token, api_url=api_url
        )

    keep_found = False
    delete_ids: list[int] = []
    for entry in existing_policies:
        name = entry.get("name")
        policy_type = entry.get("type") or "branch"
        policy_id = entry.get("id")
        if name == expected_branch and policy_type == "branch" and not keep_found:
            keep_found = True
        elif isinstance(policy_id, int):
            delete_ids.append(policy_id)

    needs_create_branch_policy = not keep_found
    put_payload = _extract_preserved_env_fields(env_data) if needs_env_put else None

    actions: dict[str, Any] = {
        "repo": repo,
        "environment": environment,
        "expected_branch": expected_branch,
        "dry_run": dry_run,
        "update_environment": needs_env_put,
        "environment_put_payload": put_payload,
        "create_branch_policy": (
            {"name": expected_branch, "type": "branch"} if needs_create_branch_policy else None
        ),
        "delete_branch_policy_ids": delete_ids,
        "changed": bool(needs_env_put or needs_create_branch_policy or delete_ids),
    }

    if dry_run or not actions["changed"]:
        return actions

    if needs_env_put and put_payload is not None:
        github_api_request(
            "PUT",
            env_url,
            token=token,
            user_agent=USER_AGENT,
            payload=put_payload,
            timeout=30,
            error_cls=ProductionSiteEnvError,
            http_error_factory=write_error_factory,
        )

    if needs_create_branch_policy:
        github_api_request(
            "POST",
            policies_url,
            token=token,
            user_agent=USER_AGENT,
            payload={"name": expected_branch, "type": "branch"},
            timeout=30,
            error_cls=ProductionSiteEnvError,
            http_error_factory=write_error_factory,
        )

    for policy_id in delete_ids:
        github_api_request(
            "DELETE",
            f"{policies_url}/{policy_id}",
            token=token,
            user_agent=USER_AGENT,
            timeout=30,
            empty_response={},
            error_cls=ProductionSiteEnvError,
            http_error_factory=write_error_factory,
        )

    return actions


def _result_to_payload(result: EnvironmentAuditResult, *, allow_missing_scopes: bool) -> dict[str, Any]:
    passed = not result.drift and (allow_missing_scopes or not result.permission_warnings)
    return {
        "ok": passed,
        "repo": result.repo,
        "environment": result.environment,
        "exists": result.exists,
        "checked_branch_policy": result.checked_branch_policy,
        "checked_secrets": result.checked_secrets,
        "required_secrets": list(REQUIRED_SECRET_NAMES),
        "drift": list(result.drift),
        "permission_warnings": list(result.permission_warnings),
    }


def write_json_report(report_path: Path, payload: dict[str, Any]) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify or idempotently synchronize the GitHub 'production-site' "
            "Environment branch policy and required Cloudflare secret names."
        )
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Read-only check (GET only) of environment existence, main-only "
            "deployment_branch_policy, and required secret names."
        ),
    )
    mode_group.add_argument(
        "--sync-policy",
        action="store_true",
        help="Idempotently enforce the main-only deployment_branch_policy.",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", "").strip() or DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--environment",
        default=DEFAULT_ENVIRONMENT,
        help=f"GitHub Environment name (default: {DEFAULT_ENVIRONMENT}).",
    )
    parser.add_argument(
        "--branch",
        default=DEFAULT_BRANCH,
        help=f"Allowed deployment branch name (default: {DEFAULT_BRANCH}).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token-env",
        default=None,
        help="Require reading the GitHub token strictly from this environment variable.",
    )
    parser.add_argument(
        "--allow-missing-scopes",
        action="store_true",
        help=(
            "With --verify, exit 0 when insufficient token scopes prevent querying "
            "the Environments API and no drift was detected."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="With --sync-policy, preview planned changes without mutating GitHub state.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="Optional path to write the machine-readable JSON report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    mode = "sync-policy" if (args.sync_policy and not args.dry_run) else "verify"

    try:
        token = resolve_token(
            args.token_env,
            mode=mode,
            allow_anonymous=bool(args.verify and args.allow_missing_scopes),
        )
    except ProductionSiteEnvError as exc:
        if args.json_output:
            print(json.dumps({"ok": False, "repo": args.repo, "environment": args.environment, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.verify:
        try:
            result = audit_environment(
                args.repo,
                args.environment,
                token=token,
                api_url=args.api_url,
                expected_branch=args.branch,
            )
        except ProductionSiteEnvError as exc:
            if args.json_output:
                print(json.dumps({"ok": False, "repo": args.repo, "environment": args.environment, "error": str(exc)}, indent=2))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        payload = _result_to_payload(result, allow_missing_scopes=args.allow_missing_scopes)
        if args.json_report is not None:
            write_json_report(args.json_report, payload)
        if args.json_output:
            print(json.dumps(payload, indent=2))
            return 0 if payload["ok"] else 1

        if result.permission_warnings:
            for warning in result.permission_warnings:
                print(f"WARNING: {warning}", file=sys.stderr)
        if result.drift:
            print(
                f"Environment drift detected in {args.repo} environment {args.environment!r}:",
                file=sys.stderr,
            )
            for item in result.drift:
                print(f"  - {item}", file=sys.stderr)
            print(
                f"Repair branch policy: python3 scripts/automation/production_site_env.py "
                f"--sync-policy --repo {args.repo} --environment {args.environment}",
                file=sys.stderr,
            )
            return 1
        if not payload["ok"]:
            print(
                "ERROR: Insufficient token scopes prevented full environment verification. "
                "Re-run with a token granting environments: read / secrets: read, or pass "
                "--allow-missing-scopes for unprivileged checks.",
                file=sys.stderr,
            )
            return 1

        if result.permission_warnings:
            print(
                f"Environment {args.environment!r} on {args.repo}: 0 detected drift "
                "(some checks skipped due to missing token scopes)."
            )
        else:
            print(
                f"Environment {args.environment!r} on {args.repo} matches contract "
                f"(branch policy restricted to {args.branch!r}; required secrets present: "
                f"{', '.join(REQUIRED_SECRET_NAMES)})."
            )
        return 0

    assert token is not None
    try:
        actions = sync_branch_policy(
            args.repo,
            args.environment,
            token=token,
            api_url=args.api_url,
            expected_branch=args.branch,
            dry_run=args.dry_run,
        )
    except ProductionSiteEnvError as exc:
        if args.json_output:
            print(json.dumps({"ok": False, "repo": args.repo, "environment": args.environment, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json_report is not None:
        write_json_report(args.json_report, {"ok": True, **actions})
    if args.json_output or args.dry_run:
        print(json.dumps({"ok": True, **actions}, indent=2))
        return 0

    if not actions["changed"]:
        print(
            f"Environment {args.environment!r} on {args.repo} already enforces "
            f"a {args.branch!r}-only deployment branch policy (no changes needed)."
        )
    else:
        print(
            f"Synchronized {args.environment!r} on {args.repo}: "
            f"deployment branch policy is now restricted exclusively to {args.branch!r}."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
