#!/usr/bin/env python3
"""Verify or synchronize GitHub repository ruleset 29454572 on main.

Shared contract and CLI for enforcing the five unconditional GitHub Actions
required status checks bound to integration_id 15368 with
strict_required_status_checks_policy disabled (the Mergify merge queue
handles freshness/ordering without forcing every open PR to rebase and
re-run on every main merge) while preserving existing
ruleset protections (deletion, non_fast_forward, enforcement: active, and
~DEFAULT_BRANCH targeting).
"""

from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_RULESET_ID = 29454572
DEFAULT_API_URL = "https://api.github.com"
GITHUB_ACTIONS_INTEGRATION_ID = 15368

EXPECTED_REQUIRED_CHECKS: tuple[str, ...] = (
    "check (linux)",
    "check (windows)",
    "check (macos apple silicon)",
    "Gitleaks secret scan",
    "Privacy & hygiene guard",
)

EXPECTED_TARGET = "branch"
EXPECTED_ENFORCEMENT = "active"
EXPECTED_TARGET_REF = "~DEFAULT_BRANCH"
EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY = False
REQUIRED_NON_CHECK_RULE_TYPES: tuple[str, ...] = (
    "deletion",
    "non_fast_forward",
)


class RulesetApiError(RuntimeError):
    """Raised when the GitHub Rulesets API request fails or lacks auth."""


def expected_status_checks() -> list[dict[str, Any]]:
    """Return the canonical required_status_checks payload entries."""
    return [
        {
            "context": check_name,
            "integration_id": GITHUB_ACTIONS_INTEGRATION_ID,
        }
        for check_name in EXPECTED_REQUIRED_CHECKS
    ]


def find_ruleset_drift(ruleset: dict[str, Any]) -> list[str]:
    """Compare a live ruleset JSON object against the repository contract.

    Returns a list of human-readable drift descriptions (empty when in sync).
    """
    drift: list[str] = []

    target = ruleset.get("target")
    if target != EXPECTED_TARGET:
        drift.append(f"target: expected {EXPECTED_TARGET!r}, got {target!r}")

    enforcement = ruleset.get("enforcement")
    if enforcement != EXPECTED_ENFORCEMENT:
        drift.append(
            f"enforcement: expected {EXPECTED_ENFORCEMENT!r}, got {enforcement!r}"
        )

    conditions = ruleset.get("conditions")
    ref_name = conditions.get("ref_name") if isinstance(conditions, dict) else None
    include_refs = ref_name.get("include") if isinstance(ref_name, dict) else None
    exclude_refs = ref_name.get("exclude") if isinstance(ref_name, dict) else None

    if not isinstance(include_refs, list) or EXPECTED_TARGET_REF not in include_refs:
        drift.append(
            f"conditions.ref_name.include: expected {EXPECTED_TARGET_REF!r} in {include_refs!r}"
        )
    if isinstance(exclude_refs, list) and (
        EXPECTED_TARGET_REF in exclude_refs or "refs/heads/main" in exclude_refs
    ):
        drift.append(
            f"conditions.ref_name.exclude: must not exclude default branch ({exclude_refs!r})"
        )

    rules = ruleset.get("rules")
    if not isinstance(rules, list):
        drift.append(f"rules: expected list, got {type(rules).__name__}")
        return drift

    rule_types = [r.get("type") for r in rules if isinstance(r, dict)]
    for required_rule in REQUIRED_NON_CHECK_RULE_TYPES:
        if required_rule not in rule_types:
            drift.append(f"rules: missing required rule type {required_rule!r}")

    status_rules = [
        r
        for r in rules
        if isinstance(r, dict) and r.get("type") == "required_status_checks"
    ]
    if len(status_rules) != 1:
        drift.append(
            f"rules: expected exactly 1 'required_status_checks' rule, found {len(status_rules)}"
        )
        return drift

    params = status_rules[0].get("parameters")
    strict_policy = (
        params.get("strict_required_status_checks_policy")
        if isinstance(params, dict)
        else None
    )
    if strict_policy is not EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY:
        drift.append(
            "required_status_checks.parameters.strict_required_status_checks_policy: "
            f"expected {EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY!r}, got {strict_policy!r}"
        )

    actual_checks = (
        params.get("required_status_checks") if isinstance(params, dict) else None
    )
    if not isinstance(actual_checks, list):
        drift.append(
            "required_status_checks.parameters.required_status_checks: expected list"
        )
        return drift

    actual_by_context: dict[str, list[Any]] = {}
    for entry in actual_checks:
        if not isinstance(entry, dict) or not isinstance(entry.get("context"), str):
            drift.append(f"required_status_checks: malformed entry {entry!r}")
            continue
        actual_by_context.setdefault(entry["context"], []).append(
            entry.get("integration_id")
        )

    expected_set = set(EXPECTED_REQUIRED_CHECKS)
    for context in EXPECTED_REQUIRED_CHECKS:
        integration_ids = actual_by_context.get(context)
        if not integration_ids:
            drift.append(
                f"required_status_checks: missing check {context!r} "
                f"(expected integration_id={GITHUB_ACTIONS_INTEGRATION_ID})"
            )
            continue
        if len(integration_ids) > 1:
            drift.append(
                f"required_status_checks: duplicate entries for {context!r}: "
                f"integration_ids={integration_ids!r}"
            )
        if integration_ids != [GITHUB_ACTIONS_INTEGRATION_ID]:
            drift.append(
                f"required_status_checks: check {context!r} has "
                f"integration_id={integration_ids[0]!r}, expected {GITHUB_ACTIONS_INTEGRATION_ID}"
            )

    for context in sorted(actual_by_context):
        if context not in expected_set:
            drift.append(
                f"required_status_checks: unexpected check {context!r} "
                f"(integration_id={actual_by_context[context]!r})"
            )

    return drift


def build_ruleset_update_payload(current_ruleset: dict[str, Any]) -> dict[str, Any]:
    """Build a PUT payload updating required_status_checks while preserving protections."""
    name = current_ruleset.get("name") or "main"
    bypass_actors = copy.deepcopy(current_ruleset.get("bypass_actors", []))

    conditions = copy.deepcopy(current_ruleset.get("conditions") or {})
    if not isinstance(conditions, dict):
        conditions = {}
    ref_name = conditions.get("ref_name")
    if not isinstance(ref_name, dict):
        ref_name = {}
    include_refs = list(ref_name.get("include") or [])
    if EXPECTED_TARGET_REF not in include_refs:
        include_refs.append(EXPECTED_TARGET_REF)
    exclude_refs = [
        ref
        for ref in (ref_name.get("exclude") or [])
        if ref not in (EXPECTED_TARGET_REF, "refs/heads/main")
    ]
    conditions["ref_name"] = {
        "include": include_refs,
        "exclude": exclude_refs,
    }

    current_rules = current_ruleset.get("rules")
    if not isinstance(current_rules, list):
        current_rules = []

    updated_rules: list[dict[str, Any]] = []
    status_rule_updated = False
    present_types: set[str] = set()

    for rule in current_rules:
        if not isinstance(rule, dict):
            continue
        rule_copy = copy.deepcopy(rule)
        rule_type = rule_copy.get("type")
        if rule_type == "required_status_checks":
            if status_rule_updated:
                continue
            params = rule_copy.get("parameters")
            if not isinstance(params, dict):
                params = {}
            params["strict_required_status_checks_policy"] = (
                EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY
            )
            params["required_status_checks"] = expected_status_checks()
            rule_copy["parameters"] = params
            updated_rules.append(rule_copy)
            status_rule_updated = True
            present_types.add("required_status_checks")
        else:
            updated_rules.append(rule_copy)
            if isinstance(rule_type, str):
                present_types.add(rule_type)

    for required_rule in REQUIRED_NON_CHECK_RULE_TYPES:
        if required_rule not in present_types:
            updated_rules.append({"type": required_rule})

    if not status_rule_updated:
        updated_rules.append(
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": (
                        EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY
                    ),
                    "required_status_checks": expected_status_checks(),
                },
            }
        )

    return {
        "name": name,
        "target": EXPECTED_TARGET,
        "enforcement": EXPECTED_ENFORCEMENT,
        "bypass_actors": bypass_actors,
        "conditions": conditions,
        "rules": updated_rules,
    }


def format_drift_report(
    drift: list[str],
    *,
    repo: str = DEFAULT_REPO,
    ruleset_id: int = DEFAULT_RULESET_ID,
) -> str:
    """Format drift findings with expected contract summary and repair command."""
    lines = [
        f"Ruleset drift detected in {repo} ruleset {ruleset_id}:",
    ]
    for item in drift:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append(
        "Expected strict_required_status_checks_policy: "
        f"{EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY}"
    )
    lines.append("Expected required_status_checks:")
    for check in expected_status_checks():
        lines.append(
            f"  - {check['context']} (integration_id: {check['integration_id']})"
        )
    lines.append("")
    repair_cmd = "python3 scripts/automation/ruleset_sync.py --apply"
    if repo != DEFAULT_REPO:
        repair_cmd += f" --repo {repo}"
    if ruleset_id != DEFAULT_RULESET_ID:
        repair_cmd += f" --ruleset-id {ruleset_id}"
    lines.append(f"Repair command: {repair_cmd}")
    return "\n".join(lines)


def resolve_token(token_env: str | None = None, *, mode: str = "verify") -> str:
    """Resolve a GitHub API token from environment or gh CLI."""
    required_perm = "administration: write" if mode == "apply" else "administration: read"

    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            raise RulesetApiError(
                f"Required environment variable {token_env} is not set or empty. "
                f"Configure a fine-grained token with repository permission "
                f"'{required_perm}'."
            )
        return token

    for env_name in ("RULESET_AUDIT_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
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

    raise RulesetApiError(
        "No GitHub API token found. Set RULESET_AUDIT_TOKEN, GH_TOKEN, or "
        "GITHUB_TOKEN (or authenticate with `gh auth login`) using a token "
        f"with repository permission '{required_perm}'."
    )


def github_ruleset_request(
    method: str,
    *,
    repo: str,
    ruleset_id: int,
    token: str,
    api_url: str = DEFAULT_API_URL,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Perform a GET or PUT request against the GitHub Repository Rulesets API."""
    url = f"{api_url.rstrip('/')}/repos/{repo}/rulesets/{ruleset_id}"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "ordinality-ruleset-sync",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    required_perm = "administration: write" if method == "PUT" else "administration: read"

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8")
            return json.loads(body)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)

        if exc.code in (401, 403, 404):
            raise RulesetApiError(
                f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}. "
                f"Ensure the token is valid and grants repository permission "
                f"'{required_perm}' on {repo}."
            ) from exc
        raise RulesetApiError(
            f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RulesetApiError(
            f"GitHub API {method} {url} network error: {exc.reason}"
        ) from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify or synchronize GitHub repository ruleset required status checks "
            "against the canonical contract."
        )
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--verify",
        action="store_true",
        help="Read the live ruleset and exit non-zero if any drift is detected.",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Update the live ruleset to match the canonical contract.",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO,
        help=f"GitHub repository in owner/name format (default: {DEFAULT_REPO}).",
    )
    parser.add_argument(
        "--ruleset-id",
        type=int,
        default=DEFAULT_RULESET_ID,
        help=f"GitHub ruleset ID (default: {DEFAULT_RULESET_ID}).",
    )
    parser.add_argument(
        "--token-env",
        default=None,
        help="Require reading the GitHub token strictly from this environment variable.",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="With --apply, print the PUT payload without modifying the live ruleset.",
    )
    parser.add_argument(
        "--json-report",
        type=Path,
        default=None,
        help="With --verify, write structured drift findings to this JSON file path.",
    )
    return parser.parse_args(argv)


def write_verify_json_report(
    report_path: Path,
    *,
    repo: str,
    ruleset_id: int,
    drift: list[str],
) -> None:
    """Write structured ruleset verification findings to JSON for downstream alerting."""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "repo": repo,
        "ruleset_id": ruleset_id,
        "passed": not drift,
        "drift": drift,
        "expected_required_checks": expected_status_checks(),
        "strict_required_status_checks_policy": (
            EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY
        ),
    }
    report_path.write_text(
        json.dumps(payload, indent=2) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    mode = "apply" if (args.apply and not args.dry_run) else "verify"

    try:
        token = resolve_token(args.token_env, mode=mode)
        live_ruleset = github_ruleset_request(
            "GET",
            repo=args.repo,
            ruleset_id=args.ruleset_id,
            token=token,
            api_url=args.api_url,
        )
    except RulesetApiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.verify:
        drift = find_ruleset_drift(live_ruleset)
        if args.json_report is not None:
            write_verify_json_report(
                args.json_report,
                repo=args.repo,
                ruleset_id=args.ruleset_id,
                drift=drift,
            )
        if drift:
            print(
                format_drift_report(
                    drift, repo=args.repo, ruleset_id=args.ruleset_id
                ),
                file=sys.stderr,
            )
            return 1
        print(
            f"Ruleset {args.ruleset_id} on {args.repo} matches contract "
            f"({len(EXPECTED_REQUIRED_CHECKS)} required checks bound to "
            f"integration_id {GITHUB_ACTIONS_INTEGRATION_ID}, "
            f"strict_required_status_checks_policy="
            f"{EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY})."
        )
        return 0

    payload = build_ruleset_update_payload(live_ruleset)
    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    try:
        updated_ruleset = github_ruleset_request(
            "PUT",
            repo=args.repo,
            ruleset_id=args.ruleset_id,
            token=token,
            api_url=args.api_url,
            payload=payload,
        )
    except RulesetApiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    remaining_drift = find_ruleset_drift(updated_ruleset)
    if remaining_drift:
        print(
            format_drift_report(
                remaining_drift, repo=args.repo, ruleset_id=args.ruleset_id
            ),
            file=sys.stderr,
        )
        return 1

    print(
        f"Updated ruleset {args.ruleset_id} on {args.repo}: all "
        f"{len(EXPECTED_REQUIRED_CHECKS)} required checks are now bound to "
        f"integration_id {GITHUB_ACTIONS_INTEGRATION_ID} with "
        f"strict_required_status_checks_policy="
        f"{EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
