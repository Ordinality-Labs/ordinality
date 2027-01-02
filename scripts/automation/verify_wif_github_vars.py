#!/usr/bin/env python3
"""Read-only verification of GitHub Actions repository variables for SpannerCG and Stitch.

Queries ``GET /repos/{owner}/{repo}/actions/variables`` (strictly read-only GET
requests with pagination) and verifies that the non-secret variables required by
``.github/workflows/spannercg-scip-index.yml`` and
``.github/workflows/stitch-loop-sync.yml`` are present and well-formed:

- ``GCP_WIF_PROVIDER``: full Workload Identity Provider resource path (required)
- ``GCP_WIF_SERVICE_ACCOUNT``: read-only SpannerCG status service account email (required)
- ``GCP_WIF_INDEX_SERVICE_ACCOUNT``: dedicated write service account email (required;
  must be distinct from ``GCP_WIF_SERVICE_ACCOUNT``)
- ``STITCH_API_URL``: non-placeholder ``https://`` Stitch snapshot ingestion URL
  (strictly validated whenever present; mandatory only when ``--require-stitch-url``
  is passed)

Never reads, mutates, or prints repository secrets (such as ``STITCH_API_KEY``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.automation.github_token import resolve_github_token
except ModuleNotFoundError:
    from github_token import resolve_github_token  # type: ignore[no-redef]

DEFAULT_REPO = "Ordinality-Labs/ordinality"
DEFAULT_API_URL = "https://api.github.com"
MAX_PAGINATION_PAGES = 20

REQUIRED_WIF_VARIABLES: tuple[str, ...] = (
    "GCP_WIF_PROVIDER",
    "GCP_WIF_SERVICE_ACCOUNT",
    "GCP_WIF_INDEX_SERVICE_ACCOUNT",
)

OPTIONAL_VARIABLES: tuple[str, ...] = (
    "STITCH_API_URL",
)

REQUIRED_VARIABLES: tuple[str, ...] = REQUIRED_WIF_VARIABLES

ALL_VARIABLES: tuple[str, ...] = REQUIRED_WIF_VARIABLES + OPTIONAL_VARIABLES

WIF_PROVIDER_RE = re.compile(
    r"^projects/[^/\s]+/locations/[^/\s]+/workloadIdentityPools/[^/\s]+/providers/[^/\s]+$"
)
GCP_SERVICE_ACCOUNT_RE = re.compile(
    r"^[^@\s]+@[^@\s]+\.iam\.gserviceaccount\.com$"
)
PLACEHOLDER_HOST_RE = re.compile(
    r"(?:^|\.)(?:example|example\.com|example\.org|example\.net|invalid|localhost|localdomain)$",
    re.IGNORECASE,
)
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class VerifyWifVarsError(RuntimeError):
    """Raised when the GitHub Actions variables API cannot be queried."""


@dataclass(frozen=True)
class VariableCheckResult:
    name: str
    present: bool
    valid: bool
    reason: str | None = None
    required: bool = True


def resolve_token(token_env: str | None = None) -> str:
    """Resolve a read-only GitHub API token from env vars or gh CLI."""
    return resolve_github_token(
        token_env,
        fallback_envs=("GH_TOKEN", "GITHUB_TOKEN"),
        allow_anonymous=False,
        error_cls=VerifyWifVarsError,
        missing_token_message=(
            "No GitHub API token found. Set GH_TOKEN or GITHUB_TOKEN (or authenticate "
            "with `gh auth login`) with read access to repository Actions variables."
        ),
    )


def github_api_get_json(
    url: str,
    *,
    token: str,
    timeout: int = 30,
) -> tuple[Any, dict[str, str]]:
    """Perform a strictly read-only GET request against the GitHub REST API."""
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "ordinality-verify-wif-github-vars",
        "X-GitHub-Api-Version": "2022-11-28",
    }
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
        raise VerifyWifVarsError(
            f"GitHub API GET {url} failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise VerifyWifVarsError(
            f"GitHub API GET {url} network error: {exc.reason}"
        ) from exc


def fetch_repo_actions_variables(
    repo: str,
    *,
    api_url: str = DEFAULT_API_URL,
    token: str,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> dict[str, str]:
    """Fetch all GitHub Actions repository variables as a name -> value mapping."""
    base = api_url.rstrip("/")
    next_url: str | None = f"{base}/repos/{repo}/actions/variables?per_page=100"
    variables: dict[str, str] = {}
    pages = 0

    while next_url and pages < max_pages:
        payload, headers = github_api_get_json(next_url, token=token)
        if not isinstance(payload, dict) or not isinstance(payload.get("variables"), list):
            raise VerifyWifVarsError(
                f"Unexpected GitHub API response from {next_url}: expected object with 'variables' list."
            )
        for entry in payload["variables"]:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            value = entry.get("value")
            if isinstance(name, str) and isinstance(value, str):
                variables[name] = value
        pages += 1
        match = NEXT_LINK_RE.search(headers.get("link", ""))
        next_url = match.group(1) if match else None

    return variables


def _validate_https_url(value: str) -> str | None:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        return "must be a valid https:// URL with a non-empty hostname"
    if parsed.username or parsed.password:
        return "embedded credentials are not allowed; keep STITCH_API_KEY in GitHub Actions secrets"
    if PLACEHOLDER_HOST_RE.search(parsed.hostname):
        return f"uses a placeholder or localhost hostname ({parsed.hostname})"
    return None


def evaluate_variables(
    variables: dict[str, str],
    *,
    require_stitch_url: bool = False,
) -> list[VariableCheckResult]:
    """Validate presence, format, and principal separation for WIF and Stitch variables."""
    results: list[VariableCheckResult] = []
    read_sa = (variables.get("GCP_WIF_SERVICE_ACCOUNT") or "").strip()

    for name in ALL_VARIABLES:
        is_required = name != "STITCH_API_URL" or require_stitch_url
        raw_value = variables.get(name)
        value = raw_value.strip() if isinstance(raw_value, str) else ""
        if not value:
            if is_required:
                results.append(
                    VariableCheckResult(
                        name=name,
                        present=False,
                        valid=False,
                        reason="missing or empty",
                        required=True,
                    )
                )
            else:
                results.append(
                    VariableCheckResult(
                        name=name,
                        present=False,
                        valid=True,
                        reason="optional; not configured",
                        required=False,
                    )
                )
            continue

        reason: str | None = None
        if name == "GCP_WIF_PROVIDER":
            if not WIF_PROVIDER_RE.match(value):
                reason = (
                    "must match projects/<PROJECT_NUMBER>/locations/<LOCATION>/"
                    "workloadIdentityPools/<POOL_ID>/providers/<PROVIDER_ID>"
                )
        elif name == "GCP_WIF_SERVICE_ACCOUNT":
            if not GCP_SERVICE_ACCOUNT_RE.match(value):
                reason = "must be a valid GCP service account email (*@*.iam.gserviceaccount.com)"
        elif name == "GCP_WIF_INDEX_SERVICE_ACCOUNT":
            if not GCP_SERVICE_ACCOUNT_RE.match(value):
                reason = "must be a valid GCP service account email (*@*.iam.gserviceaccount.com)"
            elif read_sa and value.lower() == read_sa.lower():
                reason = (
                    "must be distinct from GCP_WIF_SERVICE_ACCOUNT to preserve "
                    "read-only vs write principal separation"
                )
        elif name == "STITCH_API_URL":
            reason = _validate_https_url(value)

        results.append(
            VariableCheckResult(
                name=name,
                present=True,
                valid=reason is None,
                reason=reason,
                required=is_required,
            )
        )

    return results


def read_env_actions_variables(
    environ: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    """Read tracked non-secret GitHub Actions variables from environment variables."""
    source = os.environ if environ is None else environ
    return {name: source[name] for name in ALL_VARIABLES if name in source}


def write_json_report(report_path: str | Path, payload: dict[str, Any]) -> None:
    """Write a read-only JSON audit report containing only variable status metadata."""
    path = Path(report_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only check verifying required SpannerCG WIF and Stitch GitHub Actions "
            "repository variables (GET /repos/{owner}/{repo}/actions/variables)."
        )
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", "").strip() or DEFAULT_REPO,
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
        help="Optional environment variable to read the GitHub token from.",
    )
    parser.add_argument(
        "--from-env",
        action="store_true",
        help=(
            "Read the four required non-secret variables from process environment "
            "variables (e.g. GitHub Actions vars.* context) instead of querying "
            "the GitHub REST API."
        ),
    )
    parser.add_argument(
        "--require-stitch-url",
        action="store_true",
        help=(
            "Require STITCH_API_URL to be configured. By default STITCH_API_URL is "
            "optional when unset, but strictly validated whenever present."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--json-report",
        default=None,
        help="Optional path to write the machine-readable JSON audit report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.from_env:
        variables = read_env_actions_variables()
    else:
        try:
            token = resolve_token(args.token_env)
            variables = fetch_repo_actions_variables(
                args.repo,
                api_url=args.api_url,
                token=token,
            )
        except VerifyWifVarsError as exc:
            if args.json_output:
                print(json.dumps({"ok": False, "repo": args.repo, "error": str(exc)}, indent=2))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    results = evaluate_variables(
        variables,
        require_stitch_url=args.require_stitch_url,
    )
    all_ok = all(item.valid and (item.present or not item.required) for item in results)
    payload = {
        "ok": all_ok,
        "repo": args.repo,
        "require_stitch_url": args.require_stitch_url,
        "variables": [
            {
                "name": item.name,
                "present": item.present,
                "valid": item.valid,
                "required": item.required,
                "reason": item.reason,
            }
            for item in results
        ],
    }

    if args.json_report:
        write_json_report(args.json_report, payload)

    if args.json_output:
        print(json.dumps(payload, indent=2))
        return 0 if all_ok else 1

    print(f"GitHub Actions variable verification for {args.repo}:")
    for item in results:
        if item.present and item.valid:
            status = "OK"
        elif not item.present and not item.required and item.valid:
            status = "SKIP"
        else:
            status = "FAIL"
        detail = f" ({item.reason})" if item.reason else ""
        print(f"  [{status}] {item.name}{detail}")

    if all_ok:
        if args.require_stitch_url:
            print("All required SpannerCG WIF and Stitch GitHub Actions variables are configured.")
        else:
            print("All required SpannerCG WIF GitHub Actions variables are configured.")
        return 0

    print(
        "ERROR: One or more required GitHub Actions variables are missing or invalid. "
        "Provision them via `infra/pulumi` (`pulumi up`) and see `infra/pulumi/README.md`.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
