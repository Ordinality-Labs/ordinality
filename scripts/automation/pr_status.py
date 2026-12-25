#!/usr/bin/env python3
"""Fetch GitHub PR statuses, labels, merge state, and check rollups in a single
batched GraphQL call instead of serial `gh pr view` loops.

Usage:
    python3 scripts/automation/pr_status.py --open [--repo owner/name] [--limit 30] [--json]
    python3 scripts/automation/pr_status.py --prs 1823,1828,1830 [--repo owner/name] [--json]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any

DEFAULT_REPO = "Ordinality-Labs/ordinality"
PASS_CONCLUSIONS = frozenset({"SUCCESS", "SKIPPED", "NEUTRAL"})


def build_prs_query(owner: str, name: str, pr_numbers: list[int]) -> str:
    """Build a single aliased GraphQL query for explicit PR numbers."""
    if not pr_numbers:
        raise ValueError("pr_numbers must be non-empty")
    fields = []
    for num in pr_numbers:
        fields.append(
            f'pr_{num}: pullRequest(number: {num}) {{ ...PrFields }}'
        )
    body = "\n    ".join(fields)
    return f"""
fragment PrFields on PullRequest {{
  number
  title
  state
  isDraft
  mergeStateStatus
  labels(first: 20) {{ nodes {{ name }} }}
  commits(last: 1) {{
    nodes {{
      commit {{
        oid
        statusCheckRollup {{
          contexts(first: 100) {{
            nodes {{
              __typename
              ... on CheckRun {{ name status conclusion }}
              ... on StatusContext {{ context state }}
            }}
          }}
        }}
      }}
    }}
  }}
}}
query {{
  repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {{
    {body}
  }}
}}
""".strip()


def build_open_prs_query(owner: str, name: str, limit: int) -> str:
    """Build a single GraphQL query for the most recently updated open PRs."""
    return f"""
query {{
  repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {{
    pullRequests(
      states: OPEN
      first: {max(1, min(limit, 100))}
      orderBy: {{ field: UPDATED_AT, direction: DESC }}
    ) {{
      nodes {{
        number
        title
        state
        isDraft
        mergeStateStatus
        labels(first: 20) {{ nodes {{ name }} }}
        commits(last: 1) {{
          nodes {{
            commit {{
              oid
              statusCheckRollup {{
                contexts(first: 100) {{
                  nodes {{
                    __typename
                    ... on CheckRun {{ name status conclusion }}
                    ... on StatusContext {{ context state }}
                  }}
                }}
              }}
            }}
          }}
        }}
      }}
    }}
  }}
}}
""".strip()


def summarize_pr(node: dict[str, Any]) -> dict[str, Any]:
    """Normalize a GraphQL PullRequest node into a compact status summary."""
    labels = [
        lbl.get("name", "")
        for lbl in (node.get("labels") or {}).get("nodes") or []
        if lbl and lbl.get("name")
    ]
    commit_nodes = (node.get("commits") or {}).get("nodes") or []
    contexts: list[dict[str, Any]] = []
    if commit_nodes:
        rollup = ((commit_nodes[-1] or {}).get("commit") or {}).get("statusCheckRollup")
        if rollup:
            contexts = ((rollup.get("contexts") or {}).get("nodes") or [])

    passed = 0
    pending: list[str] = []
    failed: list[str] = []

    for ctx in contexts:
        if not ctx:
            continue
        typename = ctx.get("__typename")
        if typename == "StatusContext":
            label = ctx.get("context") or "unknown"
            state = (ctx.get("state") or "").upper()
            if state == "SUCCESS":
                passed += 1
            elif state in ("PENDING", "EXPECTED"):
                pending.append(f"{label}({state})")
            else:
                failed.append(f"{label}({state or 'FAILURE'})")
        else:
            label = ctx.get("name") or "unknown"
            status = (ctx.get("status") or "").upper()
            conclusion = (ctx.get("conclusion") or "").upper()
            if status == "COMPLETED":
                if conclusion in PASS_CONCLUSIONS:
                    passed += 1
                else:
                    failed.append(f"{label}({conclusion or 'FAILURE'})")
            else:
                pending.append(f"{label}({status or 'QUEUED'})")

    return {
        "number": node.get("number"),
        "state": node.get("state"),
        "isDraft": bool(node.get("isDraft")),
        "mergeStateStatus": node.get("mergeStateStatus"),
        "labels": labels,
        "pass": passed,
        "pending": pending,
        "failed": failed,
        "title": node.get("title", ""),
    }


def format_summaries(summaries: list[dict[str, Any]]) -> str:
    """Format PR status summaries as compact human-readable lines."""
    lines: list[str] = []
    for item in summaries:
        labels = ",".join(item["labels"])
        draft = " [draft]" if item["isDraft"] else ""
        lines.append(
            f"#{item['number']}{draft} | {item['state']} | "
            f"merge={item['mergeStateStatus']} | labels=[{labels}] | "
            f"pass={item['pass']} pend={len(item['pending'])} fail={len(item['failed'])} | "
            f"{item['title']}"
        )
        if item["failed"]:
            lines.append("   FAIL: " + "; ".join(item["failed"]))
        if item["pending"]:
            lines.append("   PEND: " + "; ".join(item["pending"]))
    return "\n".join(lines)


def _run_graphql(query: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["gh", "api", "graphql", "-f", f"query={query}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "gh api graphql failed")
    return json.loads(proc.stdout)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=DEFAULT_REPO, help="owner/name repository")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--open", action="store_true", help="List open PRs")
    group.add_argument("--prs", help="Comma-separated PR numbers (e.g. 1823,1828,1830)")
    parser.add_argument("--limit", type=int, default=30, help="Max open PRs (default: 30)")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if "/" not in args.repo:
        print(f"ERROR: expected owner/name for --repo, got {args.repo!r}", file=sys.stderr)
        return 2
    owner, name = args.repo.split("/", 1)

    if args.open:
        query = build_open_prs_query(owner, name, args.limit)
        payload = _run_graphql(query)
        nodes = (
            ((payload.get("data") or {}).get("repository") or {}).get("pullRequests") or {}
        ).get("nodes") or []
    else:
        pr_numbers: list[int] = []
        for raw in args.prs.split(","):
            raw = raw.strip().lstrip("#")
            if not raw:
                continue
            pr_numbers.append(int(raw))
        query = build_prs_query(owner, name, pr_numbers)
        payload = _run_graphql(query)
        repo_data = (payload.get("data") or {}).get("repository") or {}
        nodes = [repo_data.get(f"pr_{n}") for n in pr_numbers if repo_data.get(f"pr_{n}")]

    summaries = [summarize_pr(node) for node in nodes if node]
    if args.json:
        print(json.dumps(summaries, indent=2))
    else:
        print(format_summaries(summaries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
