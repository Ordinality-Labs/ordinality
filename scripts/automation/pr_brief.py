#!/usr/bin/env python3
"""Read-only PR repair briefs. Emit JSON, never dispatch, approve or merge."""

import argparse
import json
import re
import subprocess
import sys


FIELDS = """
fragment Brief on PullRequest {
  number url state isDraft isCrossRepository headRefOid baseRefOid mergeable reviewDecision
  files(first:100) { pageInfo { hasNextPage } nodes { path } }
  reviewThreads(first:100) {
    pageInfo { hasNextPage }
    nodes { isResolved isOutdated path line comments(first:1) { nodes { url ...CommentContext } } }
  }
  statusCheckRollup {
    state contexts(first:100) {
      pageInfo { hasNextPage }
      nodes {
        ... on CheckRun { name status conclusion detailsUrl }
        ... on StatusContext { context state targetUrl }
      }
    }
  }
}
"""


def fetch(numbers, *, context=False):
    fields = "\n".join(f"pr{n}: pullRequest(number:{n}) {{ ...Brief }}" for n in numbers)
    query = (
        "query($owner:String!, $name:String!) { repository(owner:$owner, name:$name) {"
        + fields + "} } " + FIELDS.replace("...CommentContext", "bodyText diffHunk" if context else "")
    )
    result = subprocess.run(
        ["gh", "api", "graphql", "-F", "owner={owner}", "-F", "name={repo}", "-f", "query=" + query],
        stdout=subprocess.PIPE, timeout=30, check=True,
    )
    response = json.loads(result.stdout)
    if response.get("errors"):
        raise ValueError("incomplete GitHub response")
    repo = response["data"]["repository"]
    prs = [repo[f"pr{n}"] for n in numbers]
    if not all(pr and pr["number"] == n for n, pr in zip(numbers, prs)):
        raise ValueError("missing pull request")
    return prs


def brief(pr):
    rollup = pr["statusCheckRollup"]
    incomplete = [key for key in ("files", "reviewThreads") if pr[key]["pageInfo"]["hasNextPage"]]
    failures = []
    pending = 0
    if rollup:
        contexts = rollup["contexts"]
        if contexts["pageInfo"]["hasNextPage"]:
            incomplete.append("checks")
        for check in contexts["nodes"]:
            state = check.get("conclusion") or check.get("state") or check["status"]
            if state in ("QUEUED", "PENDING", "WAITING", "IN_PROGRESS", "REQUESTED", "EXPECTED"):
                pending += 1
            elif state not in ("SUCCESS", "SKIPPED", "NEUTRAL"):
                failures.append({
                    "check": check.get("name") or check["context"],
                    "state": state,
                    "url": check.get("detailsUrl") or check.get("targetUrl"),
                })
    threads = [
        {"path": t["path"], "line": t["line"], "outdated": t["isOutdated"],
         "url": next((c["url"] for c in t["comments"]["nodes"]), None)}
        for t in pr["reviewThreads"]["nodes"] if not t["isResolved"]
    ]
    return {
        "pr": pr["number"], "state": pr["state"], "draft": pr["isDraft"],
        "head": pr["headRefOid"], "base": pr["baseRefOid"], "mergeable": pr["mergeable"],
        "checks": rollup["state"] if rollup else "UNKNOWN", "pending": pending,
        "failures": sorted(failures, key=lambda f: (f["check"], f["url"] or "")),
        "decision": pr["reviewDecision"], "unresolved": threads,
        "incomplete": incomplete,
    }


def briefs(prs):
    # Same-file edits are an early warning, not proof of a conflict.
    paths = {pr["number"]: {f["path"] for f in pr["files"]["nodes"]}
             for pr in prs if pr["state"] == "OPEN"}
    for pr in prs:
        item = brief(pr)
        number = pr["number"]
        item["overlap"] = {
            other: sorted(shared) for other, files in paths.items()
            if other != number and (shared := files & paths.get(number, set()))
        }
        yield item


def failed_tests(item):
    """Extract test identifiers only, never copy raw CI logs into worker prompts."""
    for failure in item["failures"]:
        match = re.fullmatch(r"https://github\.com/[^/]+/[^/]+/actions/runs/\d+/job/(\d+)",
                             failure["url"] or "")
        if not match:
            continue
        try:
            result = subprocess.run(
                ["gh", "run", "view", "--job", match[1], "--log-failed"],
                stdout=subprocess.PIPE, timeout=45, check=True,
            )
        except subprocess.SubprocessError:
            failure["tests"] = None
            continue
        log = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout.decode(errors="replace"))
        failure["tests"] = sorted(set(re.findall(
            r"\bFAIL[ \t]+\[[^\]\n]*\][ \t]+(?:\( *\d+/\d+\)[ \t]+)?([\w:-]+ [\w:]+)[ \t]*\r?$",
            log, re.MULTILINE,
        )))


def conflict_paths(base, head):
    """Preview the exact PR pair without touching the index or working copy."""
    result = subprocess.run(
        ["git", "merge-tree", "--write-tree", "--name-only", "--no-messages", "-z", base, head],
        capture_output=True, timeout=20,
    )
    # A stale checkout may lack either commit. Never report that as conflict-free.
    if result.returncode != 1:
        return None
    paths = result.stdout.decode(errors="replace").split("\0")[1:]
    return [p for p in paths if p] or None


def repair_packet(pr):
    """One head, one batch. Keep review text and code out of normal brief output."""
    item = brief(pr)
    if item["mergeable"] == "CONFLICTING":
        item["conflict_paths"] = conflict_paths(item["base"], item["head"])
    failed_tests(item)
    comments = {
        c["url"]: c for t in pr["reviewThreads"]["nodes"]
        if not t["isResolved"] and not t["isOutdated"] for c in t["comments"]["nodes"]
    }
    # Preserve links to every thread even when the excerpt budget runs out.
    remaining = 16000
    for thread in item["unresolved"]:
        comment = comments.get(thread["url"])
        if comment and remaining:
            text = comment["bodyText"][:min(1000, remaining)]
            remaining -= len(text)
            hunk = comment["diffHunk"][-600:][:remaining]
            remaining -= len(hunk)
            thread.update(review_excerpt=text, original_diff_excerpt=hunk)
    item["packages"] = sorted({
        match[1] for file in pr["files"]["nodes"]
        if (match := re.match(r"^crates/(pqvcs-[a-z0-9-]+)/", file["path"]))
    })
    return item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int, nargs="+", help="PR numbers in the current repository")
    parser.add_argument("--failed-tests", action="store_true", help="also inspect failed Actions jobs")
    args = parser.parse_args()
    numbers = list(dict.fromkeys(args.pr))
    if min(numbers) < 1 or len(numbers) > 20:
        parser.error("supply 1 to 20 positive PR numbers")
    items = list(briefs(fetch(numbers)))
    for item in items:
        if item["mergeable"] == "CONFLICTING":
            item["conflict_paths"] = conflict_paths(item["base"], item["head"])
        if args.failed_tests:
            failed_tests(item)
    print(json.dumps(items))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"PR snapshot unavailable ({type(error).__name__}); recheck before taking action")
