#!/usr/bin/env python3
"""Read-only PR repair briefs. Emit JSON, never dispatch, approve or merge."""

import argparse
import json
import re
import subprocess
import sys
from itertools import combinations

from installed_tool import installed_tool


FIELDS = """
fragment Brief on PullRequest {
  number url state isDraft isCrossRepository headRefOid baseRefOid baseRefName mergeable reviewDecision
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
    if not numbers:
        fields = """pullRequests(first:20, states:OPEN, orderBy:{field:CREATED_AT,direction:ASC}) {
          pageInfo { hasNextPage } nodes { ...Brief } }"""
    query = (
        "query($owner:String!, $name:String!) { repository(owner:$owner, name:$name) {"
        + fields + "} } " + FIELDS.replace("...CommentContext", "bodyText diffHunk" if context else "")
    )
    result = subprocess.run(
        [installed_tool("gh"), "api", "graphql", "-F", "owner={owner}", "-F", "name={repo}", "-f", "query=" + query],
        stdout=subprocess.PIPE, timeout=30, check=True,
    )
    response = json.loads(result.stdout)
    if response.get("errors"):
        raise ValueError("incomplete GitHub response")
    repo = response["data"]["repository"]
    if not numbers:
        if repo["pullRequests"]["pageInfo"]["hasNextPage"]:
            sys.exit("More than 20 open PRs; select a batch by number")
        return repo["pullRequests"]["nodes"]
    prs = [repo[f"pr{n}"] for n in numbers]
    if not all(pr and pr["number"] == n for n, pr in zip(numbers, prs, strict=False)):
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
                    "check_run": "detailsUrl" in check,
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


def clean_pairs(pairs):
    """Batch overlapping heads without checking out or modifying any branch."""
    if not pairs:
        return set()
    lines = "".join(f"{a['headRefOid']} {b['headRefOid']}\n" for a, b in pairs)
    try:
        result = subprocess.run(
            [installed_tool("git"), "merge-tree", "--stdin", "--name-only", "--no-messages"],
            input=lines.encode(), capture_output=True, timeout=15, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    # Each NUL-delimited record starts with 1 for a clean merge or 0 for
    # conflicts. Old Git, missing objects or incomplete output: keep overlaps apart.
    records = result.stdout.split(b"\0\0")
    if len(records) != len(pairs) + 1 or records[-1]:
        return set()
    return {(a["number"], b["number"]) for (a, b), record in zip(pairs, records, strict=False)
            if re.fullmatch(rb"1\0[0-9a-f]{40}", record)}


def briefs(prs):
    paths = {pr["number"]: {f["path"] for f in pr["files"]["nodes"]}
             for pr in prs if pr["state"] == "OPEN"}
    candidates = [pr for pr in prs if pr["state"] == "OPEN" and not pr["isDraft"]
                  and not pr["isCrossRepository"] and pr["baseRefName"] == "main"
                  and pr["mergeable"] == "MERGEABLE" and not pr["files"]["pageInfo"]["hasNextPage"]]
    pairs = [(a, b) for a, b in combinations(candidates, 2)
             if paths[a["number"]] & paths[b["number"]]]
    clean = clean_pairs(pairs)
    waves = {}
    for pr in candidates:
        n = pr["number"]
        blocked = {wave for other, wave in waves.items()
                   if paths[other] & paths[n] and (other, n) not in clean}
        waves[n] = next(w for w in range(1, len(waves) + 2) if w not in blocked)
    for pr in prs:
        item = brief(pr)
        number = pr["number"]
        item["repair_wave"] = waves.get(number)
        item["overlap"] = {
            other: sorted(shared) for other, files in paths.items()
            if other != number and (shared := files & paths.get(number, set()))
        }
        yield item


def failed_tests(item):
    """Extract test identifiers only, never copy raw CI logs into worker prompts."""
    for failure in item["failures"]:
        failure["tests"] = None
        match = re.fullmatch(r"https://github\.com/[^/]+/[^/]+/actions/runs/(\d+)/job/(\d+)",
                             failure["url"] or "")
        if not match or not failure["check_run"]:
            continue
        run_id, job_id = match.groups()
        try:
            # Check URLs are supplied by integrations. Bind the job to the
            # current repository, workflow run and exact revision before reading logs.
            gh = installed_tool("gh")
            job = json.loads(subprocess.check_output(
                [gh, "api", "repos/{owner}/{repo}/actions/jobs/" + job_id], timeout=15,
            ))
            if (not isinstance(job, dict) or str(job.get("id")) != job_id
                    or str(job.get("run_id")) != run_id or job.get("head_sha") != item["head"]
                    or job.get("html_url") != failure["url"] or job.get("name") != failure["check"]):
                continue
            result = subprocess.run(
                [gh, "run", "view", "--job", job_id, "--log-failed"],
                stdout=subprocess.PIPE, timeout=45, check=True,
            )
        except (ValueError, subprocess.SubprocessError):
            continue
        # gh can render ESC as literal ^[ in PowerShell job logs.
        log = re.sub(r"(?:\x1b|\^\[)\[[0-9;]*m", "", result.stdout.decode(errors="replace"))
        failure["tests"] = sorted(set(re.findall(
            r"\bFAIL[ \t]+\[[^\]\n]*\][ \t]+(?:\( *\d+/\d+\)[ \t]+)?([\w:-]+ [\w:]+)[ \t]*\r?$",
            log, re.MULTILINE,
        )))


def conflict_paths(base, head):
    """Preview the exact PR pair without touching the index or working copy."""
    result = subprocess.run(
        [installed_tool("git"), "merge-tree", "--write-tree", "--name-only", "--no-messages", "-z", base, head],
        capture_output=True, timeout=20,
                             check=False,
    )
    # A stale checkout may lack either commit. Never report that as conflict-free.
    if result.returncode != 1:
        return None
    paths = result.stdout.decode(errors="replace").split("\0")[1:]
    return [p for p in paths if p] or None


def repair_packet(pr, *, diagnostics=True):
    """One head, one batch. Keep review text and code out of normal brief output."""
    item = brief(pr)
    item["packages"] = sorted({
        match[1] for file in pr["files"]["nodes"]
        if (match := re.match(r"^crates/(pqvcs-[a-z0-9-]+)/", file["path"]))
    })
    if not diagnostics:
        return item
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
    return item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int, nargs="*", help="PR numbers in dispatch priority order")
    parser.add_argument("--open", action="store_true", help="plan all open PRs, oldest first")
    parser.add_argument("--failed-tests", action="store_true", help="also inspect failed Actions jobs")
    args = parser.parse_args()
    numbers = list(dict.fromkeys(args.pr))
    if args.open == bool(numbers) or len(numbers) > 20 or any(n < 1 for n in numbers):
        parser.error("supply --open or 1 to 20 positive PR numbers")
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
