"""Stub `gh api` installer for CI-scope unit tests."""

from pathlib import Path
import shutil
import sys
from collections.abc import Callable


def install_gh_json_stub(
    tmp_root: Path,
    write_executable: Callable[[Path, str], None],
) -> tuple[Path, Path, Path]:
    bin_dir = tmp_root / f"gh_bin_{len(list(tmp_root.iterdir()))}"
    bin_dir.mkdir()
    config_path = bin_dir / "config.json"
    log_path = bin_dir / "calls.log"
    jq_bin = shutil.which("jq")
    if jq_bin and shutil.which("sh"):
        write_executable(
            bin_dir / "gh",
            f"""#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "api" ]; then
    exit 2
fi
endpoint="$2"
shift 2
jq_expr=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--jq" ] && [ "$#" -ge 2 ]; then
        jq_expr="$2"
        shift 2
    else
        shift
    fi
done
if [ -n "${{GH_API_LOG:-}}" ]; then
    printf '%s\\n' "$endpoint" >> "$GH_API_LOG"
fi
if [ -n "$jq_expr" ]; then
    exec "{jq_bin}" -r --arg __gh_ep "$endpoint" "((to_entries | map(select(.key as \\$__gh_k | \\$__gh_ep | startswith(\\$__gh_k))) | sort_by(.key | length) | reverse | .[0].value) // null) as \\$__gh_entry | if \\$__gh_entry == null then (\\"\\" | halt_error(1)) elif ((\\$__gh_entry.exit_code // 0) != 0) then (\\"\\" | halt_error((\\$__gh_entry.exit_code | tonumber))) else ((\\$__gh_entry.json // {{}}) | ($jq_expr)) end" "$GH_API_CONFIG"
else
    exec "{jq_bin}" -r --arg __gh_ep "$endpoint" '((to_entries | map(select(.key as $__gh_k | $__gh_ep | startswith($__gh_k))) | sort_by(.key | length) | reverse | .[0].value) // null) as $__gh_entry | if $__gh_entry == null then ("" | halt_error(1)) elif (($__gh_entry.exit_code // 0) != 0) then ("" | halt_error(($__gh_entry.exit_code | tonumber))) else ($__gh_entry.json // {{}}) end' "$GH_API_CONFIG"
fi
""",
        )
        return bin_dir, config_path, log_path

    stub_py = bin_dir / "gh_stub.py"
    stub_py.write_text(
        """import json
import os
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
log_path = os.environ.get("GH_API_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(endpoint + "\\n")

with open(os.environ["GH_API_CONFIG"], "r", encoding="utf-8") as handle:
    config = json.load(handle)

entry = None
for key, value in sorted(config.items(), key=lambda kv: len(kv[0]), reverse=True):
    if endpoint.startswith(key):
        entry = value
        break

if entry is None:
    sys.exit(1)

exit_code = entry.get("exit_code", 0)
if exit_code != 0:
    sys.exit(exit_code)

payload = entry.get("json", {})
if "workflow_runs" in payload:
    run_id = os.environ.get("CURRENT_RUN_ID", "")
    eligible = [
        run
        for run in (payload.get("workflow_runs") or [])
        if run.get("event") != "pull_request"
        and str(run.get("id", "")) != run_id
        and run.get("head_sha")
        and run.get("conclusion") != "cancelled"
    ]
    latest = eligible[0] if eligible else {}
    green = next((r["head_sha"] for r in eligible if r.get("conclusion") == "success"), "")
    sys.stdout.write(
        f"{latest.get('id', '')}|{latest.get('conclusion') or ''}|{latest.get('head_sha') or ''}|{green}\\n"
    )
elif "jobs" in payload:
    jobs = payload.get("jobs") or []
    total_count = payload.get("total_count", len(jobs))
    sys.stdout.write(f"__META__|{len(jobs)}|{total_count}\\n")
    for job in jobs:
        if (job.get("status") or "") != "completed" or job.get("conclusion") not in ("success", "skipped", "neutral"):
            sys.stdout.write(f"{job.get('name') or ''}\\n")
elif endpoint.startswith("repos/") and "/compare/" in endpoint:
    status, files, commits = payload.get("status") or "", payload.get("files") or [], payload.get("commits") or []
    bkey = "base_commit" if os.environ.get("EVENT_NAME") == "push" else "merge_base_commit"
    btree = (((payload.get(bkey) or {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    htree = (((commits[-1] if commits else {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    sys.stdout.write(f"__META__|{status}|{len(files)}|{btree}|{htree}\\n")
    if os.environ.get("EVENT_NAME") != "push" or status == "ahead":
        sys.stdout.writelines(f"{i.get('filename') or ''}\\t{i.get('previous_filename') or ''}\\n" for i in files)
""",
        encoding="utf-8",
    )
    write_executable(
        bin_dir / "gh",
        f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
    )
    return bin_dir, config_path, log_path
