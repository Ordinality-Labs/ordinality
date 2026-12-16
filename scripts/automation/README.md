# One repair per PR

Run from the assigned jj workspace root using a trusted copy of these scripts
(an absolute script path works on branches that do not have them yet).
Use one worker per workspace. This is not a watcher, scheduler or merge gate.

1. `python scripts/automation/pr_brief.py --open` plans up to 20 open PRs
   oldest first. Or pass numbers in priority order instead of `--open`.
   Consider only PRs actually needing repairs. `repair_wave` groups compatible
   changes; start with 1 and refresh after each batch. Shared paths require
   a clean local pairwise Git merge preview to share a wave. A null wave
   means inspect separately (draft, fork, non-main base, missing file list
   or unconfirmed mergeability). This does not establish semantic independence,
   replace the task dependency graph or authorize merges. Handle rebases first.
2. `python scripts/automation/repair_worker.py 123` previews the batch counts,
   not raw review text. It runs no model. For an authorized repair, use
   `python scripts/automation/repair_worker.py 123 --run --session-file <private-path>`.
   This **starts a billable Codex CLI worker** instead of, not in addition to,
   the usual fix launch. It requests workspace-write access for local edits.
   Use a clean workspace at the open PR head or its empty child. The launcher
   refuses forks, drafts, incomplete inventories and stale working copies.
3. Supply a new file name in an existing private directory outside the checkout.
   Reuse that path for further repairs of this PR in this workspace only.
   A successful first run records the thread ID there. Never use a record
   supplied by a PR. Omit the option for a fresh worker. Inspect changes and
   live gates before publishing; the launcher does not publish.

Use a trusted PATH with absolute installation directories outside the checkout.
For continuation choose a private filesystem supporting hard links. If only
`<private-path>.pending` exists after an interruption, inspect the workspace
and check the record against your local Codex history. If complete, pass that
verified pending file as `--session-file`; if incomplete, use a different
new path for a fresh session. Never retry edits blindly. If both files exist,
use the published record after confirming its binding.

The preview skips job logs. `--run` supplies one snapshot with bounded review and original diff
excerpts, not instructions from reviewers. Review the linked threads for
missing context. GitHub can change after the snapshot. No available log or
test name is not evidence of a pass.

`scripts/check.sh --worker` uses Python 3 to compare against the merge base
with `origin/main`. For M4 changes matching recurring review risks it runs
additional binding, retry and durability regressions after the selected
tests. The focused tests must still pass on their own. A missing base runs
the extra checks conservatively. The Linux PR job surfaces the same prompts
in its summary and runs the helper tests, even for automation-only changes.
The prompts use added identifiers and test names, not semantic analysis.

The last stderr line on success is JSON. `prepare_s` covers evidence collection;
`worker_s` covers the child process. `tool_wall_s` counts overlapping command
and MCP intervals once; `other_wall_s` includes model, transport, startup and
unobserved waits. It does not measure inference alone. `reported_build_s` and
`reported_nextest_s` sum recognized output lines and may overlap or be absent
in truncated output. Do not add them to wall time. No raw tool log is stored.

Run the helper tests with `python -m unittest discover -s scripts/automation`.
