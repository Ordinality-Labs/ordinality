# One repair per PR

Run from the assigned jj workspace root using a trusted copy of these scripts
(an absolute script path works on branches that do not have them yet).
Use one worker per workspace. This is not a watcher, scheduler or merge gate.

1. `python scripts/automation/pr_brief.py 123 124 --failed-tests` checks multiple
   PRs for overlapping paths, failures and open threads. Shared paths alone
   do not imply conflicts. If rebasing, handle that first; see `AGENTS.md`.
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

The worker receives one snapshot with bounded review and original diff
excerpts, not instructions from reviewers. Review the linked threads for
missing context. GitHub can change after the snapshot. No available log or
test name is not evidence of a pass.

The last stderr line on success is JSON. `prepare_s` covers evidence collection;
`worker_s` covers the child process. `tool_wall_s` counts overlapping command
and MCP intervals once; `other_wall_s` includes model, transport, startup and
unobserved waits. It does not measure inference alone. `reported_build_s` and
`reported_nextest_s` sum recognized output lines and may overlap or be absent
in truncated output. Do not add them to wall time. No raw tool log is stored.

Run the helper tests with `python -m unittest discover -s scripts/automation`.
