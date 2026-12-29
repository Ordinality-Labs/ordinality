# M9c-1 hooks gap list (SCRUM-349, AC-14)

Baseline: jj's `docs/git-compatibility.md` says "Hooks: No". jj runs no
Git hooks and offers no native hook. So every row below is a hook feature
that `ord` on `origin/main` (2440142b) has and jj does not. Status:
**covered** = a named test proves it, **follow-up** = not built and not
proven, **not needed** = out of M9 scope.

| # | Hook feature | jj | main (code) | Proof | Status |
|---|---|---|---|---|---|
| 1 | Native pre-save hook `.ord/hooks/pre-save` | no | `hooks.rs` `run_pre_save` | `native_pre_save_hook_runs_before_write_lock_and_formats_before_snapshot` | covered |
| 2 | Hook set in config (`pre_save_hook`), can be unset | no | `hooks.rs` config path | `configured_pre_save_hook_runs_and_can_be_unset` | covered |
| 3 | Hook runs before the write lock; hook may run read-only `ord` | no | `hooks.rs` ordering | `native_pre_save_hook_runs_before_write_lock_...` | covered |
| 4 | Failing hook aborts save; op log unchanged | no | `hooks.rs` error path | `failing_pre_save_hook_aborts_save_and_leaves_oplog_unchanged` | covered |
| 5 | Human `--no-verify` skips hooks with a warning | no | `save` flag | `human_no_verify_skips_hooks_with_warning` | covered |
| 6 | Agent `--no-verify` refused; agent runs hooks | no | agent gate | `agent_runs_hooks_with_scrubbed_key_and_refuses_no_verify` | covered |
| 7 | Agent key scrubbed from hook env; `ORD_SIGNER_KIND`, `ORD_REPO_ROOT` set | no | `prepare_hook_command` | `agent_runs_hooks_with_scrubbed_key_...`; unit `configured_hook_scrubs_agent_env_and_sets_metadata` | covered |
| 8 | Hooks run at repo root under `-C` and `-R` | no | `hooks.rs` cwd | `hooks_run_at_repo_root_under_c_and_r_invocations` | covered |
| 9 | FIFO and broken-symlink hooks refused, no hang | no | `inspect_hook_file` | `broken_symlink_and_fifo_hooks_are_refused_without_hanging` (`#[cfg(unix)]`); unit `non_regular_hook_files_are_refused` (runs on Windows) | covered on Unix; the integration test does not run on Windows |
| 10 | Git `pre-commit` bridge, opt-in, colocated repos only | no | `resolve_git_pre_commit_hook` | `colocated_git_pre_commit_bridge_is_opt_in_and_respects_core_hooks_path` | covered |
| 11 | Honors `core.hooksPath`, including disabled | no | `resolve_git_pre_commit_hook` | `colocated_git_pre_commit_bridge_...`; unit `git_pre_commit_resolution_respects_core_hooks_path_and_default_fallback` | covered |
| 11a | Synthetic temporary `GIT_INDEX_FILE` for bridged Git `pre-commit` hooks (seeded from `HEAD` or empty tree when unborn; `.git/index` untouched; RAII cleanup) | no | `hooks/staged.rs` `SyntheticGitIndex`, `run_pre_save_with_changes` | `colocated_git_pre_commit_sees_synthetic_index_and_changed_files_across_save_modes`, `colocated_apply_save_populates_synthetic_index_and_aborts_cleanly_on_hook_failure`, `colocated_save_activates_githooks_pre_commit_scope_detection`; unit `pre_save_exports_changed_files_manifest_and_synthetic_git_index_and_cleans_up` | covered |
| 11b | Changed-files manifest exported via `ORD_CHANGED_FILES_FILE` to native `.ord/hooks/pre-save`, configured `pre_save_hook`, and bridged Git `pre-commit` hooks (sorted, newline-delimited repo-relative paths; RAII cleanup) | no | `hooks/staged.rs` `TempChangedFilesManifest`, `PreSaveChanges` | `colocated_git_pre_commit_sees_synthetic_index_and_changed_files_across_save_modes`, `colocated_apply_save_populates_synthetic_index_and_aborts_cleanly_on_hook_failure`; unit `pre_save_exports_changed_files_manifest_and_synthetic_git_index_and_cleans_up` | covered |
| 12 | Windows `.cmd` hook | no | `platform_hook_candidates` | `write_executable_hook` Windows branch (`pre-save.cmd`) in the pre-save test; runs on native Windows only | covered on Windows |
| 13 | Windows `.bat` hook | no | `platform_hook_candidates` | none | follow-up |
| 14 | Windows `.exe` hook | no | `platform_hook_candidates` | none | follow-up |
| 15 | Shebang script run through `sh.exe` on Windows | no | `has_shebang`, `find_windows_sh` | none (Windows tests use `.cmd`, not shebang files) | follow-up |
| 16 | `post-save` hook | no | absent | n/a | follow-up (not built) |
| 17 | `pre-push` hook | no | absent | n/a | follow-up (not built) |
| 18 | `post-merge` hook | no | absent | n/a | follow-up (not built) |
| 19 | `commit-msg` and `prepare-commit-msg` bridge | no | absent (bridge runs `pre-commit` only) | n/a | follow-up (not built) |
| 20 | Hook timeout | no | absent (`hooks.rs` has no timeout) | n/a | follow-up (not built) |
| 21 | Pre-commit bridge on a plain `.git` repo without colocation | no | colocation required | n/a | not needed (documented limit) |

## Follow-ups

Rows 13 to 15 need tests before the Windows box in SCRUM-349 can be
ticked in full. Rows 16 to 20 are optional extras that D3 left out of M9.
No Jira task holds them. Open one small follow-up if Dan wants them.

## Evidence run

- Native Windows, 2026-12-22, toolchain stable-x86_64-pc-windows-msvc:
  `cargo test --locked -p pqvcs-cli --test cli_core_integration cli_hooks`
  gave 7 passed, 0 failed. The eighth test is Unix-only (row 9).
- Native Windows: `cargo test --locked -p pqvcs-cli --lib hooks` gave
  3 passed, 0 failed.
- Not run: Linux, the `FROZEN` checks, and `cargo clippy` (docs-only PR).
- No code changed in this PR. Docs only.
