//! Git sync, history/clean workflows (`merge`, `split`, `revert`, `clean`),
//! Stash workflows, and Operation Log (`op log`, `op show`, `op restore`) handlers for [`App`].

use crossterm::event::KeyCode;

use crate::app::{App, Tab};
use crate::client_ext::{GitPullOptions, GitPushOptions, SplitOptions};
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::short_id;
use crate::worker::{CancelSlot, RequestId, RequestKind, WorkerPayload};

impl App {
    /// Returns `true` while a Git remote background request is in flight.
    pub fn is_git_remote_loading(&self) -> bool {
        self.latest_git_remote_req
            .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Cancels any in-flight `ord git` background worker request with immediate user feedback.
    pub fn cancel_git_remote(&mut self) {
        if let Some(id) = self.latest_git_remote_req.take() {
            self.in_flight.remove(&id);
            self.worker.cancel_slot(CancelSlot::GitRemote);
            self.set_info("canceled in-flight Git remote operation");
        } else {
            self.set_info("no Git remote operation in flight");
        }
    }

    /// Dispatches `ord git colocate --json` on the background worker pool.
    pub fn dispatch_git_colocate(&mut self) {
        let id = self.dispatch(RequestKind::GitColocate);
        self.latest_git_remote_req = Some(id);
        self.set_info("running `ord git colocate` in background (Ctrl+x to cancel)...");
    }

    /// Dispatches `ord git sync --json` on the background worker pool.
    pub fn dispatch_git_sync(&mut self) {
        let id = self.dispatch(RequestKind::GitSyncExt);
        self.latest_git_remote_req = Some(id);
        self.set_info("running `ord git sync` in background (Ctrl+x to cancel)...");
    }

    /// Dispatches `ord git fetch --json` on the background worker pool.
    pub fn dispatch_git_fetch(&mut self, remote: Option<String>, prune: bool) {
        let id = self.dispatch(RequestKind::GitFetchExt { remote, prune });
        self.latest_git_remote_req = Some(id);
        self.set_info("running `ord git fetch` in background (Ctrl+x to cancel)...");
    }

    /// Dispatches `ord git pull [--dry-run] --json` on the background worker pool.
    pub fn dispatch_git_pull(&mut self, options: GitPullOptions) {
        let dry_run = options.dry_run;
        let id = self.dispatch(RequestKind::GitPull { options });
        self.latest_git_remote_req = Some(id);
        let label = if dry_run {
            "previewing `ord git pull --dry-run` in background (Ctrl+x to cancel)..."
        } else {
            "running `ord git pull` in background (Ctrl+x to cancel)..."
        };
        self.set_info(label);
    }

    /// Dispatches `ord git push [--dry-run] --json` on the background worker pool.
    pub fn dispatch_git_push(&mut self, options: GitPushOptions) {
        let dry_run = options.dry_run;
        let id = self.dispatch(RequestKind::GitPushOpts { options });
        self.latest_git_remote_req = Some(id);
        let label = if dry_run {
            "previewing `ord git push --dry-run` in background (Ctrl+x to cancel)..."
        } else {
            "running `ord git push` in background (Ctrl+x to cancel)..."
        };
        self.set_info(label);
    }

    /// Opens the Git Sync action picker modal.
    pub fn open_git_menu(&mut self) {
        let items = vec![
            PickerItem {
                label: "Git Sync (`ord git sync`)".to_owned(),
                detail: "Bidirectional sync with colocated .git".to_owned(),
                value: "sync".to_owned(),
            },
            PickerItem {
                label: "Git Fetch (`ord git fetch`)".to_owned(),
                detail: "Fetch remote Git refs in background".to_owned(),
                value: "fetch".to_owned(),
            },
            PickerItem {
                label: "Git Pull (dry-run preview)".to_owned(),
                detail: "Preview `ord git pull --dry-run` before applying".to_owned(),
                value: "pull".to_owned(),
            },
            PickerItem {
                label: "Git Push (dry-run preview)".to_owned(),
                detail: "Preview `ord git push --dry-run` before pushing".to_owned(),
                value: "push".to_owned(),
            },
            PickerItem {
                label: "Git Colocate (dry-run preview)".to_owned(),
                detail: "Preview `ord git colocate --dry-run`".to_owned(),
                value: "colocate".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Git Sync & Remote Operations ".to_owned(),
            subtitle: "All Git commands run off the UI thread (Ctrl+x cancels in-flight calls):"
                .to_owned(),
            items,
            selected: 0,
            action: PickerAction::GitMenu,
        }));
    }

    /// Opens the Stash workflow menu (`push`, `list`, `pop`, `apply`, `drop`).
    pub fn open_stash_menu(&mut self) {
        let items = vec![
            PickerItem {
                label: "Stash Push (`ord stash push`)".to_owned(),
                detail: "Save uncommitted working-copy edits to a stash".to_owned(),
                value: "push".to_owned(),
            },
            PickerItem {
                label: "Stash Pop (dry-run confirm)".to_owned(),
                detail: "Pick a stash to preview, apply, and drop".to_owned(),
                value: "pop".to_owned(),
            },
            PickerItem {
                label: "Stash Apply (dry-run confirm)".to_owned(),
                detail: "Pick a stash to preview and apply while keeping it".to_owned(),
                value: "apply".to_owned(),
            },
            PickerItem {
                label: "Stash Drop (dry-run confirm)".to_owned(),
                detail: "Pick a stash to preview and permanently drop".to_owned(),
                value: "drop".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Stash Workflows ".to_owned(),
            subtitle: "Choose a stash operation (`ord stash --json`):".to_owned(),
            items,
            selected: 0,
            action: PickerAction::StashMenu,
        }));
    }

    fn open_stash_picker(&mut self, op: &str) {
        self.dispatch_modal_read(
            RequestKind::StashList { op: op.to_owned() },
            " Loading Stashes ",
            "Running `ord stash list`...",
        );
    }

    /// Opens a prompt to specify revset(s) for `ord merge --dry-run`.
    pub fn open_merge_prompt(&mut self) {
        let default_target = if self.active_tab == Tab::Log {
            self.selected_log_revision()
                .and_then(|r| {
                    r.branches
                        .first()
                        .cloned()
                        .or_else(|| Some(r.revision.clone()))
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Merge Revisions ",
            "Branch or revset(s) to merge into `@` (one per line):",
            default_target,
            "Enter: Preview `ord merge --dry-run` | Shift+Enter / Ctrl+J: Newline | Esc: Cancel",
            PromptAction::MergeRevsets,
            true,
        )));
    }

    /// Dispatches `ord merge --dry-run --json` on the modal worker pool.
    pub fn preview_merge(&mut self, revsets: Vec<String>) {
        let message = format!("Running `ord merge --dry-run {}`...", revsets.join(" "));
        self.dispatch_modal_read(
            RequestKind::MergeDryRun { revsets },
            " Loading Merge Preview ",
            message,
        );
    }

    /// Opens a prompt to specify paths for `ord split --dry-run`.
    pub fn open_split_prompt(&mut self) {
        let revision = if self.active_tab == Tab::Log {
            self.selected_log_revision()
                .map(|r| r.revision.clone())
                .unwrap_or_else(|| "@".to_owned())
        } else {
            "@".to_owned()
        };
        let default_path = if self.active_tab == Tab::Status {
            self.selected_status_change()
                .map(|c| c.path.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Split Revision ",
            format!(
                "File path(s) to move into first split revision of {} (one per line):",
                short_id(&revision, 12)
            ),
            default_path,
            "Enter: Preview `ord split --dry-run` | Shift+Enter / Ctrl+J: Newline | Esc: Cancel",
            PromptAction::SplitPaths { revision },
            true,
        )));
    }

    /// Dispatches `ord split --dry-run --json` on the modal worker pool.
    pub fn preview_split(&mut self, options: SplitOptions) {
        let preview_opts = SplitOptions {
            dry_run: true,
            ..options
        };
        let message = format!(
            "Running `ord split -r {} --dry-run`...",
            preview_opts.revision.as_deref().unwrap_or("@")
        );
        self.dispatch_modal_read(
            RequestKind::SplitDryRun {
                options: preview_opts,
            },
            " Loading Split Preview ",
            message,
        );
    }

    /// Dispatches `ord revert --dry-run --json` for the selected Log revision (or `@`).
    pub fn preview_revert_selected(&mut self) {
        let rev = if self.active_tab == Tab::Log {
            self.selected_log_revision()
                .map(|r| r.revision.clone())
                .unwrap_or_else(|| "@".to_owned())
        } else {
            "@".to_owned()
        };
        self.preview_revert(vec![rev]);
    }

    /// Dispatches `ord revert --dry-run --json` for `revsets` on the modal worker pool.
    pub fn preview_revert(&mut self, revsets: Vec<String>) {
        let message = format!("Running `ord revert --dry-run {}`...", revsets.join(" "));
        self.dispatch_modal_read(
            RequestKind::RevertDryRun { revsets },
            " Loading Revert Preview ",
            message,
        );
    }

    /// Opens the clean mode picker modal, defaulting to untracked files only (`ignored = false`).
    pub fn open_clean_mode_picker(&mut self) {
        let items = vec![
            PickerItem {
                label: "Clean untracked files only".to_owned(),
                detail: "Preview `ord clean --dry-run` (preserves ignored files)".to_owned(),
                value: "untracked".to_owned(),
            },
            PickerItem {
                label: "Clean untracked and ignored files".to_owned(),
                detail: "Preview `ord clean --dry-run --ignored` (includes ignored files)"
                    .to_owned(),
                value: "ignored".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Clean Working Copy ".to_owned(),
            subtitle: "Choose which files to preview for `ord clean --dry-run`:".to_owned(),
            items,
            selected: 0,
            action: PickerAction::CleanMode,
        }));
    }

    /// Dispatches `ord clean --dry-run [--ignored] --json` on the modal worker pool.
    pub fn preview_clean(&mut self, ignored: bool) {
        let message = if ignored {
            "Running `ord clean --dry-run --ignored`..."
        } else {
            "Running `ord clean --dry-run`..."
        };
        self.dispatch_modal_read(
            RequestKind::CleanDryRun { ignored },
            " Loading Clean Preview ",
            message,
        );
    }

    pub(crate) fn submit_ops_prompt(&mut self, prompt: TextPromptModal) {
        match prompt.action {
            PromptAction::MergeRevsets => {
                let revsets = parse_multiline_items(&prompt.input);
                if revsets.is_empty() {
                    self.set_info("merge canceled: specify at least one branch or revset");
                    return;
                }
                self.preview_merge(revsets);
            }
            PromptAction::SplitPaths { revision } => {
                let paths = parse_multiline_items(&prompt.input);
                if paths.is_empty() {
                    self.set_info("split canceled: specify at least one file path");
                    return;
                }
                self.preview_split(SplitOptions {
                    revision: Some(revision),
                    message: None,
                    paths,
                    dry_run: true,
                });
            }
            PromptAction::StashPushMessage => {
                let trimmed = prompt.input.trim().to_owned();
                let message = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                self.dispatch_write_mutation(
                    RequestKind::StashPush { message },
                    " Stashing Working Copy ",
                    "Running `ord stash push`...",
                );
            }
            _ => {}
        }
    }

    pub(crate) fn submit_ops_picker(&mut self, action: PickerAction, item: PickerItem) {
        match action {
            PickerAction::GitMenu => match item.value.as_str() {
                "sync" => self.dispatch_git_sync(),
                "fetch" => self.dispatch_git_fetch(None, false),
                "pull" => self.dispatch_git_pull(GitPullOptions {
                    dry_run: true,
                    ..GitPullOptions::default()
                }),
                "push" => self.dispatch_git_push(GitPushOptions {
                    dry_run: true,
                    ..GitPushOptions::default()
                }),
                "colocate" => {
                    self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                        title: " Confirm Git Colocate ".to_owned(),
                        header: "Confirm: ord git colocate --json".to_owned(),
                        lines: vec![
                            "Initialize or link `.git` alongside `.ord` (idempotent).".to_owned(),
                        ],
                        confirm_prompt:
                            "Press [y] to execute `ord git colocate --json`, or [n]/[Esc] to cancel."
                                .to_owned(),
                        scroll: 0,
                        action: ConfirmAction::GitColocate,
                    }));
                }
                _ => {}
            },
            PickerAction::StashMenu => match item.value.as_str() {
                "push" => {
                    self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
                        " Stash Push ",
                        "Optional stash message for `ord stash push`:",
                        String::new(),
                        "Enter: Stash working copy | Esc: Cancel",
                        PromptAction::StashPushMessage,
                        false,
                    )));
                }
                "pop" | "apply" | "drop" => self.open_stash_picker(&item.value),
                _ => {}
            },
            PickerAction::StashSelect { op } => {
                let target = item.value;
                match op.as_str() {
                    "pop" => {
                        let msg = format!("Running `ord stash pop --dry-run {target}`...");
                        self.dispatch_modal_read(
                            RequestKind::StashPopDryRun { target },
                            " Loading Stash Pop Preview ",
                            msg,
                        );
                    }
                    "apply" => {
                        let msg = format!("Running `ord stash apply --dry-run {target}`...");
                        self.dispatch_modal_read(
                            RequestKind::StashApplyDryRun { target },
                            " Loading Stash Apply Preview ",
                            msg,
                        );
                    }
                    "drop" => {
                        let msg = format!("Running `ord stash drop --dry-run {target}`...");
                        self.dispatch_modal_read(
                            RequestKind::StashDropDryRun { target },
                            " Loading Stash Drop Preview ",
                            msg,
                        );
                    }
                    _ => {}
                }
            }
            PickerAction::CleanMode => {
                let ignored = item.value == "ignored";
                self.preview_clean(ignored);
            }
            _ => {}
        }
    }

    pub(crate) fn execute_ops_confirm(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::GitColocate => self.dispatch_git_colocate(),
            ConfirmAction::GitPull { mut options } => {
                options.dry_run = false;
                self.dispatch_git_pull(options);
            }
            ConfirmAction::GitPushOpts { mut options } => {
                options.dry_run = false;
                self.dispatch_git_push(options);
            }
            ConfirmAction::Merge { revsets } => {
                let message = format!("Running `ord merge {}`...", revsets.join(" "));
                self.dispatch_write_mutation(
                    RequestKind::Merge { revsets },
                    " Merging Revisions ",
                    message,
                );
            }
            ConfirmAction::Split { options } => {
                let message = format!(
                    "Running `ord split -r {}`...",
                    options.revision.as_deref().unwrap_or("@")
                );
                self.dispatch_write_mutation(
                    RequestKind::Split { options },
                    " Splitting Revision ",
                    message,
                );
            }
            ConfirmAction::Revert { revsets } => {
                let message = format!("Running `ord revert {}`...", revsets.join(" "));
                self.dispatch_write_mutation(
                    RequestKind::Revert { revsets },
                    " Reverting Revisions ",
                    message,
                );
            }
            ConfirmAction::Clean { ignored } => {
                let message = if ignored {
                    "Running `ord clean --force --ignored`..."
                } else {
                    "Running `ord clean --force`..."
                };
                self.dispatch_write_mutation(
                    RequestKind::Clean { ignored },
                    " Cleaning Files ",
                    message,
                );
            }
            ConfirmAction::StashPop { target } => {
                let message = format!("Running `ord stash pop {target}`...");
                self.dispatch_write_mutation(
                    RequestKind::StashPop { target },
                    " Popping Stash ",
                    message,
                );
            }
            ConfirmAction::StashApply { target } => {
                let message = format!("Running `ord stash apply {target}`...");
                self.dispatch_write_mutation(
                    RequestKind::StashApply { target },
                    " Applying Stash ",
                    message,
                );
            }
            ConfirmAction::StashDrop { target } => {
                let message = format!("Running `ord stash drop {target}`...");
                self.dispatch_write_mutation(
                    RequestKind::StashDrop { target },
                    " Dropping Stash ",
                    message,
                );
            }
            _ => {}
        }
    }

    pub(crate) fn handle_ops_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('y') if self.active_tab == Tab::PullRequests => {
                self.request_pr_sync_preview();
            }
            KeyCode::Char('y') => self.open_git_menu(),
            KeyCode::Char('z') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_stash_menu();
            }
            KeyCode::Char('M') if self.active_tab == Tab::PullRequests => {
                self.request_pr_ready_preview();
            }
            KeyCode::Char('M') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_merge_prompt();
            }
            KeyCode::Char('L') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_split_prompt();
            }
            KeyCode::Char('v') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.preview_revert_selected();
            }
            KeyCode::Char('X') if self.active_tab == Tab::Status => {
                self.open_clean_mode_picker();
            }
            _ => {}
        }
    }

    pub(crate) fn handle_git_remote_payload(&mut self, id: RequestId, payload: WorkerPayload) {
        if self.latest_git_remote_req != Some(id) {
            return;
        }
        self.latest_git_remote_req = None;
        match payload {
            WorkerPayload::GitColocate(Ok(data)) => {
                self.invalidate_and_refresh_active();
                self.set_info(format!(
                    "git colocate complete (colocated={}, already_colocated={})",
                    data.colocated, data.already_colocated
                ));
            }
            WorkerPayload::GitSyncExt(Ok(data)) => {
                self.invalidate_and_refresh_active();
                self.set_info(format!(
                    "git sync complete: imported {}, exported {}, updated {} ref(s)",
                    data.imported_commits,
                    data.exported_commits,
                    data.updated_refs.len()
                ));
            }
            WorkerPayload::GitFetchExt(Ok(data)) => {
                self.invalidate_and_refresh_active();
                self.set_info(format!(
                    "git fetch complete: imported {} commit(s), {} parked ref(s)",
                    data.imported_commits,
                    data.parked_refs.len()
                ));
            }
            WorkerPayload::GitPull {
                options,
                result: Ok(plan),
            } if options.dry_run => {
                let mut lines = vec![
                    format!("Action:   {}", plan.action),
                    format!("Remote:   {}", plan.remote),
                    format!("Upstream: {}", plan.upstream),
                ];
                if let Some(branch) = plan.branch.as_deref() {
                    lines.push(format!("Branch:   {branch}"));
                }
                if plan.rebased_count > 0 {
                    lines.push(format!("Would rebase {} revision(s).", plan.rebased_count));
                }
                if !plan.pruned_branches.is_empty() {
                    lines.push(format!(
                        "Would prune branches: {}",
                        plan.pruned_branches.join(", ")
                    ));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Git Pull ".to_owned(),
                    header: format!("Dry-Run Preview: ord git pull ({})", plan.upstream),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord git pull --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::GitPull { options },
                }));
            }
            WorkerPayload::GitPull {
                result: Ok(res), ..
            } => {
                self.invalidate_and_refresh_active();
                self.set_info(format!(
                    "git pull ({}) complete: {}",
                    res.upstream, res.action
                ));
            }
            WorkerPayload::GitPushOpts {
                options,
                result: Ok(plan),
            } if options.dry_run => {
                if plan.up_to_date {
                    self.set_info(format!("git push: already up to date with {}", plan.remote));
                    return;
                }
                let mut lines = vec![
                    format!("Remote: {}", plan.remote),
                    format!("Exported commits: {}", plan.exported_commits),
                ];
                if !plan.refspecs.is_empty() {
                    lines.push(format!("Refspecs: {}", plan.refspecs.join(", ")));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Git Push ".to_owned(),
                    header: format!("Dry-Run Preview: ord git push ({})", plan.remote),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord git push --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::GitPushOpts { options },
                }));
            }
            WorkerPayload::GitPushOpts {
                result: Ok(res), ..
            } => {
                self.invalidate_and_refresh_active();
                self.set_info(format!(
                    "git push to {} complete ({} commit(s) exported)",
                    res.remote, res.exported_commits
                ));
            }
            WorkerPayload::GitColocate(Err(err))
            | WorkerPayload::GitSyncExt(Err(err))
            | WorkerPayload::GitFetchExt(Err(err))
            | WorkerPayload::GitPull {
                result: Err(err), ..
            }
            | WorkerPayload::GitPushOpts {
                result: Err(err), ..
            } => self.set_active_error(&err),
            _ => {}
        }
    }
}

fn parse_multiline_items(input: &str) -> Vec<String> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}
