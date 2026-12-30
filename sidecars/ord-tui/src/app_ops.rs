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
                label: "Stash Pop (`ord stash pop`)".to_owned(),
                detail: "Pick a stash to apply and drop".to_owned(),
                value: "pop".to_owned(),
            },
            PickerItem {
                label: "Stash Apply (`ord stash apply`)".to_owned(),
                detail: "Pick a stash to apply while keeping it".to_owned(),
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
        match self.client.stash_list() {
            Ok(data) => {
                if data.stashes.is_empty() {
                    self.set_info("no stashes found");
                    return;
                }
                let items: Vec<PickerItem> = data
                    .stashes
                    .iter()
                    .map(|s| {
                        let label = s.label.clone().unwrap_or_else(|| s.name.clone());
                        let detail = if s.message.is_empty() {
                            short_id(s.revision.as_deref().unwrap_or("-"), 8).to_owned()
                        } else {
                            s.message.clone()
                        };
                        PickerItem {
                            label,
                            detail,
                            value: s.name.clone(),
                        }
                    })
                    .collect();
                self.modal = Some(ActiveModal::Picker(PickerModal {
                    title: format!(" Select Stash ({op}) "),
                    subtitle: format!("Choose a stash for `ord stash {op}`:"),
                    items,
                    selected: 0,
                    action: PickerAction::StashSelect { op: op.to_owned() },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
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
            "Branch or revset(s) to merge into `@` (space-separated):",
            default_target,
            "Enter: Preview `ord merge --dry-run` | Esc: Cancel",
            PromptAction::MergeRevsets,
            false,
        )));
    }

    /// Runs `ord merge --dry-run --json` and opens a confirmation modal.
    pub fn preview_merge(&mut self, revsets: Vec<String>) {
        match self.client.merge(&revsets, None, true) {
            Ok(plan) => {
                if plan.up_to_date {
                    self.set_info("already up to date (nothing to merge)");
                    return;
                }
                let mut lines = Vec::new();
                if let Some(summary) = plan.summary.as_deref() {
                    lines.push(summary.to_owned());
                }
                if !plan.conflicts.is_empty() {
                    let count: usize = plan.conflicts.iter().map(|c| c.paths.len()).sum();
                    lines.push(format!("Warning: merge would produce {count} conflict(s)."));
                }
                for wc in &plan.working_copy_changes {
                    lines.push(format!("  - [{}] {}", wc.action, wc.path));
                }
                if lines.is_empty() {
                    lines.push(format!("Merge {} into `@`.", revsets.join(", ")));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Merge ".to_owned(),
                    header: format!("Dry-Run Preview: ord merge {}", revsets.join(" ")),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord merge --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Merge { revsets },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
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
                "File path(s) to move into first split revision of {} (space-separated):",
                short_id(&revision, 12)
            ),
            default_path,
            "Enter: Preview `ord split --dry-run` | Esc: Cancel",
            PromptAction::SplitPaths { revision },
            false,
        )));
    }

    /// Runs `ord split --dry-run --json` and opens a confirmation modal.
    pub fn preview_split(&mut self, options: SplitOptions) {
        let preview_opts = SplitOptions {
            dry_run: true,
            ..options.clone()
        };
        match self.client.split(&preview_opts) {
            Ok(plan) => {
                let mut lines = vec![
                    format!("Target change: {}", plan.target_change_prefix),
                    format!(
                        "First revision:  {} ({})",
                        plan.first_change_prefix, plan.first_revision_prefix
                    ),
                    format!(
                        "Second revision: {} ({})",
                        plan.second_change_prefix, plan.second_revision_prefix
                    ),
                    format!("Paths: {}", options.paths.join(", ")),
                ];
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Warning: {} replayed revision(s) would conflict.",
                        plan.conflicts.len()
                    ));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Split ".to_owned(),
                    header: format!(
                        "Dry-Run Preview: ord split -r {}",
                        options.revision.as_deref().unwrap_or("@")
                    ),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord split --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Split {
                        options: SplitOptions {
                            dry_run: false,
                            ..options
                        },
                    },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    /// Runs `ord revert --dry-run --json` for the selected Log revision (or `@`) and opens confirmation modal.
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

    /// Runs `ord revert --dry-run --json` for `revsets` and opens a confirmation modal.
    pub fn preview_revert(&mut self, revsets: Vec<String>) {
        match self.client.revert(&revsets, true) {
            Ok(plan) => {
                let mut lines = Vec::new();
                for s in &plan.summary {
                    lines.push(format!("  - {s}"));
                }
                if !plan.conflicts.is_empty() {
                    let count: usize = plan.conflicts.iter().map(|c| c.paths.len()).sum();
                    lines.push(format!(
                        "Warning: revert would produce {count} conflict(s)."
                    ));
                }
                for wc in &plan.working_copy_changes {
                    lines.push(format!("  - [{}] {}", wc.action, wc.path));
                }
                if lines.is_empty() {
                    lines.push(format!("Revert revision(s): {}", revsets.join(", ")));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Revert ".to_owned(),
                    header: format!("Dry-Run Preview: ord revert {}", revsets.join(" ")),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord revert --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Revert { revsets },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    /// Runs `ord clean --dry-run --ignored --json` and opens a confirmation modal before deleting files.
    pub fn preview_clean(&mut self) {
        match self.client.clean(true, true) {
            Ok(plan) => {
                if plan.paths.is_empty() {
                    self.set_info("nothing to clean (no ignored/untracked files)");
                    return;
                }
                let mut lines = vec![format!(
                    "Would permanently remove {} path(s):",
                    plan.paths.len()
                )];
                for c in &plan.paths {
                    lines.push(format!("  - [{}] {} ({} B)", c.kind, c.path, c.bytes));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Clean Files ".to_owned(),
                    header: "Dry-Run Preview: ord clean --force --ignored".to_owned(),
                    lines,
                    confirm_prompt:
                        "Press [y] to permanently delete listed files, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Clean,
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn submit_ops_prompt(&mut self, prompt: TextPromptModal) {
        let trimmed = prompt.input.trim().to_owned();
        match prompt.action {
            PromptAction::MergeRevsets => {
                let revsets: Vec<String> = trimmed.split_whitespace().map(str::to_owned).collect();
                if revsets.is_empty() {
                    self.set_info("merge canceled: specify at least one branch or revset");
                    return;
                }
                self.preview_merge(revsets);
            }
            PromptAction::SplitPaths { revision } => {
                let paths: Vec<String> = trimmed.split_whitespace().map(str::to_owned).collect();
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
                let msg = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.as_str())
                };
                match self.client.stash_push(msg, false) {
                    Ok(res) => {
                        let name = res.name.as_deref().unwrap_or("stash");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("stashed working copy as {name}"));
                    }
                    Err(err) => self.set_active_error(&err),
                }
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
            PickerAction::StashSelect { op } => match op.as_str() {
                "pop" => match self.client.stash_pop(Some(&item.value), false) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("popped stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                },
                "apply" => match self.client.stash_apply(Some(&item.value), false) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("applied stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                },
                "drop" => match self.client.stash_drop(Some(&item.value), true) {
                    Ok(plan) => {
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Drop Stash ".to_owned(),
                            header: format!("Dry-Run Preview: ord stash drop {}", plan.label),
                            lines: vec![
                                format!("Would drop stash `{}` ({}).", plan.label, item.value),
                                "This removes the stash entry from the stash list.".to_owned(),
                            ],
                            confirm_prompt:
                                "Press [y] to execute `ord stash drop --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::StashDrop { target: item.value },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                },
                _ => {}
            },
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
            ConfirmAction::Merge { revsets } => match self.client.merge(&revsets, None, false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "merged {} (op {})",
                        revsets.join(", "),
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Split { options } => match self.client.split(&options) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "split {} into {} + {} (op {})",
                        res.target_change_prefix,
                        res.first_change_prefix,
                        res.second_change_prefix,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Revert { revsets } => match self.client.revert(&revsets, false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "reverted {} (op {})",
                        revsets.join(", "),
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Clean => match self.client.clean(false, true) {
                Ok(res) => {
                    self.invalidate_and_refresh_active();
                    self.set_info(format!("cleaned {} path(s)", res.removed));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::StashDrop { target } => {
                match self.client.stash_drop(Some(&target), false) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("dropped stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                }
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
                self.preview_clean();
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
