//! Git sync, history/clean workflows (`merge`, `split`, `revert`, `clean`),
//! Stash workflows, and Operation Log (`op log`, `op show`, `op restore`) handlers for [`App`].

use crate::app::{App, Tab};
use crate::client::ClientError;
use crate::client_ext::SplitOptions;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::short_id;
use crate::model_ext::GitColocateData;
use crate::worker::{RequestId, RequestKind};

impl App {
    /// Dispatches `ord git colocate --json` under the write mutation lock.
    pub fn dispatch_git_colocate(&mut self) {
        self.dispatch_write_mutation(
            RequestKind::GitColocate,
            " Colocating Git Bridge ",
            "Running `ord git colocate`...",
        );
    }

    pub(crate) fn apply_git_colocate_payload(
        &mut self,
        id: RequestId,
        result: Result<GitColocateData, ClientError>,
    ) {
        if !self.take_write_mutation_if_active(id) {
            return;
        }
        match result {
            Ok(data) => {
                self.refresh_local_tabs_after_remote_mutation();
                self.set_info(format!(
                    "git colocate complete (colocated={}, already_colocated={})",
                    data.colocated, data.already_colocated
                ));
            }
            Err(err) => self.set_active_error(&err),
        }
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
                label: "Git Fetch (`ord git fetch --prune`)".to_owned(),
                detail: "Fetch and prune remote Git refs in background".to_owned(),
                value: "fetch".to_owned(),
            },
            PickerItem {
                label: "Git Pull (mode picker + dry-run)".to_owned(),
                detail: "Choose branch or stack (`ord pull --dry-run`)".to_owned(),
                value: "pull".to_owned(),
            },
            PickerItem {
                label: "Git Push (mode picker + dry-run)".to_owned(),
                detail: "Choose push mode (`ord git push --dry-run`)".to_owned(),
                value: "push".to_owned(),
            },
            PickerItem {
                label: "Git Colocate (`ord git colocate`)".to_owned(),
                detail: "Confirm before linking `.git` alongside `.ord`".to_owned(),
                value: "colocate".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Git Sync & Remote Operations ".to_owned(),
            subtitle: "All Git commands run off the UI thread (Esc / Ctrl+x cancels in-flight):"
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
                    hunks: Vec::new(),
                    expected_tree: None,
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
                "sync" => self.request_git_sync(),
                "fetch" => self.request_remote_fetch(),
                "pull" => self.open_pull_picker(),
                "push" => self.open_push_picker(),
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

    /// Resolves the primary copyable identifier `(label, raw_value)` for `tab`.
    pub fn selected_identifier_for_tab(&self, tab: Tab) -> Option<(&'static str, String)> {
        match tab {
            Tab::Status => self
                .selected_status_change()
                .map(|c| ("path", c.path.clone())),
            Tab::Log => self.selected_log_revision().map(|r| {
                if !r.change_id.is_empty() {
                    ("change ID", r.change_id.clone())
                } else {
                    ("revision", r.revision.clone())
                }
            }),
            Tab::Diff => self.selected_diff_file().map(|f| ("path", f.path.clone())),
            Tab::Blame => {
                if self.focused_pane == crate::app::PaneFocus::Right {
                    self.selected_blame_line().and_then(|line| {
                        if !line.change_id.is_empty() {
                            Some(("change ID", line.change_id.clone()))
                        } else if !line.revision.is_empty() {
                            Some(("revision", line.revision.clone()))
                        } else {
                            None
                        }
                    })
                } else {
                    self.selected_blame_file()
                        .map(|path| ("path", path.to_owned()))
                }
            }
            Tab::Evolog => self.selected_evolog_entry().map(|e| {
                if !e.change_id.is_empty() {
                    ("change ID", e.change_id.clone())
                } else {
                    ("revision", e.revision.clone())
                }
            }),
            Tab::Conflicts => self.selected_conflict().map(|c| ("path", c.path.clone())),
            Tab::Agents => self
                .selected_agent_run()
                .map(|r| ("run ID", r.run_id.clone())),
            Tab::ProofAndWaves => self
                .proof_show
                .as_ref()
                .and_then(|p| p.ids.as_ref())
                .and_then(|ids| {
                    ids.bundle_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|s| ("bundle ID", s.to_owned()))
                        .or_else(|| {
                            ids.proof_digest
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .map(|s| ("proof digest", s.to_owned()))
                        })
                        .or_else(|| {
                            ids.change_id
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .map(|s| ("change ID", s.to_owned()))
                        })
                })
                .or_else(|| {
                    self.proof_bundle_path
                        .as_ref()
                        .map(|p| ("proof path", p.display().to_string()))
                }),
            Tab::PullRequests => self.selected_pr().and_then(|pr| {
                if !pr.url.is_empty() {
                    Some(("PR URL", pr.url))
                } else if let Some(url) = self
                    .pr_detail
                    .as_ref()
                    .filter(|d| d.number == pr.number && !d.url.is_empty())
                    .map(|d| d.url.clone())
                {
                    Some(("PR URL", url))
                } else if pr.number > 0 {
                    Some(("PR number", pr.number.to_string()))
                } else {
                    None
                }
            }),
            Tab::Workspaces => self.selected_workspace().and_then(|ws| {
                if !ws.name.is_empty() {
                    Some(("workspace", ws.name.clone()))
                } else {
                    ws.path
                        .as_deref()
                        .filter(|p| !p.is_empty())
                        .map(|p| ("workspace path", p.to_owned()))
                }
            }),
            Tab::Oplog => self
                .selected_op_entry()
                .map(|op| ("operation ID", op.op_id.clone())),
        }
    }

    /// Resolves and sanitizes the selected identifier on the active tab, queues it
    /// for OSC 52 clipboard emission, and updates the status banner.
    pub fn yank_selected_identifier(&mut self) {
        let Some((label, raw)) = self.selected_identifier_for_tab(self.active_tab) else {
            self.set_info("nothing selected to copy");
            return;
        };
        let sanitized = crate::clipboard::sanitize_clipboard_text(&raw);
        if sanitized.is_empty() {
            self.set_info("nothing selected to copy");
            return;
        }
        let capped = crate::clipboard::truncate_for_osc52(&sanitized);
        let suffix = if capped.len() < sanitized.len() {
            " (truncated)"
        } else {
            ""
        };
        self.pending_clipboard = Some(capped.to_owned());
        self.set_info(format!("copied {label}: {capped}{suffix}"));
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
