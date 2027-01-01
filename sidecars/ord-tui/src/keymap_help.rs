//! Dynamic `?` help overlay entry generation for [`Keymap`].

use crate::keymap::{Action, Keymap};

impl Keymap {
    fn join_labels(&self, actions: &[Action]) -> String {
        actions
            .iter()
            .map(|&a| self.label(a))
            .collect::<Vec<_>>()
            .join(" / ")
    }

    fn pair_labels(&self, left: Action, right: Action) -> String {
        let l = self.bindings_for(left);
        let r = self.bindings_for(right);
        if l.len() == r.len() && !l.is_empty() {
            l.iter()
                .zip(r.iter())
                .map(|(a, b)| format!("{a}/{b}"))
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            format!("{} / {}", self.label(left), self.label(right))
        }
    }

    /// Generates dynamic `?` help overlay lines reflecting the active keybindings.
    pub fn help_entries(&self) -> Vec<String> {
        let row = |keys: String, desc: &str| format!("  {keys:<24} : {desc}");
        vec![
            row(
                format!(
                    "1..9, 0, - / {} / {}",
                    self.label(Action::PrevTab),
                    self.label(Action::NextTab)
                ),
                "Switch tabs (9:PRs opt-in forge, 0:Workspaces, -:Oplog)",
            ),
            row(
                format!(
                    "{} (Workspaces)",
                    self.join_labels(&[
                        Action::WatchToggle,
                        Action::WatchFilterToggle,
                        Action::WatchClear,
                    ])
                ),
                "Toggle live watch / All vs Selected / Clear stream",
            ),
            row(
                self.bindings_for(Action::TogglePane)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" / "),
                "Toggle focus between left and right panes",
            ),
            row(
                self.join_labels(&[Action::MoveDown, Action::MoveUp]),
                "Move selection or scroll focused detail pane",
            ),
            row(
                self.join_labels(&[Action::JumpTop, Action::JumpBottom]),
                "Jump to top / bottom of focused pane",
            ),
            row(
                format!(
                    "{} / {}",
                    self.label(Action::HalfPageDown),
                    self.label(Action::HalfPageUp)
                ),
                &format!(
                    "Scroll half-page down / up ({}/{}: 10 lines)",
                    self.label(Action::PageUp),
                    self.label(Action::PageDown)
                ),
            ),
            row(
                self.join_labels(&[Action::PrevBlock, Action::NextBlock]),
                "Jump prev / next hunk (Diff) or conflict block (Conflicts)",
            ),
            row(
                format!(
                    "{} / {} (Diff)",
                    self.label(Action::ToggleHunk),
                    self.label(Action::ClearHunks)
                ),
                &format!(
                    "Toggle / clear hunk selection ({}: Restore, {}: Split, {}: Squash)",
                    self.label(Action::Restore),
                    self.label(Action::Split),
                    self.label(Action::Squash),
                ),
            ),
            row(
                format!(
                    "{}, {}",
                    self.pair_labels(Action::ScrollLeft, Action::ScrollRight),
                    self.label(Action::ResetHScroll),
                ),
                "Pan horizontally / reset col 0 (Diff & Blame, wrap off)",
            ),
            row(
                format!("{} (on Diff / Blame)", self.label(Action::ToggleWrap)),
                &format!(
                    "Toggle code wrapping | {}: Diff layout (unified / split)",
                    self.label(Action::ToggleDiffLayout)
                ),
            ),
            row(
                format!(
                    "{} | {} / {} / {}",
                    self.label(Action::Filter),
                    self.label(Action::PaneSearch),
                    self.label(Action::SearchNext),
                    self.label(Action::SearchPrev),
                ),
                &format!(
                    "Filter (`{}`: `ord log -r`) | Right pane search / next / prev",
                    self.label(Action::LogRevset)
                ),
            ),
            row(
                self.join_labels(&[Action::Activate, Action::OpenBlame, Action::OpenEvolog]),
                "Diff/PR detail/Oplog restore | Blame | Evolog",
            ),
            row(
                self.join_labels(&[
                    Action::Save,
                    Action::Describe,
                    Action::BranchSwitch,
                    Action::BranchCreate,
                    Action::BranchDelete,
                    Action::Restore,
                ]),
                "Save (`ord save --non-interactive`) / Describe / Branch / Restore",
            ),
            row(
                format!(
                    "{} (Log)",
                    self.join_labels(&[Action::Squash, Action::Rebase, Action::Abandon])
                ),
                "Dry-run Squash / Rebase / Abandon revision",
            ),
            row(
                format!(
                    "{} (Conflicts)",
                    self.join_labels(&[
                        Action::ConflictResolveHunk,
                        Action::ConflictNextHunk,
                        Action::ConflictPrevHunk,
                        Action::ConflictTakeFile,
                        Action::ConflictMarkResolved,
                    ])
                ),
                "Resolve hunk / next / prev / take file / mark resolved",
            ),
            row(
                format!("{} (Oplog)", self.label(Action::OpRestore)),
                "Dry-run restore selected operation (`ord op restore`)",
            ),
            row(
                self.join_labels(&[Action::Undo, Action::Redo]),
                "Dry-run Undo (or Agent run undo) / Redo",
            ),
            row(
                self.join_labels(&[
                    Action::RemoteFetch,
                    Action::RemotePull,
                    Action::RemotePush,
                    Action::GitSync,
                    Action::GitMenu,
                ]),
                "Remote Fetch / Pull / Push / Git Sync / Git menu (Esc or Ctrl+x cancels)",
            ),
            row(
                format!(
                    "{} (Status/Log), {}",
                    self.join_labels(&[
                        Action::Stash,
                        Action::Merge,
                        Action::Split,
                        Action::Revert,
                    ]),
                    self.label(Action::Clean),
                ),
                "Stash | Dry-run Merge / Split / Revert / Clean (Status)",
            ),
            row(
                format!(
                    "{} (9:PRs)",
                    self.join_labels(&[
                        Action::PrCheck,
                        Action::PrSync,
                        Action::PrCheckout,
                        Action::PrCreate,
                        Action::PrReady,
                    ])
                ),
                "Offline Check / Stack Sync / Checkout / Create / Ready",
            ),
            row(
                self.label(Action::ErrorInspector),
                "Open Error Inspector (full error messages, hints & history)",
            ),
            row(
                self.bindings_for(Action::CopyIdentifier)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" / "),
                "Copy selected identifier to clipboard (OSC 52)",
            ),
            row(
                "Mouse / Alt+m / F2".to_owned(),
                "Click/wheel scroll & focus | Alt+m/F2/--no-mouse: toggle",
            ),
            row(
                self.join_labels(&[
                    Action::Refresh,
                    Action::Help,
                    Action::CancelOrClear,
                    Action::CancelRemote,
                ]),
                "Refresh (forge on 9:PRs) / Help / Cancel remote / Clear",
            ),
            row(
                format!("{} / Ctrl+c", self.label(Action::Quit)),
                "Quit (Ctrl+c is non-remappable emergency exit in all modes)",
            ),
            row(
                self.join_labels(&[
                    Action::CommandPalette,
                    Action::AdHocCommand,
                    Action::OpenEditor,
                ]),
                "Command Palette / Ad-hoc `:` command / Open file in $EDITOR",
            ),
            row(
                format!(
                    "{} (7:Agents)",
                    self.join_labels(&[
                        Action::AgentDiff,
                        Action::AgentCheckpoint,
                        Action::AgentRollback,
                        Action::AgentCompare,
                        Action::AgentPromote,
                        Action::AgentClose,
                    ])
                ),
                "Agent Diff / Checkpoint / Rollback / Compare / Promote / Close",
            ),
            row(
                format!(
                    "{} (0:Workspaces)",
                    self.join_labels(&[
                        Action::WorkspaceAdd,
                        Action::WorkspaceRename,
                        Action::WorkspaceRemove,
                        Action::WorkspaceForget,
                        Action::WorkspacePrune,
                        Action::WorkspaceUpdateStale,
                    ])
                ),
                "Workspace Add / Rename / Remove / Forget / Prune / Update Stale",
            ),
        ]
    }
}
