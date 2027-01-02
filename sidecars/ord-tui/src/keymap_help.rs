//! Dynamic `?` help overlay entry generation for [`Keymap`].

use crate::keymap::{Action, Keymap};

fn compact_title(title: &str) -> String {
    let trimmed = title
        .strip_prefix("Agent: ")
        .or_else(|| title.strip_prefix("Workspaces: "))
        .or_else(|| title.strip_prefix("Workspace: "))
        .or_else(|| title.strip_prefix("Git: "))
        .or_else(|| title.strip_prefix("PR: "))
        .or_else(|| title.strip_prefix("Remote: "))
        .or_else(|| title.strip_prefix("Oplog: "))
        .unwrap_or(title);
    let base = trimmed.split(" (").next().unwrap_or(trimmed);
    base.replace("Save Working Copy", "Save (ord save --non-interactive)")
        .replace("Compare Two Revisions", "Compare Revs")
        .replace("Diff Selected Op to Current", "Op Diff @")
        .replace("Compare Two Operations", "Compare Ops")
        .replace("Edit Revision Description", "Describe")
        .replace("Last Operation", "Op")
        .replace("Redo Operation", "Redo")
        .replace("File or Selected Hunks", "File/Hunks")
        .replace("Revision or Selected Hunks", "Rev/Hunks")
        .replace("Restore Selected Operation", "Restore Op (ord op restore)")
        .replace("Untracked Files", "Untracked")
        .replace("Open Stash Menu", "Stash")
        .replace("Selected Conflict ", "")
        .replace("Conflict File ", "")
        .replace("Conflict Side for File", "Side")
        .replace("Conflict ", "")
        .replace("Next Hunk", "Next")
        .replace("Previous Hunk", "Prev")
        .replace("Toggle Live Watch Stream", "Watch")
        .replace("Toggle Watch Filter", "Filter")
        .replace("Clear Watch Events", "Clear")
        .replace(" Stale Workspaces", " Stale")
        .replace(" Stale Workspace", " Stale")
        .replace(" Workspace", "")
        .replace(" Remote", "")
        .replace(" Selected PR", " PR")
        .replace(" Pull Request", " PR")
        .replace(" Readiness", "")
        .replace("Cycle Detail View", "View")
        .replace("View Diff", "Diff")
        .replace("View Review Threads", "Threads")
        .replace("Submit Review", "Review")
        .replace("Reply to Selected Thread", "Reply")
        .replace("Resolve / Unresolve Selected Thread", "Resolve")
        .replace("Mark Ready / Draft", "Ready/Draft")
        .replace("Run Check", "Check")
        .replace("Checkout PR", "Checkout")
        .replace("Create PR", "Create")
        .replace("Merge PR", "Merge")
        .replace(" Winning Run", "")
        .replace(" Two Runs", "")
        .replace(" Dead Run", "")
        .replace(" Run", "")
}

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

    fn format_catalog_chunks(
        &self,
        category: &str,
        short_label: &str,
        chunk_size: usize,
        out: &mut Vec<String>,
    ) {
        let actions: Vec<Action> = Action::ALL
            .iter()
            .copied()
            .filter(|a| a.meta().category == category)
            .collect();
        for chunk in actions.chunks(chunk_size) {
            let keys = self.join_labels(chunk);
            let titles = chunk
                .iter()
                .map(|&a| compact_title(a.meta().title))
                .collect::<Vec<_>>()
                .join(", ");
            out.push(format!("  {keys:<24} : {short_label}: {titles}"));
        }
    }

    /// Generates compact, dynamic `?` help overlay lines from the shared [`Action::ALL`] /
    /// [`Action::meta`] catalog so help rows and command palette entries stay aligned and
    /// reflect active keybindings without overflowing standard terminals.
    pub fn help_entries(&self) -> Vec<String> {
        let row = |keys: String, desc: &str| format!("  {keys:<24} : {desc}");
        let mut lines = vec![
            row(
                format!(
                    "1..9, 0, - / {} / {}",
                    self.label(Action::PrevTab),
                    self.label(Action::NextTab),
                ),
                "Switch tabs (Status..PRs, - = Ops)",
            ),
            row(
                self.join_labels(&[
                    Action::CommandPalette,
                    Action::SwitchTheme,
                    Action::AdHocCommand,
                ]),
                &format!(
                    "{} / {} / {}",
                    compact_title(Action::CommandPalette.meta().title),
                    compact_title(Action::SwitchTheme.meta().title),
                    compact_title(Action::AdHocCommand.meta().title),
                ),
            ),
            row(
                format!(
                    "{} | {} / {}",
                    self.pair_labels(Action::MoveDown, Action::MoveUp),
                    self.label(Action::HalfPageDown),
                    self.label(Action::HalfPageUp),
                ),
                &format!(
                    "Move / half-page ({}/{}, {}/{}, {}/{}/{}: Log @/!/ref)",
                    self.label(Action::PageUp),
                    self.label(Action::PageDown),
                    self.label(Action::JumpTop),
                    self.label(Action::JumpBottom),
                    self.label(Action::LogJumpWorkingCopy),
                    self.label(Action::LogJumpConflict),
                    self.label(Action::LogJumpRef),
                ),
            ),
            row(
                format!(
                    "{} / {}",
                    self.pair_labels(Action::ScrollLeft, Action::ScrollRight),
                    self.label(Action::ResetHScroll),
                ),
                &format!(
                    "Pan / reset | {} / {}: hunk | {} (on Diff / Blame): wrap",
                    self.label(Action::PrevBlock),
                    self.label(Action::NextBlock),
                    self.label(Action::ToggleWrap),
                ),
            ),
            row(
                format!(
                    "{} | {}",
                    self.bindings_for(Action::TogglePane)
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" / "),
                    self.join_labels(&[
                        Action::Activate,
                        Action::OpenDiff,
                        Action::OpenBlame,
                        Action::OpenEvolog,
                    ]),
                ),
                "Toggle pane | Activate | Diff | Blame | Evolog",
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
                    self.label(Action::LogRevset),
                ),
            ),
            row(
                format!(
                    "{} / {} (Diff)",
                    self.label(Action::ToggleHunk),
                    self.label(Action::ClearHunks),
                ),
                &format!(
                    "Hunk select / clear | {}: Diff layout (unified / split)",
                    self.label(Action::ToggleDiffLayout),
                ),
            ),
        ];

        // Emit all domain categories directly from `Action::ALL` / `Action::meta()`.
        self.format_catalog_chunks("Working Copy & History", "History", 7, &mut lines);
        self.format_catalog_chunks("Conflicts", "Conflicts", 5, &mut lines);
        self.format_catalog_chunks("Agents", "Agents", 6, &mut lines);
        self.format_catalog_chunks("Workspaces", "Workspaces", 5, &mut lines);
        self.format_catalog_chunks("Remote & Git", "Remote", 5, &mut lines);
        self.format_catalog_chunks("Pull Requests", "PRs", 6, &mut lines);

        // Pin tools/clipboard, mouse, error inspector, and quit at the bottom of the help overlay.
        lines.push(row(
            self.join_labels(&[
                Action::OpenEditor,
                Action::CancelOrClear,
                Action::CancelRemote,
            ]),
            "Open $EDITOR | Cancel/clear | Cancel remote",
        ));
        lines.push(row(
            self.bindings_for(Action::CopyIdentifier)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" / "),
            Action::CopyIdentifier.meta().title,
        ));
        lines.push(row(
            "Mouse / Alt+m / F2".to_owned(),
            "Click/wheel scroll & focus | Alt+m/F2/--no-mouse: toggle",
        ));
        lines.push(row(
            self.join_labels(&[Action::Refresh, Action::Help, Action::ErrorInspector]),
            &format!(
                "{} / {} / {}",
                Action::Refresh.meta().title,
                Action::Help.meta().title,
                Action::ErrorInspector.meta().title,
            ),
        ));
        lines.push(row(
            format!("{} / Ctrl+c", self.label(Action::Quit)),
            "Quit (Ctrl+c is non-remappable emergency exit in all modes)",
        ));
        lines
    }
}
