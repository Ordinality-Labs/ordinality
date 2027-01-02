//! Dynamic keymap-driven footer, overlay, and modal hint builders for [`Keymap`].

use ratatui::text::Span;

use crate::app::{PaneFocus, Tab};
use crate::keymap::{Action, Keymap};
use crate::sanitize::sanitize_display;

#[derive(Debug, Clone)]
struct HintSegment {
    wide: String,
    compact: String,
    priority: u8,
}

impl HintSegment {
    fn new(priority: u8, wide: String, compact: String) -> Self {
        Self {
            wide,
            compact,
            priority,
        }
    }

    fn pair(priority: u8, key: &str, wide_label: &str, compact_label: &str) -> Self {
        Self::new(
            priority,
            format!("{key}: {wide_label}"),
            format!("{key}:{compact_label}"),
        )
    }

    fn same(priority: u8, key: &str, label: &str) -> Self {
        Self::pair(priority, key, label, label)
    }
}

fn display_width(text: &str) -> usize {
    Span::raw(text).width()
}

fn truncate_to_width(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0usize;
    let mut buf = [0u8; 4];
    for ch in text.chars() {
        let w = display_width(ch.encode_utf8(&mut buf));
        if used + w > max_width {
            break;
        }
        out.push(ch);
        used += w;
    }
    out
}

fn select_segments(segments: &[HintSegment], use_wide: bool, max_width: usize) -> String {
    if max_width == 0 || segments.is_empty() {
        return String::new();
    }

    let texts: Vec<&str> = segments
        .iter()
        .map(|seg| {
            if use_wide {
                seg.wide.as_str()
            } else {
                seg.compact.as_str()
            }
        })
        .collect();

    let sep = " | ";
    let sep_w = display_width(sep);

    // Order candidate indices by priority (lower value = higher priority), preserving display order on ties.
    let mut by_priority: Vec<usize> = (0..segments.len()).collect();
    by_priority.sort_by_key(|&idx| (segments[idx].priority, idx));

    let mut chosen = vec![false; segments.len()];
    let mut used_width = 0usize;
    let mut chosen_count = 0usize;

    for idx in by_priority {
        let w = display_width(texts[idx]);
        let needed = if chosen_count == 0 { w } else { sep_w + w };
        if used_width + needed <= max_width {
            chosen[idx] = true;
            used_width += needed;
            chosen_count += 1;
        }
    }

    if chosen_count == 0 {
        let best_idx = (0..segments.len())
            .min_by_key(|&idx| (segments[idx].priority, idx))
            .unwrap_or(0);
        return truncate_to_width(texts[best_idx], max_width);
    }

    let mut out = String::new();
    for (idx, text) in texts.iter().enumerate() {
        if !chosen[idx] {
            continue;
        }
        if !out.is_empty() {
            out.push_str(sep);
        }
        out.push_str(text);
    }
    out
}

fn fit_segments(segments: &[HintSegment], max_width: usize) -> String {
    if max_width == 0 || segments.is_empty() {
        return String::new();
    }
    let sep_w = display_width(" | ");
    let all_wide_width: usize = segments
        .iter()
        .enumerate()
        .map(|(i, s)| display_width(&s.wide) + if i > 0 { sep_w } else { 0 })
        .sum();
    if all_wide_width <= max_width {
        return segments
            .iter()
            .map(|s| s.wide.as_str())
            .collect::<Vec<_>>()
            .join(" | ");
    }
    // Prefer readable wide labels on wide terminals; switch to compact labels on narrower terminals.
    let use_wide = max_width >= 110;
    select_segments(segments, use_wide, max_width)
}

impl Keymap {
    /// Returns the primary configured key label for `action` (first binding, falling back to `label`).
    pub fn primary_key(&self, action: Action) -> String {
        self.bindings_for(action)
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| self.label(action))
    }

    /// Builds sanitized, priority-ordered footer hints for `tab` and `focused_pane`
    /// that reflect active keybindings and never overflow `inner_width`.
    pub fn footer_hints(
        &self,
        tab: Tab,
        focused_pane: PaneFocus,
        has_active_search: bool,
        inner_width: u16,
    ) -> String {
        let max_width = usize::from(inner_width);
        let help = self.label(Action::Help);
        let quit = self.label(Action::Quit);
        let palette = self.primary_key(Action::CommandPalette);
        let refresh = self.label(Action::Refresh);
        let prev_tab = self.primary_key(Action::PrevTab);
        let next_tab = self.primary_key(Action::NextTab);
        let pane = self.primary_key(Action::TogglePane);
        let filter = self.primary_key(Action::Filter);
        let search = self.primary_key(Action::PaneSearch);
        let copy = self.primary_key(Action::CopyIdentifier);
        let tabs_seg = HintSegment::new(
            90,
            format!("1-9,0,-/{prev_tab}/{next_tab}: Tabs"),
            "1-9,0,-:Tabs".to_owned(),
        );

        let segments: Vec<HintSegment> = if tab.is_split() && focused_pane == PaneFocus::Right {
            let next = self.primary_key(Action::SearchNext);
            let prev = self.primary_key(Action::SearchPrev);
            let esc = self.primary_key(Action::CancelOrClear);
            if has_active_search {
                vec![
                    HintSegment::same(10, &search, "Search"),
                    HintSegment::pair(12, &format!("{next}/{prev}"), "Next/Prev match", "Match"),
                    HintSegment::pair(14, &esc, "Clear search", "Clr"),
                    HintSegment::pair(30, &filter, "List filter", "Filter"),
                    HintSegment::pair(35, &pane, "Switch pane", "Pane"),
                    HintSegment::same(20, &help, "Help"),
                    HintSegment::same(22, &quit, "Quit"),
                ]
            } else {
                let down = self.primary_key(Action::MoveDown);
                let up = self.primary_key(Action::MoveUp);
                vec![
                    HintSegment::pair(10, &search, "Search pane", "Search"),
                    HintSegment::pair(25, &filter, "List filter", "Filter"),
                    HintSegment::pair(15, &pane, "Switch pane", "Pane"),
                    HintSegment::same(18, &format!("{down}/{up}"), "Scroll"),
                    HintSegment::pair(40, &palette, "Palette", "Cmd"),
                    HintSegment::same(20, &help, "Help"),
                    HintSegment::same(22, &quit, "Quit"),
                ]
            }
        } else {
            match tab {
                Tab::Status => {
                    let save = self.primary_key(Action::Save);
                    let desc = self.primary_key(Action::Describe);
                    let switch = self.primary_key(Action::BranchSwitch);
                    let restore = self.primary_key(Action::Restore);
                    let stash = self.primary_key(Action::Stash);
                    vec![
                        HintSegment::same(10, &save, "Save"),
                        HintSegment::pair(12, &desc, "Describe", "Desc"),
                        HintSegment::pair(24, &switch, "Switch", "Sw"),
                        HintSegment::pair(32, &restore, "Restore", "Rest"),
                        HintSegment::same(40, &stash, "Stash"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Log => {
                    let diff = self.primary_key(Action::OpenDiff);
                    let desc = self.primary_key(Action::Describe);
                    let revset = self.primary_key(Action::LogRevset);
                    let jump_wc = self.primary_key(Action::LogJumpWorkingCopy);
                    let jump_conflict = self.primary_key(Action::LogJumpConflict);
                    let jump_ref = self.primary_key(Action::LogJumpRef);
                    let compare = self.primary_key(Action::LogCompare);
                    let squash = self.primary_key(Action::Squash);
                    let rebase = self.primary_key(Action::Rebase);
                    vec![
                        HintSegment::same(10, &diff, "Diff"),
                        HintSegment::pair(12, &desc, "Describe", "Desc"),
                        HintSegment::pair(24, &revset, "Revset", "Rev"),
                        HintSegment::pair(26, &jump_wc, "Jump @", "@"),
                        HintSegment::pair(27, &jump_conflict, "Conflict", "!"),
                        HintSegment::pair(29, &jump_ref, "Ref", "Ref"),
                        HintSegment::pair(30, &compare, "Compare", "Cmp"),
                        HintSegment::pair(32, &squash, "Squash", "Sq"),
                        HintSegment::pair(40, &rebase, "Rebase", "Reb"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Diff => {
                    let prev_blk = self.primary_key(Action::PrevBlock);
                    let next_blk = self.primary_key(Action::NextBlock);
                    let toggle = self.primary_key(Action::ToggleHunk);
                    let clear = self.primary_key(Action::ClearHunks);
                    let layout = self.primary_key(Action::ToggleDiffLayout);
                    let restore = self.primary_key(Action::Restore);
                    let split = self.primary_key(Action::Split);
                    let squash = self.primary_key(Action::Squash);
                    vec![
                        HintSegment::same(10, &format!("{prev_blk}/{next_blk}"), "Hunk"),
                        HintSegment::pair(12, &toggle, "Toggle", "Sel"),
                        HintSegment::pair(24, &clear, "Clear", "Clr"),
                        HintSegment::pair(36, &layout, "Layout", "View"),
                        HintSegment::pair(28, &restore, "Restore", "Rest"),
                        HintSegment::same(32, &split, "Split"),
                        HintSegment::pair(34, &squash, "Squash", "Sq"),
                        HintSegment::same(20, &palette, "Cmd"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Blame => {
                    let diff = self.primary_key(Action::OpenDiff);
                    let evolog = self.primary_key(Action::OpenEvolog);
                    let wrap = self.primary_key(Action::ToggleWrap);
                    vec![
                        HintSegment::same(10, &diff, "Diff"),
                        HintSegment::pair(12, &evolog, "Evolog", "Evo"),
                        HintSegment::same(24, &wrap, "Wrap"),
                        HintSegment::same(28, &copy, "Copy"),
                        HintSegment::same(34, &filter, "Filter"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Evolog => {
                    let diff = self.primary_key(Action::OpenDiff);
                    vec![
                        HintSegment::same(10, &diff, "Diff"),
                        HintSegment::same(12, &copy, "Copy"),
                        HintSegment::same(24, &filter, "Filter"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Conflicts => {
                    let hunk = self.primary_key(Action::ConflictResolveHunk);
                    let take = self.primary_key(Action::ConflictTakeFile);
                    let mark = self.primary_key(Action::ConflictMarkResolved);
                    let next_h = self.primary_key(Action::ConflictNextHunk);
                    let prev_h = self.primary_key(Action::ConflictPrevHunk);
                    let layout = self.primary_key(Action::ToggleDiffLayout);
                    vec![
                        HintSegment::same(10, &hunk, "Hunk"),
                        HintSegment::same(12, &take, "Take"),
                        HintSegment::pair(14, &mark, "Resolved", "Done"),
                        HintSegment::same(30, &format!("{next_h}/{prev_h}"), "Hunks"),
                        HintSegment::pair(36, &layout, "Layout", "View"),
                        HintSegment::same(20, &palette, "Cmd"),
                        HintSegment::pair(24, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Agents => {
                    let diff = self.primary_key(Action::AgentDiff);
                    let cp = self.primary_key(Action::AgentCheckpoint);
                    let prom = self.primary_key(Action::AgentPromote);
                    let rb = self.primary_key(Action::AgentRollback);
                    let close = self.primary_key(Action::AgentClose);
                    vec![
                        HintSegment::same(10, &diff, "Diff"),
                        HintSegment::pair(12, &cp, "Checkpoint", "Ckpt"),
                        HintSegment::pair(14, &prom, "Promote", "Prom"),
                        HintSegment::pair(28, &rb, "Rollback", "Undo"),
                        HintSegment::same(34, &close, "Close"),
                        HintSegment::same(20, &palette, "Cmd"),
                        HintSegment::pair(24, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::ProofAndWaves => {
                    vec![
                        HintSegment::pair(10, &pane, "Switch pane", "Pane"),
                        HintSegment::same(12, &copy, "Copy"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::PullRequests => {
                    let view = self.primary_key(Action::PrCycleDetailView);
                    let diff = self.primary_key(Action::PrViewDiff);
                    let thr = self.primary_key(Action::PrViewThreads);
                    let rev = self.primary_key(Action::PrReview);
                    let rep = self.primary_key(Action::PrReply);
                    let res = self.primary_key(Action::PrResolveThread);
                    let mrg = self.primary_key(Action::PrMerge);
                    let chk = self.primary_key(Action::PrCheck);
                    let sync = self.primary_key(Action::PrSync);
                    let out = self.primary_key(Action::PrCheckout);
                    let new = self.primary_key(Action::PrCreate);
                    let rdy = self.primary_key(Action::PrReady);
                    vec![
                        HintSegment::new(10, format!("{sync}:Sync"), format!("{sync}:Sync")),
                        HintSegment::new(11, format!("{rdy}:Ready"), format!("{rdy}:Rdy")),
                        HintSegment::new(12, format!("{diff}:Diff"), format!("{diff}:Diff")),
                        HintSegment::new(13, format!("{thr}:Threads"), format!("{thr}:Thr")),
                        HintSegment::new(14, format!("{rev}:Review"), format!("{rev}:Rev")),
                        HintSegment::new(15, format!("{mrg}:Merge"), format!("{mrg}:Mrg")),
                        HintSegment::new(18, format!("{rep}:Reply"), format!("{rep}:Rep")),
                        HintSegment::new(19, format!("{res}:Resolve"), format!("{res}:Res")),
                        HintSegment::new(22, format!("{view}:View"), format!("{view}:Vw")),
                        HintSegment::new(26, format!("{chk}:Check"), format!("{chk}:Chk")),
                        HintSegment::new(28, format!("{out}:Checkout"), format!("{out}:Out")),
                        HintSegment::new(30, format!("{new}:Create"), format!("{new}:New")),
                        HintSegment::same(20, &refresh, "Forge"),
                        HintSegment::same(24, &palette, "Cmd"),
                        HintSegment::same(16, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Workspaces => {
                    let watch = self.primary_key(Action::WatchToggle);
                    let add = self.primary_key(Action::WorkspaceAdd);
                    let prune = self.primary_key(Action::WorkspacePrune);
                    let rename = self.primary_key(Action::WorkspaceRename);
                    let remove = self.primary_key(Action::WorkspaceRemove);
                    vec![
                        HintSegment::same(10, &watch, "Watch"),
                        HintSegment::same(12, &add, "Add"),
                        HintSegment::same(14, &prune, "Prune"),
                        HintSegment::pair(28, &rename, "Rename", "Ren"),
                        HintSegment::pair(34, &remove, "Remove", "Rm"),
                        HintSegment::same(20, &palette, "Cmd"),
                        HintSegment::pair(24, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
                Tab::Oplog => {
                    let restore = self.primary_key(Action::OpRestore);
                    let diff = self.primary_key(Action::OpenDiff);
                    let op_diff = self.primary_key(Action::OpDiff);
                    let op_compare = self.primary_key(Action::OpCompare);
                    vec![
                        HintSegment::pair(10, &restore, "Restore Op", "Restore"),
                        HintSegment::same(12, &diff, "Diff"),
                        HintSegment::pair(13, &op_diff, "Diff @", "Diff@"),
                        HintSegment::pair(20, &op_compare, "Compare", "Cmp"),
                        HintSegment::same(26, &copy, "Copy"),
                        HintSegment::same(32, &filter, "Filter"),
                        HintSegment::same(14, &palette, "Cmd"),
                        HintSegment::pair(18, &refresh, "Refresh", "Ref"),
                        HintSegment::same(15, &help, "Help"),
                        HintSegment::same(16, &quit, "Quit"),
                        tabs_seg,
                    ]
                }
            }
        };

        let fitted = fit_segments(&segments, max_width);
        sanitize_display(&fitted).into_owned()
    }

    fn scroll_keys_summary(&self) -> String {
        format!(
            "{}/{}/{}/{}/{}/{}",
            self.primary_key(Action::MoveDown),
            self.primary_key(Action::MoveUp),
            self.primary_key(Action::PageUp),
            self.primary_key(Action::PageDown),
            self.primary_key(Action::JumpTop),
            self.primary_key(Action::JumpBottom),
        )
    }

    /// Formats the active-keymap footer for the Help overlay.
    pub fn help_overlay_footer(&self, current_row: u16, total_rows: u16) -> String {
        let text = format!(
            "{}: Scroll ({current_row}/{total_rows}) | {}/{}/{}: Close",
            self.scroll_keys_summary(),
            self.primary_key(Action::Help),
            self.primary_key(Action::Quit),
            self.primary_key(Action::CancelOrClear),
        );
        sanitize_display(&text).into_owned()
    }

    /// Formats the active-keymap footer for the Error Inspector overlay.
    pub fn error_inspector_footer(&self, current_row: u16, total_rows: u16) -> String {
        let text = format!(
            "{}: Scroll ({current_row}/{total_rows}) | {}/{}/{}: Close",
            self.scroll_keys_summary(),
            self.primary_key(Action::ErrorInspector),
            self.primary_key(Action::Quit),
            self.primary_key(Action::CancelOrClear),
        );
        sanitize_display(&text).into_owned()
    }

    /// Formats the active-keymap footer for the Output modal.
    pub fn output_modal_footer(&self) -> String {
        let text = format!(
            "{}: Scroll | {}/{}/{}: Close",
            self.scroll_keys_summary(),
            self.primary_key(Action::Activate),
            self.primary_key(Action::Quit),
            self.primary_key(Action::CancelOrClear),
        );
        sanitize_display(&text).into_owned()
    }

    /// Formats the active-keymap footer for the Confirm modal, preserving its action prompt.
    pub fn confirm_modal_footer(&self, prompt: &str) -> String {
        let text = format!(
            "{prompt} | {}: Scroll | {}/{}: Cancel",
            self.scroll_keys_summary(),
            self.primary_key(Action::Quit),
            self.primary_key(Action::CancelOrClear),
        );
        sanitize_display(&text).into_owned()
    }

    /// Formats the active-keymap footer for [`crate::modal::PickerModal`].
    pub fn picker_modal_footer(&self, filter_active: bool) -> String {
        let text = if filter_active {
            format!(
                "Type to filter | {}/{}: Page | {}: Choose | {}: Clear/Exit",
                self.primary_key(Action::PageUp),
                self.primary_key(Action::PageDown),
                self.primary_key(Action::Activate),
                self.primary_key(Action::CancelOrClear),
            )
        } else {
            format!(
                "{}: Filter | {}: Nav | {}: Choose | {}/{}: Close",
                self.primary_key(Action::Filter),
                self.scroll_keys_summary(),
                self.primary_key(Action::Activate),
                self.primary_key(Action::Quit),
                self.primary_key(Action::CancelOrClear),
            )
        };
        sanitize_display(&text).into_owned()
    }
}
