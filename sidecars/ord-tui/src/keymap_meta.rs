//! Action catalog metadata (names, labels, categories, and tab scopes) for the command palette and help overlay.

use crate::app::Tab;
use crate::keymap::Action;

/// Structured catalog entry pairing an [`Action`] with its human-readable title, category, and scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionMeta {
    pub action: Action,
    pub title: &'static str,
    pub category: &'static str,
    pub scope: &'static str,
}

impl Action {
    /// Complete ordered list of all normal-mode [`Action`] variants exposed in the command palette.
    pub const ALL: &'static [Self] = &[
        Self::CommandPalette,
        Self::AdHocCommand,
        Self::SwitchTheme,
        Self::OpenEditor,
        Self::Quit,
        Self::Help,
        Self::ErrorInspector,
        Self::CopyIdentifier,
        Self::CancelOrClear,
        Self::CancelRemote,
        Self::Refresh,
        Self::TogglePane,
        Self::NextTab,
        Self::PrevTab,
        Self::TabStatus,
        Self::TabLog,
        Self::TabDiff,
        Self::TabBlame,
        Self::TabEvolog,
        Self::TabConflicts,
        Self::TabAgents,
        Self::TabProof,
        Self::TabPrs,
        Self::TabWorkspaces,
        Self::TabOplog,
        Self::MoveDown,
        Self::MoveUp,
        Self::JumpTop,
        Self::JumpBottom,
        Self::HalfPageDown,
        Self::HalfPageUp,
        Self::PageDown,
        Self::PageUp,
        Self::Activate,
        Self::LogRevset,
        Self::LogCompare,
        Self::LogJumpWorkingCopy,
        Self::LogJumpConflict,
        Self::LogJumpRef,
        Self::Filter,
        Self::PaneSearch,
        Self::SearchNext,
        Self::SearchPrev,
        Self::OpenBlame,
        Self::OpenDiff,
        Self::OpenEvolog,
        Self::ScrollLeft,
        Self::ScrollRight,
        Self::ResetHScroll,
        Self::ToggleWrap,
        Self::ToggleDiffLayout,
        Self::NextBlock,
        Self::PrevBlock,
        Self::ToggleHunk,
        Self::ClearHunks,
        Self::Undo,
        Self::Redo,
        Self::Save,
        Self::Describe,
        Self::BranchSwitch,
        Self::BranchCreate,
        Self::BranchDelete,
        Self::Restore,
        Self::Squash,
        Self::Split,
        Self::Rebase,
        Self::Abandon,
        Self::OpRestore,
        Self::OpDiff,
        Self::OpCompare,
        Self::Merge,
        Self::Revert,
        Self::Clean,
        Self::Stash,
        Self::ConflictResolveHunk,
        Self::ConflictNextHunk,
        Self::ConflictPrevHunk,
        Self::ConflictTakeFile,
        Self::ConflictMarkResolved,
        Self::AgentDiff,
        Self::AgentClose,
        Self::AgentCheckpoint,
        Self::AgentRollback,
        Self::AgentCompare,
        Self::AgentPromote,
        Self::WatchToggle,
        Self::WatchFilterToggle,
        Self::WatchClear,
        Self::WorkspaceAdd,
        Self::WorkspaceRename,
        Self::WorkspaceRemove,
        Self::WorkspaceForget,
        Self::WorkspacePrune,
        Self::WorkspaceUpdateStale,
        Self::RemoteFetch,
        Self::RemotePull,
        Self::RemotePush,
        Self::GitSync,
        Self::GitMenu,
        Self::PrSync,
        Self::PrCheck,
        Self::PrCheckout,
        Self::PrCreate,
        Self::PrReady,
        Self::PrCycleDetailView,
        Self::PrViewDiff,
        Self::PrViewThreads,
        Self::PrReview,
        Self::PrReply,
        Self::PrResolveThread,
        Self::PrMerge,
    ];

    /// Canonical snake_case identifier for this action.
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommandPalette => "command_palette",
            Self::AdHocCommand => "ad_hoc_command",
            Self::SwitchTheme => "switch_theme",
            Self::OpenEditor => "open_editor",
            Self::Quit => "quit",
            Self::Help => "help",
            Self::ErrorInspector => "error_inspector",
            Self::CopyIdentifier => "copy_identifier",
            Self::CancelOrClear => "cancel_or_clear",
            Self::CancelRemote => "cancel_remote",
            Self::Refresh => "refresh",
            Self::TogglePane => "toggle_pane",
            Self::NextTab => "next_tab",
            Self::PrevTab => "prev_tab",
            Self::TabStatus => "tab_status",
            Self::TabLog => "tab_log",
            Self::TabDiff => "tab_diff",
            Self::TabBlame => "tab_blame",
            Self::TabEvolog => "tab_evolog",
            Self::TabConflicts => "tab_conflicts",
            Self::TabAgents => "tab_agents",
            Self::TabProof => "tab_proof",
            Self::TabPrs => "tab_prs",
            Self::TabWorkspaces => "tab_workspaces",
            Self::TabOplog => "tab_oplog",
            Self::MoveDown => "move_down",
            Self::MoveUp => "move_up",
            Self::JumpTop => "jump_top",
            Self::JumpBottom => "jump_bottom",
            Self::HalfPageDown => "half_page_down",
            Self::HalfPageUp => "half_page_up",
            Self::PageDown => "page_down",
            Self::PageUp => "page_up",
            Self::Activate => "activate",
            Self::LogRevset => "log_revset",
            Self::LogCompare => "log_compare",
            Self::LogJumpWorkingCopy => "log_jump_working_copy",
            Self::LogJumpConflict => "log_jump_conflict",
            Self::LogJumpRef => "log_jump_ref",
            Self::Filter => "filter",
            Self::PaneSearch => "pane_search",
            Self::SearchNext => "search_next",
            Self::SearchPrev => "search_prev",
            Self::OpenBlame => "open_blame",
            Self::OpenDiff => "open_diff",
            Self::OpenEvolog => "open_evolog",
            Self::ScrollLeft => "scroll_left",
            Self::ScrollRight => "scroll_right",
            Self::ResetHScroll => "reset_hscroll",
            Self::ToggleWrap => "toggle_wrap",
            Self::ToggleDiffLayout => "toggle_diff_layout",
            Self::NextBlock => "next_block",
            Self::PrevBlock => "prev_block",
            Self::ToggleHunk => "toggle_hunk",
            Self::ClearHunks => "clear_hunks",
            Self::Undo => "undo",
            Self::Redo => "redo",
            Self::Save => "save",
            Self::Describe => "describe",
            Self::BranchSwitch => "branch_switch",
            Self::BranchCreate => "branch_create",
            Self::BranchDelete => "branch_delete",
            Self::Restore => "restore",
            Self::Squash => "squash",
            Self::Split => "split",
            Self::Rebase => "rebase",
            Self::Abandon => "abandon",
            Self::OpRestore => "op_restore",
            Self::OpDiff => "op_diff",
            Self::OpCompare => "op_compare",
            Self::Merge => "merge",
            Self::Revert => "revert",
            Self::Clean => "clean",
            Self::Stash => "stash",
            Self::ConflictResolveHunk => "conflict_resolve_hunk",
            Self::ConflictNextHunk => "conflict_next_hunk",
            Self::ConflictPrevHunk => "conflict_prev_hunk",
            Self::ConflictTakeFile => "conflict_take_file",
            Self::ConflictMarkResolved => "conflict_mark_resolved",
            Self::AgentDiff => "agent_diff",
            Self::AgentClose => "agent_close",
            Self::AgentCheckpoint => "agent_checkpoint",
            Self::AgentRollback => "agent_rollback",
            Self::AgentCompare => "agent_compare",
            Self::AgentPromote => "agent_promote",
            Self::WatchToggle => "watch_toggle",
            Self::WatchFilterToggle => "watch_filter_toggle",
            Self::WatchClear => "watch_clear",
            Self::WorkspaceAdd => "workspace_add",
            Self::WorkspaceRename => "workspace_rename",
            Self::WorkspaceRemove => "workspace_remove",
            Self::WorkspaceForget => "workspace_forget",
            Self::WorkspacePrune => "workspace_prune",
            Self::WorkspaceUpdateStale => "workspace_update_stale",
            Self::RemoteFetch => "remote_fetch",
            Self::RemotePull => "remote_pull",
            Self::RemotePush => "remote_push",
            Self::GitSync => "git_sync",
            Self::GitMenu => "git_menu",
            Self::PrSync => "pr_sync",
            Self::PrCheck => "pr_check",
            Self::PrCheckout => "pr_checkout",
            Self::PrCreate => "pr_create",
            Self::PrReady => "pr_ready",
            Self::PrCycleDetailView => "pr_cycle_detail_view",
            Self::PrViewDiff => "pr_view_diff",
            Self::PrViewThreads => "pr_view_threads",
            Self::PrReview => "pr_review",
            Self::PrReply => "pr_reply",
            Self::PrResolveThread => "pr_resolve_thread",
            Self::PrMerge => "pr_merge",
        }
    }

    /// Human-readable label shown in the command palette.
    pub const fn label(self) -> &'static str {
        match self {
            Self::CommandPalette => "Open Command Palette",
            Self::AdHocCommand => "Run Ad-Hoc Command (:)",
            Self::SwitchTheme => "Switch Theme Preset (Dark / Light / High-Contrast)",
            Self::OpenEditor => "Open Selected File in $EDITOR",
            Self::Quit => "Quit ord-tui",
            Self::Help => "Toggle Help Overlay",
            Self::ErrorInspector => "Open Error Inspector",
            Self::CopyIdentifier => "Copy Selected Identifier (OSC 52)",
            Self::CancelOrClear => "Cancel Operation / Clear Filter",
            Self::CancelRemote => "Cancel In-Flight Remote Operation",
            Self::Refresh => "Refresh Active Tab",
            Self::TogglePane => "Toggle Left/Right Pane Focus",
            Self::NextTab => "Switch to Next Tab",
            Self::PrevTab => "Switch to Previous Tab",
            Self::TabStatus => "Switch to Tab: Status",
            Self::TabLog => "Switch to Tab: Log",
            Self::TabDiff => "Switch to Tab: Diff",
            Self::TabBlame => "Switch to Tab: Blame",
            Self::TabEvolog => "Switch to Tab: Evolog",
            Self::TabConflicts => "Switch to Tab: Conflicts",
            Self::TabAgents => "Switch to Tab: Agents",
            Self::TabProof => "Switch to Tab: Proof/Waves",
            Self::TabPrs => "Switch to Tab: Pull Requests",
            Self::TabWorkspaces => "Switch to Tab: Workspaces",
            Self::TabOplog => "Switch to Tab: Oplog",
            Self::MoveDown => "Move Selection Down / Scroll Down",
            Self::MoveUp => "Move Selection Up / Scroll Up",
            Self::JumpTop => "Jump to Top",
            Self::JumpBottom => "Jump to Bottom",
            Self::HalfPageDown => "Scroll Half Page Down",
            Self::HalfPageUp => "Scroll Half Page Up",
            Self::PageDown => "Scroll Detail Pane Page Down",
            Self::PageUp => "Scroll Detail Pane Page Up",
            Self::Activate => "Activate Selected Item",
            Self::LogRevset => "Filter Log by Revset",
            Self::LogCompare => "Compare Two Revisions (ord diff --from --to)",
            Self::LogJumpWorkingCopy => "Log: Jump to Working Copy (@)",
            Self::LogJumpConflict => "Log: Jump to Next Conflict",
            Self::LogJumpRef => "Log: Jump to Branch or Tag",
            Self::Filter => "Filter Active List",
            Self::PaneSearch => "Search Inside Detail Pane",
            Self::SearchNext => "Next Detail Search Match",
            Self::SearchPrev => "Previous Detail Search Match",
            Self::OpenBlame => "Open Blame for Selected File",
            Self::OpenDiff => "Open Read-Only Diff (Oplog/Agents/Evolog)",
            Self::OpenEvolog => "Open Evolution Log for Revision",
            Self::ScrollLeft => "Scroll Code Left",
            Self::ScrollRight => "Scroll Code Right",
            Self::ResetHScroll => "Reset Horizontal Code Scroll",
            Self::ToggleWrap => "Toggle Code Line Wrapping",
            Self::ToggleDiffLayout => "Toggle Diff Layout (Unified / Side-by-Side)",
            Self::NextBlock => "Jump to Next Hunk / Conflict Block",
            Self::PrevBlock => "Jump to Previous Hunk / Conflict Block",
            Self::ToggleHunk => "Toggle Diff Hunk Selection",
            Self::ClearHunks => "Clear Selected Diff Hunks",
            Self::Undo => "Undo Last Operation (or Agent Run)",
            Self::Redo => "Redo Operation",
            Self::Save => "Save Working Copy (ord save)",
            Self::Describe => "Edit Revision Description (ord describe)",
            Self::BranchSwitch => "Switch Branch (ord switch)",
            Self::BranchCreate => "Create Branch (ord branch create)",
            Self::BranchDelete => "Delete Branch (ord branch delete)",
            Self::Restore => "Restore File or Selected Hunks",
            Self::Squash => "Squash Revision or Selected Hunks",
            Self::Split => "Split Revision or Selected Hunks",
            Self::Rebase => "Rebase Revision",
            Self::Abandon => "Abandon Revision",
            Self::OpRestore => "Restore Selected Operation (ord op restore)",
            Self::OpDiff => "Oplog: Diff Selected Op to Current (@) (ord op diff)",
            Self::OpCompare => "Oplog: Compare Two Operations (ord op diff)",
            Self::Merge => "Merge Revisions (ord merge)",
            Self::Revert => "Revert Revision (ord revert)",
            Self::Clean => "Clean Untracked Files (ord clean)",
            Self::Stash => "Open Stash Menu (ord stash)",
            Self::ConflictResolveHunk => "Resolve Selected Conflict Hunk",
            Self::ConflictNextHunk => "Next Conflict Hunk",
            Self::ConflictPrevHunk => "Previous Conflict Hunk",
            Self::ConflictTakeFile => "Take Conflict Side for File",
            Self::ConflictMarkResolved => "Mark Conflict File Resolved",
            Self::AgentDiff => "Agent: Show Run Diff (ord agent diff)",
            Self::AgentClose => "Agent: Close Dead Run (ord agent close)",
            Self::AgentCheckpoint => "Agent: Create Checkpoint (ord agent checkpoint)",
            Self::AgentRollback => "Agent: Rollback Run (ord agent rollback)",
            Self::AgentCompare => "Agent: Compare Two Runs (ord agent compare)",
            Self::AgentPromote => "Agent: Promote Winning Run (ord agent promote)",
            Self::WatchToggle => "Workspaces: Toggle Live Watch Stream",
            Self::WatchFilterToggle => "Workspaces: Toggle Watch Filter (All/Selected)",
            Self::WatchClear => "Workspaces: Clear Watch Events",
            Self::WorkspaceAdd => "Workspaces: Add Workspace (ord workspace add)",
            Self::WorkspaceRename => "Workspaces: Rename Workspace (ord workspace rename)",
            Self::WorkspaceRemove => "Workspaces: Remove Workspace (ord workspace remove)",
            Self::WorkspaceForget => "Workspaces: Forget Workspace (ord workspace forget)",
            Self::WorkspacePrune => "Workspaces: Prune Stale Workspaces (ord workspace prune)",
            Self::WorkspaceUpdateStale => {
                "Workspaces: Update Stale Workspace (ord workspace update-stale)"
            }
            Self::RemoteFetch => "Git: Fetch Remote",
            Self::RemotePull => "Git: Pull Remote",
            Self::RemotePush => "Git: Push Remote",
            Self::GitSync => "Git: Sync (Fetch + Rebase)",
            Self::GitMenu => "Git: Open Git Menu",
            Self::PrSync => "PR: Sync Stack",
            Self::PrCheck => "PR: Run Readiness Check",
            Self::PrCheckout => "PR: Checkout Selected PR",
            Self::PrCreate => "PR: Create Pull Request",
            Self::PrReady => "PR: Mark Ready / Draft",
            Self::PrCycleDetailView => "PR: Cycle Detail View (Overview / Diff / Threads)",
            Self::PrViewDiff => "PR: View Diff",
            Self::PrViewThreads => "PR: View Review Threads",
            Self::PrReview => "PR: Submit Review (Approve / Request Changes / Comment)",
            Self::PrReply => "PR: Reply to Selected Thread",
            Self::PrResolveThread => "PR: Resolve / Unresolve Selected Thread",
            Self::PrMerge => "PR: Merge Pull Request",
        }
    }

    /// Applicable tab scope label shown in the command palette.
    pub const fn scope_label(self) -> &'static str {
        match self {
            Self::LogRevset
            | Self::LogCompare
            | Self::LogJumpWorkingCopy
            | Self::LogJumpConflict
            | Self::LogJumpRef
            | Self::Rebase
            | Self::Abandon => "Log",
            Self::ToggleHunk | Self::ClearHunks => "Diff",
            Self::ToggleDiffLayout => "Diff, Conflicts, PRs",
            Self::ConflictResolveHunk
            | Self::ConflictNextHunk
            | Self::ConflictPrevHunk
            | Self::ConflictTakeFile
            | Self::ConflictMarkResolved => "Conflicts",
            Self::AgentDiff
            | Self::AgentClose
            | Self::AgentCheckpoint
            | Self::AgentRollback
            | Self::AgentCompare
            | Self::AgentPromote => "Agents",
            Self::WatchToggle
            | Self::WatchFilterToggle
            | Self::WatchClear
            | Self::WorkspaceAdd
            | Self::WorkspaceRename
            | Self::WorkspaceRemove
            | Self::WorkspaceForget
            | Self::WorkspacePrune
            | Self::WorkspaceUpdateStale => "Workspaces",
            Self::OpRestore | Self::OpDiff | Self::OpCompare => "Oplog",
            Self::PrSync
            | Self::PrCheck
            | Self::PrCheckout
            | Self::PrCreate
            | Self::PrReady
            | Self::PrCycleDetailView
            | Self::PrViewDiff
            | Self::PrViewThreads
            | Self::PrReview
            | Self::PrReply
            | Self::PrResolveThread
            | Self::PrMerge => "PRs",
            Self::Clean => "Status",
            Self::OpenEditor => "Status, Diff, Conflicts",
            Self::OpenDiff => "Oplog, Agents, Evolog",
            Self::Restore => "Status, Diff",
            Self::Squash => "Log, Diff",
            Self::Split => "Status, Log, Diff",
            Self::Save
            | Self::Describe
            | Self::BranchSwitch
            | Self::BranchCreate
            | Self::BranchDelete
            | Self::Merge
            | Self::Revert
            | Self::Stash => "Status, Log",
            Self::ScrollLeft | Self::ScrollRight | Self::ResetHScroll | Self::ToggleWrap => {
                "Diff, Blame, Conflicts"
            }
            Self::NextBlock | Self::PrevBlock => "Diff, Conflicts",
            Self::Filter => "List Tabs",
            Self::PaneSearch | Self::SearchNext | Self::SearchPrev => "Detail Pane",
            _ => "Global",
        }
    }

    /// Returns the primary tab for single-tab actions so the command palette can switch
    /// to that tab if invoked from elsewhere.
    pub const fn primary_tab(self) -> Option<Tab> {
        match self {
            Self::LogRevset
            | Self::LogCompare
            | Self::LogJumpWorkingCopy
            | Self::LogJumpConflict
            | Self::LogJumpRef
            | Self::Rebase
            | Self::Abandon => Some(Tab::Log),
            Self::ToggleHunk | Self::ClearHunks => Some(Tab::Diff),
            Self::ConflictResolveHunk
            | Self::ConflictNextHunk
            | Self::ConflictPrevHunk
            | Self::ConflictTakeFile
            | Self::ConflictMarkResolved => Some(Tab::Conflicts),
            Self::AgentDiff
            | Self::AgentClose
            | Self::AgentCheckpoint
            | Self::AgentRollback
            | Self::AgentCompare
            | Self::AgentPromote => Some(Tab::Agents),
            Self::WatchToggle
            | Self::WatchFilterToggle
            | Self::WatchClear
            | Self::WorkspaceAdd
            | Self::WorkspaceRename
            | Self::WorkspaceRemove
            | Self::WorkspaceForget
            | Self::WorkspacePrune
            | Self::WorkspaceUpdateStale => Some(Tab::Workspaces),
            Self::OpRestore | Self::OpDiff | Self::OpCompare => Some(Tab::Oplog),
            Self::PrSync
            | Self::PrCheck
            | Self::PrCheckout
            | Self::PrCreate
            | Self::PrReady
            | Self::PrCycleDetailView
            | Self::PrViewDiff
            | Self::PrViewThreads
            | Self::PrReview
            | Self::PrReply
            | Self::PrResolveThread
            | Self::PrMerge => Some(Tab::PullRequests),
            Self::Clean => Some(Tab::Status),
            _ => None,
        }
    }

    /// Logical category used to group actions in the help overlay and command catalog.
    pub const fn category(self) -> &'static str {
        match self {
            Self::CommandPalette
            | Self::AdHocCommand
            | Self::SwitchTheme
            | Self::OpenEditor
            | Self::Quit
            | Self::Help
            | Self::ErrorInspector
            | Self::CopyIdentifier
            | Self::CancelOrClear
            | Self::CancelRemote
            | Self::Refresh => "General & Commands",
            Self::TogglePane
            | Self::NextTab
            | Self::PrevTab
            | Self::TabStatus
            | Self::TabLog
            | Self::TabDiff
            | Self::TabBlame
            | Self::TabEvolog
            | Self::TabConflicts
            | Self::TabAgents
            | Self::TabProof
            | Self::TabPrs
            | Self::TabWorkspaces
            | Self::TabOplog
            | Self::MoveDown
            | Self::MoveUp
            | Self::JumpTop
            | Self::JumpBottom
            | Self::HalfPageDown
            | Self::HalfPageUp
            | Self::PageDown
            | Self::PageUp
            | Self::Activate
            | Self::OpenBlame
            | Self::OpenDiff
            | Self::OpenEvolog
            | Self::LogJumpWorkingCopy
            | Self::LogJumpConflict
            | Self::LogJumpRef => "Navigation & Tabs",
            Self::LogRevset
            | Self::Filter
            | Self::PaneSearch
            | Self::SearchNext
            | Self::SearchPrev => "Search & Filter",
            Self::ScrollLeft
            | Self::ScrollRight
            | Self::ResetHScroll
            | Self::ToggleWrap
            | Self::ToggleDiffLayout
            | Self::NextBlock
            | Self::PrevBlock
            | Self::ToggleHunk
            | Self::ClearHunks => "Diff & Code View",
            Self::Undo
            | Self::Redo
            | Self::Save
            | Self::Describe
            | Self::BranchSwitch
            | Self::BranchCreate
            | Self::BranchDelete
            | Self::Restore
            | Self::Squash
            | Self::Split
            | Self::Rebase
            | Self::Abandon
            | Self::LogCompare
            | Self::OpRestore
            | Self::OpDiff
            | Self::OpCompare
            | Self::Merge
            | Self::Revert
            | Self::Clean
            | Self::Stash => "Working Copy & History",
            Self::ConflictResolveHunk
            | Self::ConflictNextHunk
            | Self::ConflictPrevHunk
            | Self::ConflictTakeFile
            | Self::ConflictMarkResolved => "Conflicts",
            Self::AgentDiff
            | Self::AgentClose
            | Self::AgentCheckpoint
            | Self::AgentRollback
            | Self::AgentCompare
            | Self::AgentPromote => "Agents",
            Self::WatchToggle
            | Self::WatchFilterToggle
            | Self::WatchClear
            | Self::WorkspaceAdd
            | Self::WorkspaceRename
            | Self::WorkspaceRemove
            | Self::WorkspaceForget
            | Self::WorkspacePrune
            | Self::WorkspaceUpdateStale => "Workspaces",
            Self::RemoteFetch
            | Self::RemotePull
            | Self::RemotePush
            | Self::GitSync
            | Self::GitMenu => "Remote & Git",
            Self::PrSync
            | Self::PrCheck
            | Self::PrCheckout
            | Self::PrCreate
            | Self::PrReady
            | Self::PrCycleDetailView
            | Self::PrViewDiff
            | Self::PrViewThreads
            | Self::PrReview
            | Self::PrReply
            | Self::PrResolveThread
            | Self::PrMerge => "Pull Requests",
        }
    }

    /// Returns the structured [`ActionMeta`] catalog entry for this action.
    pub const fn meta(self) -> ActionMeta {
        ActionMeta {
            action: self,
            title: self.label(),
            category: self.category(),
            scope: self.scope_label(),
        }
    }

    /// Returns whether this action is active on `tab` and its resolution priority
    /// (higher priority wins when two scoped actions share a default key).
    pub fn tab_priority(self, tab: Tab) -> Option<u8> {
        match self {
            // Tab-specific highest-priority actions (priority 3)
            Self::LogRevset
            | Self::LogCompare
            | Self::LogJumpWorkingCopy
            | Self::LogJumpConflict
            | Self::LogJumpRef
                if tab == Tab::Log =>
            {
                Some(3)
            }
            Self::ToggleHunk | Self::ClearHunks if tab == Tab::Diff => Some(3),
            Self::ToggleDiffLayout
                if matches!(tab, Tab::Diff | Tab::Conflicts | Tab::PullRequests) =>
            {
                Some(3)
            }
            Self::ConflictResolveHunk
            | Self::ConflictNextHunk
            | Self::ConflictPrevHunk
            | Self::ConflictTakeFile
            | Self::ConflictMarkResolved
                if tab == Tab::Conflicts =>
            {
                Some(3)
            }
            Self::WatchToggle
            | Self::WatchFilterToggle
            | Self::WatchClear
            | Self::WorkspaceAdd
            | Self::WorkspaceRename
            | Self::WorkspaceRemove
            | Self::WorkspaceForget
            | Self::WorkspacePrune
            | Self::WorkspaceUpdateStale
                if tab == Tab::Workspaces =>
            {
                Some(3)
            }
            Self::OpenDiff if matches!(tab, Tab::Oplog | Tab::Agents | Tab::Evolog) => Some(3),
            Self::AgentClose
            | Self::AgentCheckpoint
            | Self::AgentRollback
            | Self::AgentCompare
            | Self::AgentPromote
                if tab == Tab::Agents =>
            {
                Some(3)
            }
            Self::AgentDiff if tab == Tab::Agents => Some(2),
            Self::OpenEditor if matches!(tab, Tab::Status | Tab::Diff | Tab::Conflicts) => Some(3),
            Self::OpRestore | Self::OpDiff | Self::OpCompare if tab == Tab::Oplog => Some(3),
            Self::PrSync
            | Self::PrCheck
            | Self::PrCheckout
            | Self::PrCreate
            | Self::PrReady
            | Self::PrCycleDetailView
            | Self::PrViewDiff
            | Self::PrViewThreads
            | Self::PrReview
            | Self::PrReply
            | Self::PrResolveThread
            | Self::PrMerge
                if tab == Tab::PullRequests =>
            {
                Some(3)
            }
            Self::Clean if tab == Tab::Status => Some(3),
            Self::Rebase | Self::Abandon if tab == Tab::Log => Some(3),

            // Multi-tab scoped actions (priority 2)
            Self::Restore if matches!(tab, Tab::Status | Tab::Diff) => Some(2),
            Self::Squash if matches!(tab, Tab::Log | Tab::Diff) => Some(2),
            Self::Split if matches!(tab, Tab::Status | Tab::Log | Tab::Diff) => Some(2),
            Self::Save
            | Self::Describe
            | Self::BranchSwitch
            | Self::BranchCreate
            | Self::BranchDelete
            | Self::Merge
            | Self::Revert
            | Self::Stash
                if matches!(tab, Tab::Status | Tab::Log) =>
            {
                Some(2)
            }
            Self::ScrollLeft | Self::ScrollRight | Self::ResetHScroll | Self::ToggleWrap
                if matches!(
                    tab,
                    Tab::Status | Tab::Diff | Tab::Blame | Tab::Conflicts | Tab::PullRequests
                ) =>
            {
                Some(2)
            }
            Self::NextBlock | Self::PrevBlock if matches!(tab, Tab::Diff | Tab::Conflicts) => {
                Some(2)
            }
            Self::Filter if tab.has_list() => Some(2),
            Self::GitMenu if tab != Tab::PullRequests => Some(2),

            // Global actions (priority 1)
            Self::CommandPalette
            | Self::AdHocCommand
            | Self::SwitchTheme
            | Self::Quit
            | Self::Help
            | Self::ErrorInspector
            | Self::CopyIdentifier
            | Self::CancelOrClear
            | Self::CancelRemote
            | Self::Refresh
            | Self::TogglePane
            | Self::NextTab
            | Self::PrevTab
            | Self::TabStatus
            | Self::TabLog
            | Self::TabDiff
            | Self::TabBlame
            | Self::TabEvolog
            | Self::TabConflicts
            | Self::TabAgents
            | Self::TabProof
            | Self::TabPrs
            | Self::TabWorkspaces
            | Self::TabOplog
            | Self::MoveDown
            | Self::MoveUp
            | Self::JumpTop
            | Self::JumpBottom
            | Self::HalfPageDown
            | Self::HalfPageUp
            | Self::PageDown
            | Self::PageUp
            | Self::Activate
            | Self::OpenBlame
            | Self::OpenEvolog
            | Self::Undo
            | Self::Redo
            | Self::RemoteFetch
            | Self::RemotePull
            | Self::RemotePush
            | Self::GitSync => Some(1),

            _ => None,
        }
    }
}
