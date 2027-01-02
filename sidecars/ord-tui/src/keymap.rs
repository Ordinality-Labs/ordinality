//! Configurable action-based keymap for `ord-tui`.
//!
//! `Ctrl+c` is reserved as a non-remappable emergency exit binding across all
//! modes and modals. All other normal-mode bindings can be customized via
//! `[keys]` in the user's TOML configuration file, and the `?` help overlay
//! renders dynamically from the active [`Keymap`].

use std::collections::BTreeMap;
use std::fmt;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::Tab;

/// Logical user actions dispatched from normal mode in `ord-tui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    CommandPalette,
    AdHocCommand,
    SwitchTheme,
    OpenEditor,
    Quit,
    Help,
    ErrorInspector,
    CopyIdentifier,
    CancelOrClear,
    CancelRemote,
    Refresh,
    TogglePane,
    NextTab,
    PrevTab,
    TabStatus,
    TabLog,
    TabDiff,
    TabBlame,
    TabEvolog,
    TabConflicts,
    TabAgents,
    TabProof,
    TabPrs,
    TabWorkspaces,
    TabOplog,
    MoveDown,
    MoveUp,
    JumpTop,
    JumpBottom,
    HalfPageDown,
    HalfPageUp,
    PageDown,
    PageUp,
    Activate,
    LogRevset,
    LogCompare,
    Filter,
    PaneSearch,
    SearchNext,
    SearchPrev,
    OpenBlame,
    OpenDiff,
    OpenEvolog,
    ScrollLeft,
    ScrollRight,
    ResetHScroll,
    ToggleWrap,
    ToggleDiffLayout,
    NextBlock,
    PrevBlock,
    ToggleHunk,
    ClearHunks,
    Undo,
    Redo,
    Save,
    Describe,
    BranchSwitch,
    BranchCreate,
    BranchDelete,
    Restore,
    Squash,
    Split,
    Rebase,
    Abandon,
    OpRestore,
    OpDiff,
    OpCompare,
    Merge,
    Revert,
    Clean,
    Stash,
    ConflictResolveHunk,
    ConflictNextHunk,
    ConflictPrevHunk,
    ConflictTakeFile,
    ConflictMarkResolved,
    AgentDiff,
    AgentClose,
    AgentCheckpoint,
    AgentRollback,
    AgentCompare,
    AgentPromote,
    WatchToggle,
    WatchFilterToggle,
    WatchClear,
    WorkspaceAdd,
    WorkspaceRename,
    WorkspaceRemove,
    WorkspaceForget,
    WorkspacePrune,
    WorkspaceUpdateStale,
    RemoteFetch,
    RemotePull,
    RemotePush,
    GitSync,
    GitMenu,
    PrSync,
    PrCheck,
    PrCheckout,
    PrCreate,
    PrReady,
}

impl Action {
    /// Parses a snake_case or kebab-case action name from TOML `[keys]`.
    pub fn from_name(name: &str) -> Option<Self> {
        let norm = name.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "command_palette" | "palette" => Some(Self::CommandPalette),
            "ad_hoc_command" | "command" | "shell" => Some(Self::AdHocCommand),
            "switch_theme" | "theme" => Some(Self::SwitchTheme),
            "open_editor" | "editor" | "edit" => Some(Self::OpenEditor),
            "quit" => Some(Self::Quit),
            "help" => Some(Self::Help),
            "error_inspector" | "errors" => Some(Self::ErrorInspector),
            "copy_identifier" | "copy" | "yank" => Some(Self::CopyIdentifier),
            "cancel_or_clear" | "cancel" => Some(Self::CancelOrClear),
            "cancel_remote" => Some(Self::CancelRemote),
            "refresh" => Some(Self::Refresh),
            "toggle_pane" => Some(Self::TogglePane),
            "next_tab" => Some(Self::NextTab),
            "prev_tab" => Some(Self::PrevTab),
            "tab_status" => Some(Self::TabStatus),
            "tab_log" => Some(Self::TabLog),
            "tab_diff" => Some(Self::TabDiff),
            "tab_blame" => Some(Self::TabBlame),
            "tab_evolog" => Some(Self::TabEvolog),
            "tab_conflicts" => Some(Self::TabConflicts),
            "tab_agents" => Some(Self::TabAgents),
            "tab_proof" => Some(Self::TabProof),
            "tab_prs" => Some(Self::TabPrs),
            "tab_workspaces" => Some(Self::TabWorkspaces),
            "tab_oplog" => Some(Self::TabOplog),
            "move_down" | "down" => Some(Self::MoveDown),
            "move_up" | "up" => Some(Self::MoveUp),
            "jump_top" => Some(Self::JumpTop),
            "jump_bottom" => Some(Self::JumpBottom),
            "half_page_down" => Some(Self::HalfPageDown),
            "half_page_up" => Some(Self::HalfPageUp),
            "page_down" => Some(Self::PageDown),
            "page_up" => Some(Self::PageUp),
            "activate" => Some(Self::Activate),
            "log_revset" => Some(Self::LogRevset),
            "log_compare" | "compare_revisions" => Some(Self::LogCompare),
            "filter" => Some(Self::Filter),
            "pane_search" | "search" => Some(Self::PaneSearch),
            "search_next" => Some(Self::SearchNext),
            "search_prev" => Some(Self::SearchPrev),
            "open_blame" | "blame" => Some(Self::OpenBlame),
            "open_diff" | "diff" => Some(Self::OpenDiff),
            "open_evolog" | "evolog" => Some(Self::OpenEvolog),
            "scroll_left" => Some(Self::ScrollLeft),
            "scroll_right" => Some(Self::ScrollRight),
            "reset_hscroll" => Some(Self::ResetHScroll),
            "toggle_wrap" => Some(Self::ToggleWrap),
            "toggle_diff_layout" | "diff_layout" | "side_by_side" | "split_diff" => {
                Some(Self::ToggleDiffLayout)
            }
            "next_block" | "next_hunk" => Some(Self::NextBlock),
            "prev_block" | "prev_hunk" => Some(Self::PrevBlock),
            "toggle_hunk" => Some(Self::ToggleHunk),
            "clear_hunks" => Some(Self::ClearHunks),
            "undo" => Some(Self::Undo),
            "redo" => Some(Self::Redo),
            "save" => Some(Self::Save),
            "describe" => Some(Self::Describe),
            "branch_switch" => Some(Self::BranchSwitch),
            "branch_create" => Some(Self::BranchCreate),
            "branch_delete" => Some(Self::BranchDelete),
            "restore" => Some(Self::Restore),
            "squash" => Some(Self::Squash),
            "split" => Some(Self::Split),
            "rebase" => Some(Self::Rebase),
            "abandon" => Some(Self::Abandon),
            "op_restore" => Some(Self::OpRestore),
            "op_diff" | "op_delta" | "op_diff_current" => Some(Self::OpDiff),
            "op_compare" | "compare_ops" => Some(Self::OpCompare),
            "merge" => Some(Self::Merge),
            "revert" => Some(Self::Revert),
            "clean" => Some(Self::Clean),
            "stash" => Some(Self::Stash),
            "conflict_resolve_hunk" => Some(Self::ConflictResolveHunk),
            "conflict_next_hunk" => Some(Self::ConflictNextHunk),
            "conflict_prev_hunk" => Some(Self::ConflictPrevHunk),
            "conflict_take_file" => Some(Self::ConflictTakeFile),
            "conflict_mark_resolved" => Some(Self::ConflictMarkResolved),
            "agent_diff" => Some(Self::AgentDiff),
            "agent_close" => Some(Self::AgentClose),
            "agent_checkpoint" => Some(Self::AgentCheckpoint),
            "agent_rollback" => Some(Self::AgentRollback),
            "agent_compare" => Some(Self::AgentCompare),
            "agent_promote" => Some(Self::AgentPromote),
            "watch_toggle" => Some(Self::WatchToggle),
            "watch_filter_toggle" => Some(Self::WatchFilterToggle),
            "watch_clear" => Some(Self::WatchClear),
            "workspace_add" => Some(Self::WorkspaceAdd),
            "workspace_rename" => Some(Self::WorkspaceRename),
            "workspace_remove" => Some(Self::WorkspaceRemove),
            "workspace_forget" => Some(Self::WorkspaceForget),
            "workspace_prune" => Some(Self::WorkspacePrune),
            "workspace_update_stale" => Some(Self::WorkspaceUpdateStale),
            "remote_fetch" => Some(Self::RemoteFetch),
            "remote_pull" => Some(Self::RemotePull),
            "remote_push" => Some(Self::RemotePush),
            "git_sync" => Some(Self::GitSync),
            "git_menu" => Some(Self::GitMenu),
            "pr_sync" => Some(Self::PrSync),
            "pr_check" => Some(Self::PrCheck),
            "pr_checkout" => Some(Self::PrCheckout),
            "pr_create" => Some(Self::PrCreate),
            "pr_ready" => Some(Self::PrReady),
            _ => None,
        }
    }

    /// Returns whether this action is active on `tab` and its resolution priority
    /// (higher priority wins when two scoped actions share a default key).
    pub fn tab_priority(self, tab: Tab) -> Option<u8> {
        match self {
            // Tab-specific highest-priority actions (priority 3)
            Self::LogRevset | Self::LogCompare if tab == Tab::Log => Some(3),
            Self::ToggleHunk | Self::ClearHunks if tab == Tab::Diff => Some(3),
            Self::ToggleDiffLayout if matches!(tab, Tab::Diff | Tab::Conflicts) => Some(3),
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
            Self::PrSync | Self::PrCheck | Self::PrCheckout | Self::PrCreate | Self::PrReady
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
                if matches!(tab, Tab::Status | Tab::Diff | Tab::Blame | Tab::Conflicts) =>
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

/// Normalized keyboard binding used for matching and formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyBinding {
    pub code: KeyCode,
    pub modifiers: KeyModifiers,
}

impl KeyBinding {
    pub const fn new(code: KeyCode, modifiers: KeyModifiers) -> Self {
        Self { code, modifiers }
    }

    pub const fn char(ch: char) -> Self {
        Self {
            code: KeyCode::Char(ch),
            modifiers: KeyModifiers::NONE,
        }
    }

    pub const fn ctrl(ch: char) -> Self {
        Self {
            code: KeyCode::Char(ch),
            modifiers: KeyModifiers::CONTROL,
        }
    }

    /// Normalizes a raw crossterm `KeyEvent` into a canonical [`KeyBinding`].
    pub fn from_event(event: KeyEvent) -> Self {
        let mut modifiers = event.modifiers;
        let code = match event.code {
            KeyCode::Char(ch) if modifiers.contains(KeyModifiers::CONTROL) => {
                modifiers.remove(KeyModifiers::SHIFT);
                KeyCode::Char(ch.to_ascii_lowercase())
            }
            KeyCode::Char(ch) => {
                modifiers.remove(KeyModifiers::SHIFT);
                KeyCode::Char(ch)
            }
            KeyCode::BackTab => {
                modifiers.remove(KeyModifiers::SHIFT);
                KeyCode::BackTab
            }
            other => other,
        };
        Self { code, modifiers }
    }

    /// Returns `true` if this binding is the reserved emergency exit (`Ctrl+c`).
    pub fn is_emergency_exit(self) -> bool {
        self.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(self.code, KeyCode::Char('c') | KeyCode::Char('C'))
    }

    /// Parses a human-readable key specification such as `"q"`, `"S"`, `"Space"`,
    /// `"Ctrl+d"`, `"Shift+Tab"`, `"PgUp"`, or `"Esc"`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty key binding".to_owned());
        }
        if trimmed == "+" {
            return Ok(Self::char('+'));
        }
        if trimmed == "-" {
            return Ok(Self::char('-'));
        }

        let mut modifiers = KeyModifiers::NONE;
        let mut key_part = trimmed;
        if trimmed.contains('+') {
            let parts: Vec<&str> = trimmed.split('+').collect();
            let Some((last, mods)) = parts.split_last() else {
                return Err(format!("invalid key binding `{raw}`"));
            };
            for m in mods {
                match m.trim().to_ascii_lowercase().as_str() {
                    "ctrl" | "control" | "c" => modifiers |= KeyModifiers::CONTROL,
                    "alt" | "meta" | "m" => modifiers |= KeyModifiers::ALT,
                    "shift" | "s" => modifiers |= KeyModifiers::SHIFT,
                    other => {
                        return Err(format!("unknown modifier `{other}` in key binding `{raw}`"));
                    }
                }
            }
            key_part = last.trim();
        }

        let code = parse_key_code(key_part, &mut modifiers)?;
        Ok(Self::from_event(KeyEvent::new(code, modifiers)))
    }
}

fn parse_key_code(part: &str, modifiers: &mut KeyModifiers) -> Result<KeyCode, String> {
    if part.chars().count() == 1 {
        let ch = part.chars().next().unwrap_or(' ');
        if modifiers.contains(KeyModifiers::SHIFT) && ch.is_ascii_alphabetic() {
            modifiers.remove(KeyModifiers::SHIFT);
            return Ok(KeyCode::Char(ch.to_ascii_uppercase()));
        }
        return Ok(KeyCode::Char(ch));
    }

    match part.to_ascii_lowercase().as_str() {
        "space" => Ok(KeyCode::Char(' ')),
        "enter" | "return" => Ok(KeyCode::Enter),
        "esc" | "escape" => Ok(KeyCode::Esc),
        "tab" => {
            if modifiers.contains(KeyModifiers::SHIFT) {
                modifiers.remove(KeyModifiers::SHIFT);
                Ok(KeyCode::BackTab)
            } else {
                Ok(KeyCode::Tab)
            }
        }
        "backtab" => {
            modifiers.remove(KeyModifiers::SHIFT);
            Ok(KeyCode::BackTab)
        }
        "up" => Ok(KeyCode::Up),
        "down" => Ok(KeyCode::Down),
        "left" => Ok(KeyCode::Left),
        "right" => Ok(KeyCode::Right),
        "home" => Ok(KeyCode::Home),
        "end" => Ok(KeyCode::End),
        "pageup" | "pgup" => Ok(KeyCode::PageUp),
        "pagedown" | "pgdn" => Ok(KeyCode::PageDown),
        "backspace" | "bs" => Ok(KeyCode::Backspace),
        "delete" | "del" => Ok(KeyCode::Delete),
        other => {
            if let Some(num) = other.strip_prefix('f').and_then(|s| s.parse::<u8>().ok())
                && (1..=12).contains(&num)
            {
                return Ok(KeyCode::F(num));
            }
            Err(format!("unknown key `{part}`"))
        }
    }
}

impl fmt::Display for KeyBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.modifiers.contains(KeyModifiers::CONTROL) {
            f.write_str("Ctrl+")?;
        }
        if self.modifiers.contains(KeyModifiers::ALT) {
            f.write_str("Alt+")?;
        }
        if self.modifiers.contains(KeyModifiers::SHIFT) {
            f.write_str("Shift+")?;
        }
        match self.code {
            KeyCode::Char(' ') => f.write_str("Space"),
            KeyCode::Char(ch) => write!(f, "{ch}"),
            KeyCode::Enter => f.write_str("Enter"),
            KeyCode::Esc => f.write_str("Esc"),
            KeyCode::Tab => f.write_str("Tab"),
            KeyCode::BackTab => f.write_str("Shift+Tab"),
            KeyCode::Up => f.write_str("Up"),
            KeyCode::Down => f.write_str("Down"),
            KeyCode::Left => f.write_str("Left"),
            KeyCode::Right => f.write_str("Right"),
            KeyCode::Home => f.write_str("Home"),
            KeyCode::End => f.write_str("End"),
            KeyCode::PageUp => f.write_str("PgUp"),
            KeyCode::PageDown => f.write_str("PgDn"),
            KeyCode::Backspace => f.write_str("Backspace"),
            KeyCode::Delete => f.write_str("Del"),
            KeyCode::F(n) => write!(f, "F{n}"),
            other => write!(f, "{other:?}"),
        }
    }
}

/// Action-to-keybinding table with context-aware lookup and dynamic help rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keymap {
    bindings: BTreeMap<Action, Vec<KeyBinding>>,
}

impl Default for Keymap {
    fn default() -> Self {
        let mut bindings = BTreeMap::new();
        let defaults: &[(Action, &[KeyBinding])] = &[
            (Action::CommandPalette, &[KeyBinding::ctrl('p')]),
            (Action::AdHocCommand, &[KeyBinding::char(':')]),
            (Action::SwitchTheme, &[KeyBinding::char('T')]),
            (Action::OpenEditor, &[KeyBinding::char('e')]),
            (Action::Quit, &[KeyBinding::char('q')]),
            (Action::Help, &[KeyBinding::char('?')]),
            (Action::ErrorInspector, &[KeyBinding::char('E')]),
            (
                Action::CopyIdentifier,
                &[KeyBinding::char('C'), KeyBinding::ctrl('y')],
            ),
            (
                Action::CancelOrClear,
                &[KeyBinding::new(KeyCode::Esc, KeyModifiers::NONE)],
            ),
            (Action::CancelRemote, &[KeyBinding::ctrl('x')]),
            (Action::Refresh, &[KeyBinding::char('r')]),
            (
                Action::TogglePane,
                &[
                    KeyBinding::new(KeyCode::Tab, KeyModifiers::NONE),
                    KeyBinding::new(KeyCode::BackTab, KeyModifiers::NONE),
                ],
            ),
            (Action::NextTab, &[KeyBinding::char(']')]),
            (Action::PrevTab, &[KeyBinding::char('[')]),
            (Action::TabStatus, &[KeyBinding::char('1')]),
            (Action::TabLog, &[KeyBinding::char('2')]),
            (Action::TabDiff, &[KeyBinding::char('3')]),
            (Action::TabBlame, &[KeyBinding::char('4')]),
            (Action::TabEvolog, &[KeyBinding::char('5')]),
            (Action::TabConflicts, &[KeyBinding::char('6')]),
            (Action::TabAgents, &[KeyBinding::char('7')]),
            (Action::TabProof, &[KeyBinding::char('8')]),
            (Action::TabPrs, &[KeyBinding::char('9')]),
            (Action::TabWorkspaces, &[KeyBinding::char('0')]),
            (Action::TabOplog, &[KeyBinding::char('-')]),
            (
                Action::MoveDown,
                &[
                    KeyBinding::char('j'),
                    KeyBinding::new(KeyCode::Down, KeyModifiers::NONE),
                ],
            ),
            (
                Action::MoveUp,
                &[
                    KeyBinding::char('k'),
                    KeyBinding::new(KeyCode::Up, KeyModifiers::NONE),
                ],
            ),
            (Action::JumpTop, &[KeyBinding::char('g')]),
            (Action::JumpBottom, &[KeyBinding::char('G')]),
            (Action::HalfPageDown, &[KeyBinding::ctrl('d')]),
            (Action::HalfPageUp, &[KeyBinding::ctrl('u')]),
            (
                Action::PageDown,
                &[KeyBinding::new(KeyCode::PageDown, KeyModifiers::NONE)],
            ),
            (
                Action::PageUp,
                &[KeyBinding::new(KeyCode::PageUp, KeyModifiers::NONE)],
            ),
            (
                Action::Activate,
                &[KeyBinding::new(KeyCode::Enter, KeyModifiers::NONE)],
            ),
            (Action::LogRevset, &[KeyBinding::char('/')]),
            (Action::LogCompare, &[KeyBinding::char('m')]),
            (
                Action::Filter,
                &[KeyBinding::char('/'), KeyBinding::char('f')],
            ),
            (Action::PaneSearch, &[KeyBinding::char('/')]),
            (Action::SearchNext, &[KeyBinding::char('n')]),
            (Action::SearchPrev, &[KeyBinding::char('N')]),
            (Action::OpenBlame, &[KeyBinding::char('b')]),
            (Action::OpenDiff, &[KeyBinding::char('d')]),
            (Action::OpenEvolog, &[KeyBinding::char('e')]),
            (
                Action::ScrollLeft,
                &[
                    KeyBinding::char('h'),
                    KeyBinding::new(KeyCode::Left, KeyModifiers::NONE),
                ],
            ),
            (
                Action::ScrollRight,
                &[
                    KeyBinding::char('l'),
                    KeyBinding::new(KeyCode::Right, KeyModifiers::NONE),
                ],
            ),
            (
                Action::ResetHScroll,
                &[KeyBinding::new(KeyCode::Home, KeyModifiers::NONE)],
            ),
            (Action::ToggleWrap, &[KeyBinding::char('W')]),
            (Action::ToggleDiffLayout, &[KeyBinding::char('v')]),
            (Action::NextBlock, &[KeyBinding::char('}')]),
            (Action::PrevBlock, &[KeyBinding::char('{')]),
            (Action::ToggleHunk, &[KeyBinding::char(' ')]),
            (Action::ClearHunks, &[KeyBinding::char('c')]),
            (Action::Undo, &[KeyBinding::char('u')]),
            (Action::Redo, &[KeyBinding::char('U')]),
            (Action::Save, &[KeyBinding::char('s')]),
            (Action::Describe, &[KeyBinding::char('d')]),
            (Action::BranchSwitch, &[KeyBinding::char('c')]),
            (Action::BranchCreate, &[KeyBinding::char('n')]),
            (Action::BranchDelete, &[KeyBinding::char('D')]),
            (Action::Restore, &[KeyBinding::char('x')]),
            (Action::Squash, &[KeyBinding::char('S')]),
            (Action::Split, &[KeyBinding::char('L')]),
            (Action::Rebase, &[KeyBinding::char('R')]),
            (Action::Abandon, &[KeyBinding::char('A')]),
            (Action::OpRestore, &[KeyBinding::char('R')]),
            (Action::OpDiff, &[KeyBinding::char('D')]),
            (Action::OpCompare, &[KeyBinding::char('m')]),
            (Action::Merge, &[KeyBinding::char('M')]),
            (Action::Revert, &[KeyBinding::char('v')]),
            (Action::Clean, &[KeyBinding::char('X')]),
            (Action::Stash, &[KeyBinding::char('z')]),
            (Action::ConflictResolveHunk, &[KeyBinding::char('h')]),
            (Action::ConflictNextHunk, &[KeyBinding::char('n')]),
            (Action::ConflictPrevHunk, &[KeyBinding::char('N')]),
            (Action::ConflictTakeFile, &[KeyBinding::char('t')]),
            (Action::ConflictMarkResolved, &[KeyBinding::char('m')]),
            (Action::AgentDiff, &[KeyBinding::char('d')]),
            (Action::AgentClose, &[KeyBinding::char('x')]),
            (Action::AgentCheckpoint, &[KeyBinding::char('c')]),
            (Action::AgentRollback, &[KeyBinding::char('R')]),
            (Action::AgentCompare, &[KeyBinding::char('m')]),
            (Action::AgentPromote, &[KeyBinding::char('P')]),
            (Action::WatchToggle, &[KeyBinding::char('w')]),
            (Action::WatchFilterToggle, &[KeyBinding::char('a')]),
            (Action::WatchClear, &[KeyBinding::char('c')]),
            (Action::WorkspaceAdd, &[KeyBinding::char('n')]),
            (Action::WorkspaceRename, &[KeyBinding::char('R')]),
            (Action::WorkspaceRemove, &[KeyBinding::char('x')]),
            (Action::WorkspaceForget, &[KeyBinding::char('D')]),
            (Action::WorkspacePrune, &[KeyBinding::char('P')]),
            (Action::WorkspaceUpdateStale, &[KeyBinding::char('U')]),
            (Action::RemoteFetch, &[KeyBinding::char('F')]),
            (Action::RemotePull, &[KeyBinding::char('p')]),
            (Action::RemotePush, &[KeyBinding::char('P')]),
            (Action::GitSync, &[KeyBinding::char('Y')]),
            (Action::GitMenu, &[KeyBinding::char('y')]),
            (Action::PrSync, &[KeyBinding::char('y')]),
            (Action::PrCheck, &[KeyBinding::char('K')]),
            (Action::PrCheckout, &[KeyBinding::char('o')]),
            (Action::PrCreate, &[KeyBinding::char('N')]),
            (Action::PrReady, &[KeyBinding::char('M')]),
        ];
        for &(action, keys) in defaults {
            bindings.insert(action, keys.to_vec());
        }
        Self { bindings }
    }
}

impl Keymap {
    /// Overrides the bindings for `action` from user config strings.
    /// Rejects empty lists and any attempt to bind the reserved `Ctrl+c` exit key.
    pub fn set_action_bindings(&mut self, action: Action, specs: &[String]) -> Result<(), String> {
        if specs.is_empty() {
            return Err("key binding list must not be empty".to_owned());
        }
        let mut parsed = Vec::with_capacity(specs.len());
        for spec in specs {
            let binding = KeyBinding::parse(spec)?;
            if binding.is_emergency_exit() {
                return Err(
                    "Ctrl+c is reserved as the non-remappable emergency exit binding".to_owned(),
                );
            }
            if !parsed.contains(&binding) {
                parsed.push(binding);
            }
        }
        self.bindings.insert(action, parsed);
        Ok(())
    }

    /// Resolves `event` into the highest-priority active [`Action`] for `tab`.
    pub fn resolve(&self, event: KeyEvent, tab: Tab) -> Option<Action> {
        let needle = KeyBinding::from_event(event);
        if needle.is_emergency_exit() {
            return None;
        }
        let mut best: Option<(u8, Action)> = None;
        for (&action, keys) in &self.bindings {
            if !keys.contains(&needle) {
                continue;
            }
            let Some(prio) = action.tab_priority(tab) else {
                continue;
            };
            if best.is_none_or(|(best_prio, _)| prio > best_prio) {
                best = Some((prio, action));
            }
        }
        best.map(|(_, action)| action)
    }

    /// Returns `true` if `event` matches any configured binding for `action`.
    pub fn matches_action(&self, event: KeyEvent, action: Action) -> bool {
        let needle = KeyBinding::from_event(event);
        if needle.is_emergency_exit() {
            return false;
        }
        self.bindings_for(action).contains(&needle)
    }

    /// Returns the configured bindings for `action`.
    pub fn bindings_for(&self, action: Action) -> &[KeyBinding] {
        self.bindings.get(&action).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Formats the bindings for `action` separated by `/`.
    pub fn label(&self, action: Action) -> String {
        self.bindings
            .get(&action)
            .map(|keys| {
                keys.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_else(|| "?".to_owned())
    }
}
