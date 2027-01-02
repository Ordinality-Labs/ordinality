//! Composable toolset profiles for scoping `ord-mcp`'s `tools/list` and `tools/call` surface.

use clap::builder::PossibleValue;
use clap::ValueEnum;

/// Named toolset profile selectable via `--toolset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Toolset {
    /// Focused daily coding-agent workflow (14 tools: core inspect + safe local mutations; default when `--toolset` is omitted).
    Core,
    /// Read-only local repository inspection, file search/show/annotate, and verification tools.
    Inspect,
    /// Local and remote repository mutation tools (working copy, history, branches, workspaces, bisect).
    Mutate,
    /// Delegated agent run lifecycle, checkpoint, rollback, and policy tools.
    Agent,
    /// Pull-request readiness, review, stack sync, and forge lifecycle tools.
    Pr,
    /// All registered MCP tools.
    Full,
}

impl ValueEnum for Toolset {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Core,
            Self::Inspect,
            Self::Mutate,
            Self::Agent,
            Self::Pr,
            Self::Full,
        ]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(match self {
            Self::Core => PossibleValue::new("core").help(
                "Focused daily coding-agent workflow (14 tools: core inspect + safe local mutations; default when `--toolset` is omitted).",
            ),
            Self::Inspect => PossibleValue::new("inspect").help(
                "Read-only local repository inspection, file search/show/annotate, and verification tools.",
            ),
            Self::Mutate => PossibleValue::new("mutate").help(
                "Local and remote repository mutation tools (working copy, history, branches, workspaces, bisect).",
            ),
            Self::Agent => PossibleValue::new("agent")
                .help("Delegated agent run lifecycle, checkpoint, rollback, and policy tools."),
            Self::Pr => PossibleValue::new("pr")
                .help("Pull-request readiness, review, stack sync, and forge lifecycle tools."),
            Self::Full => PossibleValue::new("full").help("All registered MCP tools."),
        })
    }
}

impl Toolset {
    /// Canonical CLI name for this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Inspect => "inspect",
            Self::Mutate => "mutate",
            Self::Agent => "agent",
            Self::Pr => "pr",
            Self::Full => "full",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Core => 1 << 0,
            Self::Inspect => 1 << 1,
            Self::Mutate => 1 << 2,
            Self::Agent => 1 << 3,
            Self::Pr => 1 << 4,
            Self::Full => 1 << 5,
        }
    }
}

/// Core daily coding-agent workflow (< 20 tools).
pub const CORE_TOOLS: &[&str] = &[
    "ord_context",
    "ord_status",
    "ord_diff",
    "ord_log",
    "ord_show",
    "ord_branch_list",
    "ord_file_show",
    "ord_file_list",
    "ord_file_search",
    "ord_save",
    "ord_describe",
    "ord_switch",
    "ord_undo",
    "ord_redo",
];

/// Read-only local inspection, file reading, and verification tools.
pub const INSPECT_TOOLS: &[&str] = &[
    "ord_context",
    "ord_status",
    "ord_diff",
    "ord_log",
    "ord_show",
    "ord_branch_list",
    "ord_file_show",
    "ord_file_list",
    "ord_file_search",
    "ord_file_annotate",
    "ord_range_diff",
    "ord_provenance",
    "ord_rehearse_inventory",
    "ord_rehearse_pairs",
    "ord_rehearse_plan",
    "ord_rehearse_package",
    "ord_doctor",
    "ord_verify",
    "ord_proof_show",
    "ord_proof_verify",
    "ord_resolve_list",
    "ord_resolve_show",
    "ord_stash_list",
    "ord_stash_show",
    "ord_bisect_status",
    "ord_workspace_list",
    "ord_evolog",
    "ord_op_log",
    "ord_op_show",
    "ord_op_diff",
];

/// Working-copy, history, branch, conflict, bisect, workspace, and remote mutation tools.
pub const MUTATE_TOOLS: &[&str] = &[
    "ord_save",
    "ord_describe",
    "ord_switch",
    "ord_undo",
    "ord_redo",
    "ord_rebase",
    "ord_squash",
    "ord_absorb",
    "ord_merge",
    "ord_split",
    "ord_fix",
    "ord_cherry_pick",
    "ord_abandon",
    "ord_revert",
    "ord_op_restore",
    "ord_stash",
    "ord_restore",
    "ord_resolve_apply",
    "ord_branch_create",
    "ord_branch_set",
    "ord_branch_rename",
    "ord_branch_track",
    "ord_branch_untrack",
    "ord_branch_delete",
    "ord_bisect_start",
    "ord_bisect_good",
    "ord_bisect_bad",
    "ord_bisect_skip",
    "ord_bisect_run",
    "ord_bisect_reset",
    "ord_workspace_add",
    "ord_workspace_remove",
    "ord_workspace_prune",
    "ord_workspace_update_stale",
    "ord_doctor_fix",
    "ord_proof_create",
    "ord_fetch",
    "ord_pull",
    "ord_push",
];

/// Delegated agent run lifecycle, checkpoint, and policy tools.
pub const AGENT_TOOLS: &[&str] = &[
    "ord_agent_list",
    "ord_agent_show",
    "ord_agent_policy",
    "ord_agent_checkpoint",
    "ord_agent_checkpoint_list",
    "ord_agent_checkpoint_show",
    "ord_agent_checkpoint_diff",
    "ord_agent_rollback",
    "ord_agent_diff",
    "ord_agent_compare",
    "ord_agent_promote",
    "ord_agent_close",
];

/// Pull-request readiness, review, stack sync, and forge lifecycle tools.
pub const PR_TOOLS: &[&str] = &[
    "ord_pr_check",
    "ord_pr_status",
    "ord_pr_view",
    "ord_pr_comments",
    "ord_pr_checks",
    "ord_pr_list",
    "ord_pr_diff",
    "ord_pr_create",
    "ord_pr_review",
    "ord_pr_reply",
    "ord_pr_resolve_thread",
    "ord_pr_sync",
    "ord_pr_merge",
    "ord_pr_ready",
    "ord_pr_edit",
    "ord_pr_close",
    "ord_pr_reopen",
    "ord_pr_checkout",
];

/// Returns the focused [`Toolset`] profiles (excluding [`Toolset::Full`]) that include `tool_name`.
pub fn profiles_for_tool(tool_name: &str) -> Vec<Toolset> {
    let mut profiles = Vec::new();
    if CORE_TOOLS.contains(&tool_name) {
        profiles.push(Toolset::Core);
    }
    if INSPECT_TOOLS.contains(&tool_name) {
        profiles.push(Toolset::Inspect);
    }
    if MUTATE_TOOLS.contains(&tool_name) {
        profiles.push(Toolset::Mutate);
    }
    if AGENT_TOOLS.contains(&tool_name) {
        profiles.push(Toolset::Agent);
    }
    if PR_TOOLS.contains(&tool_name) {
        profiles.push(Toolset::Pr);
    }
    profiles
}

/// Bitmask of active [`Toolset`] profiles. Defaults to [`ToolsetMask::CORE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolsetMask(u8);

impl ToolsetMask {
    /// Focused daily coding-agent profile (`CORE_TOOLS`, 14 tools).
    pub const CORE: Self = Self(Toolset::Core.bit());

    /// Allows every tool in the catalog.
    pub const FULL: Self = Self(Toolset::Full.bit());

    /// Builds a mask from one or more selected profiles. An empty slice defaults to [`Self::CORE`].
    pub fn from_toolsets(toolsets: &[Toolset]) -> Self {
        if toolsets.is_empty() {
            return Self::CORE;
        }
        let mut bits = 0u8;
        for &ts in toolsets {
            bits |= ts.bit();
        }
        Self(bits)
    }

    /// Returns `true` when the active mask includes `Toolset::Full`.
    pub const fn is_full(self) -> bool {
        (self.0 & Toolset::Full.bit()) != 0
    }

    /// Returns the active [`Toolset`] profiles in deterministic order.
    pub fn active_toolsets(self) -> Vec<Toolset> {
        if self.is_full() {
            return vec![Toolset::Full];
        }
        let mut active = Vec::new();
        for ts in [
            Toolset::Core,
            Toolset::Inspect,
            Toolset::Mutate,
            Toolset::Agent,
            Toolset::Pr,
        ] {
            if self.contains(ts) {
                active.push(ts);
            }
        }
        active
    }

    /// Returns `true` if `tool_name` belongs to at least one active profile in this mask.
    pub fn allows_tool(self, tool_name: &str) -> bool {
        if self.is_full() {
            return true;
        }
        (self.contains(Toolset::Core) && CORE_TOOLS.contains(&tool_name))
            || (self.contains(Toolset::Inspect) && INSPECT_TOOLS.contains(&tool_name))
            || (self.contains(Toolset::Mutate) && MUTATE_TOOLS.contains(&tool_name))
            || (self.contains(Toolset::Agent) && AGENT_TOOLS.contains(&tool_name))
            || (self.contains(Toolset::Pr) && PR_TOOLS.contains(&tool_name))
    }

    /// Formats the active profiles as a deterministic comma-separated list for diagnostics.
    pub fn describe(self) -> String {
        if self.is_full() {
            return Toolset::Full.as_str().to_owned();
        }
        let mut names = Vec::new();
        for ts in [
            Toolset::Core,
            Toolset::Inspect,
            Toolset::Mutate,
            Toolset::Agent,
            Toolset::Pr,
        ] {
            if self.contains(ts) {
                names.push(ts.as_str());
            }
        }
        names.join(",")
    }

    const fn contains(self, toolset: Toolset) -> bool {
        (self.0 & toolset.bit()) != 0
    }
}

impl Default for ToolsetMask {
    fn default() -> Self {
        Self::CORE
    }
}
