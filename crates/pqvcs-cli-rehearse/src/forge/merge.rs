//! Merge strategy, outcome, and option types shared across forge adapters.

/// Merge strategy for [`super::ForgeAdapter::merge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MergeMethod {
    /// Standard merge commit.
    #[default]
    Merge,
    /// Squash and merge.
    Squash,
    /// Rebase and merge.
    Rebase,
}

impl MergeMethod {
    /// Stable lowercase name for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }
}

/// Outcome reported by [`super::ForgeAdapter::merge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeOutcome {
    /// Pull/merge request was merged immediately.
    Merged,
    /// Pull/merge request was enqueued in a forge merge queue or merge train.
    Queued,
    /// Auto-merge was scheduled to land once checks and reviews satisfy branch rules.
    AutoMergeScheduled,
}

impl MergeOutcome {
    /// Stable lowercase identifier for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Merged => "merged",
            Self::Queued => "queued",
            Self::AutoMergeScheduled => "auto_merge_scheduled",
        }
    }
}

/// Parameters for merging a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeRequestOptions {
    /// Request number.
    pub number: u64,
    /// Merge strategy.
    pub method: MergeMethod,
    /// Delete the source/head branch after merging.
    pub delete_branch: bool,
    /// Enable auto-merge when checks pass.
    pub auto: bool,
    /// Enqueue in the forge merge queue / merge train.
    pub queue: bool,
}
