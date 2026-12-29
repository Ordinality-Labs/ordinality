//! Normalized pull/merge request review feedback types shared across forges.

/// Normalized review decision, top-level reviews/comments, and inline diff
/// threads returned by [`crate::forge::ForgeAdapter::reviews`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReviewFeedback {
    /// Normalized aggregate review decision (`APPROVED`, `CHANGES_REQUESTED`,
    /// `REVIEW_REQUIRED`, or `None` when unavailable).
    pub review_decision: Option<String>,
    /// Top-level formal review submissions (approvals, change requests, review comments).
    pub reviews: Vec<ReviewEntry>,
    /// Top-level conversation comments on the pull/merge request.
    pub comments: Vec<TopLevelComment>,
    /// Inline diff review threads grouped by file path and line number.
    pub threads: Vec<InlineThread>,
}

impl ReviewFeedback {
    /// Returns inline threads, optionally filtered to unresolved threads only,
    /// sorted deterministically by `(path, line)`.
    pub(crate) fn sorted_threads(&self, unresolved_only: bool) -> Vec<&InlineThread> {
        let mut out: Vec<&InlineThread> = self
            .threads
            .iter()
            .filter(|thread| !unresolved_only || !thread.is_resolved)
            .collect();
        out.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
        });
        out
    }

    /// Counts unresolved inline threads.
    pub(crate) fn unresolved_thread_count(&self) -> usize {
        self.threads.iter().filter(|t| !t.is_resolved).count()
    }
}

/// One formal review submission on a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewEntry {
    /// Reviewer handle.
    pub author: String,
    /// Normalized review state (`APPROVED`, `CHANGES_REQUESTED`, `COMMENTED`, ...).
    pub state: String,
    /// Optional review summary body.
    pub body: String,
    /// Submission timestamp (ISO-8601 string if provided by the forge).
    pub submitted_at: String,
}

/// One top-level conversation comment on a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TopLevelComment {
    /// Comment author handle.
    pub author: String,
    /// Comment body text.
    pub body: String,
    /// Creation timestamp (ISO-8601 string if provided by the forge).
    pub created_at: String,
}

/// One comment inside an inline diff review thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InlineComment {
    /// Stable forge comment/note identifier (when provided by the forge).
    pub id: Option<String>,
    /// Comment author handle.
    pub author: String,
    /// Comment body text.
    pub body: String,
    /// Creation timestamp (ISO-8601 string if provided by the forge).
    pub created_at: String,
}

/// One inline diff review thread anchored to a file path and optional line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InlineThread {
    /// Stable forge thread/discussion identifier (when provided by the forge).
    pub id: Option<String>,
    /// Repository-relative file path.
    pub path: String,
    /// 1-based line number in the diff (when available).
    pub line: Option<u64>,
    /// Whether the thread has been marked resolved on the forge.
    pub is_resolved: bool,
    /// Ordered comments belonging to this thread.
    pub comments: Vec<InlineComment>,
}

/// Derives a normalized review decision from a list of formal reviews when the
/// forge does not return an explicit decision string.
pub(crate) fn derive_decision_from_reviews(reviews: &[ReviewEntry]) -> Option<String> {
    use std::collections::BTreeMap;

    let mut latest_by_author: BTreeMap<&str, &str> = BTreeMap::new();
    for review in reviews {
        let state = review.state.as_str();
        if matches!(state, "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED") {
            let key = if review.author.is_empty() {
                "_anonymous"
            } else {
                review.author.as_str()
            };
            latest_by_author.insert(key, state);
        }
    }
    if latest_by_author
        .values()
        .any(|state| *state == "CHANGES_REQUESTED")
    {
        return Some("CHANGES_REQUESTED".to_owned());
    }
    if latest_by_author.values().any(|state| *state == "APPROVED") {
        return Some("APPROVED".to_owned());
    }
    None
}
