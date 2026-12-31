//! Value types of the candidate inventory: sources, availability states and
//! the result of probing one candidate.

/// Where a candidate came from. The derived order is the collection order:
/// explicit arguments, ord branches, ord workspaces, Git refs, then forge requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Source {
    /// A `--candidate` argument.
    Explicit,
    /// A branch of the current View.
    OrdBranch,
    /// A secondary workspace of the current View.
    OrdWorkspace,
    /// A Git branch ref of a colocated repository.
    GitRef,
    /// An open GitHub pull request, listed only with `--github` or `--forge`.
    GithubPr,
    /// An open GitLab merge request, listed only with `--forge`.
    GitlabMr,
    /// An open Gitea pull request, listed only with `--forge`.
    GiteaPr,
    /// An open Forgejo pull request, listed only with `--forge`.
    ForgejoPr,
    /// An open Azure DevOps pull request, listed only with `--forge`.
    AzureDevOpsPr,
    /// An open Bitbucket Cloud pull request, listed only with `--forge`.
    BitbucketPr,
    /// An open Bitbucket Data Center pull request, listed only with `--forge`.
    BitbucketDataCenterPr,
}

impl Source {
    /// The stable name used in text and JSON output.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::OrdBranch => "ord-branch",
            Self::OrdWorkspace => "ord-workspace",
            Self::GitRef => "git-ref",
            Self::GithubPr => "github-pr",
            Self::GitlabMr => "gitlab-mr",
            Self::GiteaPr => "gitea-pr",
            Self::ForgejoPr => "forgejo-pr",
            Self::AzureDevOpsPr => "azure-devops-pr",
            Self::BitbucketPr => "bitbucket-pr",
            Self::BitbucketDataCenterPr => "bitbucket-dc-pr",
        }
    }
}

/// Whether a candidate can take part in a later rehearsal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Head, its tree and the base are readable.
    Available,
    /// An object the candidate needs is not in the local store.
    MissingObjects,
    /// The base lies behind a shallow boundary.
    Shallow,
    /// The object id belongs to another hash format than the repository's.
    FormatMismatch,
    /// A layout or Git mode that import refuses.
    Unsupported,
    /// A permission or I/O error stopped the read.
    Unreadable,
    /// The adapter could not answer.
    Unknown,
}

impl State {
    /// The stable name used in text and JSON output.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::MissingObjects => "missing-objects",
            Self::Shallow => "shallow",
            Self::FormatMismatch => "format-mismatch",
            Self::Unsupported => "unsupported",
            Self::Unreadable => "unreadable",
            Self::Unknown => "unknown",
        }
    }
}

/// What probing one candidate found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Probe {
    /// The availability state.
    pub state: State,
    /// The pinned head, when the candidate resolved to one.
    pub head: Option<String>,
    /// The declared base, when one could be determined.
    pub base: Option<String>,
    /// Why the candidate is not available.
    pub reason: Option<String>,
    /// What would make it available.
    pub next_step: Option<String>,
}

impl Probe {
    /// A candidate that can be rehearsed.
    pub(crate) fn available(head: String, base: Option<String>) -> Self {
        Self {
            state: State::Available,
            head: Some(head),
            base,
            reason: None,
            next_step: None,
        }
    }

    /// A candidate that cannot, with the reason and the way out.
    pub(crate) fn refused(
        state: State,
        head: Option<String>,
        reason: impl Into<String>,
        next_step: Option<String>,
    ) -> Self {
        Self {
            state,
            head,
            base: None,
            reason: Some(reason.into()),
            next_step,
        }
    }
}

/// One inventory row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// Where it came from.
    pub source: Source,
    /// Branch, ref, argument or `#<number>`, escaped for display.
    pub name: String,
    /// The probe result.
    pub probe: Probe,
}

/// The whole listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Inventory {
    /// The bound the caller asked for.
    pub limit: usize,
    /// How many candidates exist before the bound applies.
    pub total: usize,
    /// The first `limit` candidates in sort order.
    pub candidates: Vec<Candidate>,
}

impl Inventory {
    /// Candidates past the bound, reported as truncated.
    pub(crate) fn omitted(&self) -> usize {
        self.total.saturating_sub(self.candidates.len())
    }
}
