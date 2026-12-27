//! Read-only Git probes for the candidate inventory, delegated through
//! [`pqvcs_cli_bridge_api::rehearse`].

use pqvcs_cli_bridge_api::rehearse::{
    open_rehearse_git, RehearseGitAccess, RehearseGitCtx, RehearseGitProbe, RehearseGitResolved,
    RehearseGitState, RehearseGitTreeConverter,
};
use pqvcs_kernel::store::ObjectStore;

use super::types::{Probe, State};
use crate::error::CliError;
use crate::repo::Repo;

/// The Git side of a colocated repository, ready to answer probes.
#[derive(Debug)]
pub(crate) struct GitCtx {
    inner: Box<dyn RehearseGitCtx>,
}

/// Whether Git can be asked at all.
#[derive(Debug)]
pub(crate) enum GitAccess {
    /// The repository has no colocated Git, so there are no Git candidates.
    NotColocated,
    /// Colocated, but Git cannot be used now; the text says why.
    Unavailable(String),
    /// Git answers.
    Ready(Box<GitCtx>),
}

/// How an explicit argument resolved against Git.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// A commit-ish that names this object id.
    Oid(String),
    /// A full object id of the other hash format.
    FormatMismatch(String),
    /// Git does not know the name.
    NotFound,
    /// Git failed; the text says how.
    Failed(String),
}

impl GitAccess {
    /// Opens the Git side without writing anything.
    pub(crate) fn open(repo: &Repo) -> Self {
        match open_rehearse_git(repo) {
            RehearseGitAccess::NotColocated => Self::NotColocated,
            RehearseGitAccess::Unavailable(reason) => Self::Unavailable(reason),
            RehearseGitAccess::Ready(inner) => Self::Ready(Box::new(GitCtx { inner })),
        }
    }
}

fn map_state(state: RehearseGitState) -> State {
    match state {
        RehearseGitState::Available => State::Available,
        RehearseGitState::FormatMismatch => State::FormatMismatch,
        RehearseGitState::MissingObjects => State::MissingObjects,
        RehearseGitState::Shallow => State::Shallow,
        RehearseGitState::Unsupported => State::Unsupported,
        RehearseGitState::Unreadable => State::Unknown,
    }
}

fn map_probe(probe: RehearseGitProbe) -> Probe {
    if probe.state == RehearseGitState::Available {
        Probe::available(probe.head.unwrap_or_default(), probe.base)
    } else {
        Probe::refused(
            map_state(probe.state),
            probe.head,
            probe.reason.unwrap_or_default(),
            probe.hint,
        )
    }
}

impl GitCtx {
    /// Lists `(refname, oid)` pairs from `git for-each-ref`.
    pub(crate) fn list_refs(&self) -> Result<Vec<(String, String)>, CliError> {
        self.inner.list_refs()
    }

    /// Resolves a commit-ish specification against Git.
    pub(crate) fn resolve(&self, spec: &str) -> Resolved {
        match self.inner.resolve(spec) {
            RehearseGitResolved::Oid(oid) => Resolved::Oid(oid),
            RehearseGitResolved::FormatMismatch(oid) => Resolved::FormatMismatch(oid),
            RehearseGitResolved::NotFound => Resolved::NotFound,
            RehearseGitResolved::Failed(msg) => Resolved::Failed(msg),
        }
    }

    /// Probes whether `oid` is ready for rehearsal.
    pub(crate) fn probe(&self, oid: &str, fetch: &str) -> Probe {
        map_probe(self.inner.probe(oid, fetch))
    }

    /// Reads the raw commit object body for `hex_id`.
    pub(super) fn read_commit_body(&self, hex_id: &str) -> Result<Vec<u8>, CliError> {
        self.inner.read_commit_body(hex_id)
    }

    /// Opens a stateful Git-to-Ordinality tree converter anchored at `base_head`.
    pub(super) fn open_tree_converter<'a>(
        &'a self,
        repo: &'a Repo,
        out: &'a dyn ObjectStore,
        base_head: &str,
    ) -> Result<Box<dyn RehearseGitTreeConverter + 'a>, CliError> {
        self.inner.open_tree_converter(repo, out, base_head)
    }
}
