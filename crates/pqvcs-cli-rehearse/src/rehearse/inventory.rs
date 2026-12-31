//! Collects integration candidates and probes each one without writing.
//!
//! Order of work: enumerate every candidate cheaply, sort by `(source, name)`
//! so the output is the same on every run and system, apply the bound, and
//! only then probe the candidates that stay in the listing.

use std::collections::BTreeSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::git_probe::{GitAccess, GitCtx, Resolved};
use super::github::{self, PullRequest};
use super::types::{Candidate, Inventory, Probe, Source, State};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::ForgeKind;
use crate::helpers::{load_change_from_store as load_change, load_view};
use crate::ops::{open_index_read_only, OpIndex};
use crate::repo::Repo;
use crate::revset;

/// Candidates listed when the caller gives no bound.
pub(crate) const DEFAULT_LIMIT: usize = 256;
/// The largest bound a caller may ask for.
pub(crate) const MAX_LIMIT: usize = 1024;

/// Pre-fetched read-only forge candidate listing (collected while no repository
/// lock is held so external forge CLIs never block concurrent `ord` commands).
#[derive(Debug, Clone)]
pub(crate) struct ForgeCandidates {
    /// Forge kind (GitHub or GitLab).
    pub kind: ForgeKind,
    /// Display repository identifier (`OWNER/REPO` or `[HOST/]GROUP/PROJECT`).
    pub repo_label: String,
    /// Listed open requests, or the human-readable failure reason.
    pub result: Result<Vec<PullRequest>, String>,
}

/// What to list.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    /// `--candidate` arguments.
    pub explicit: Vec<String>,
    /// `--github OWNER/REPO`, the legacy switch that may touch the network.
    pub github: Option<String>,
    /// Pre-fetched multi-forge candidates (from `--forge` or `--github`),
    /// always read-only and collected without holding a repository lock.
    pub forge_candidates: Option<ForgeCandidates>,
    /// The bound, at most [`MAX_LIMIT`].
    pub limit: usize,
}

#[derive(Debug)]
enum Pending {
    Explicit(String),
    OrdBranch(String, ObjectId),
    OrdWorkspace(String, ObjectId),
    GitRef(String, String),
    Pr(ForgeKind, PullRequest),
    /// An adapter that could not list anything, shown as one `unknown` row.
    Note(Source, String, String, String),
}

impl Pending {
    fn source(&self) -> Source {
        match self {
            Self::Explicit(_) => Source::Explicit,
            Self::OrdBranch(..) => Source::OrdBranch,
            Self::OrdWorkspace(..) => Source::OrdWorkspace,
            Self::GitRef(..) => Source::GitRef,
            Self::Pr(ForgeKind::GitHub, _) => Source::GithubPr,
            Self::Pr(ForgeKind::GitLab, _) => Source::GitlabMr,
            Self::Pr(ForgeKind::Gitea, _) => Source::GiteaPr,
            Self::Pr(ForgeKind::Forgejo, _) => Source::ForgejoPr,
            Self::Pr(ForgeKind::AzureDevOps, _) => Source::AzureDevOpsPr,
            Self::Pr(ForgeKind::Bitbucket, _) => Source::BitbucketPr,
            Self::Pr(ForgeKind::BitbucketDataCenter, _) => Source::BitbucketDataCenterPr,
            Self::Note(source, ..) => *source,
        }
    }

    fn name(&self) -> String {
        match self {
            Self::Explicit(spec) => escape(spec.as_bytes()),
            Self::OrdBranch(name, _)
            | Self::OrdWorkspace(name, _)
            | Self::GitRef(name, _)
            | Self::Note(_, name, ..) => name.clone(),
            Self::Pr(_, pr) => format!("#{} {}", pr.number, escape(pr.branch.as_bytes())),
        }
    }

    fn sort_key(&self) -> (Source, u64, String) {
        let number = match self {
            Self::Pr(_, pr) => pr.number,
            _ => 0,
        };
        (self.source(), number, self.name())
    }
}

/// Lists the candidates and probes each one. Writes nothing.
pub(crate) fn collect(repo: &Repo, request: &Request) -> Result<Inventory, CliError> {
    let idx = open_index_read_only(repo)?;
    let git = GitAccess::open(repo);
    collect_with(repo, &idx, &git, request)
}

/// Lists the candidates and probes each one using caller-owned `OpIndex` and
/// `GitAccess` instances. Writes nothing.
pub(super) fn collect_with(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    request: &Request,
) -> Result<Inventory, CliError> {
    let mut pending = enumerate(repo, idx, git, request)?;
    pending.sort_by_cached_key(Pending::sort_key);
    pending.dedup_by(|a, b| a.sort_key() == b.sort_key());
    let total = pending.len();
    pending.truncate(request.limit);
    let candidates = pending
        .into_iter()
        .map(|item| Candidate {
            source: item.source(),
            name: item.name(),
            probe: probe(&item, repo, idx, git),
        })
        .collect();
    Ok(Inventory {
        limit: request.limit,
        total,
        candidates,
    })
}

fn enumerate(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    request: &Request,
) -> Result<Vec<Pending>, CliError> {
    let mut pending: Vec<Pending> = request
        .explicit
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|spec| Pending::Explicit(spec.clone()))
        .collect();
    if let Some(view_id) = idx.current_view() {
        let view = load_view(repo.store(), view_id)?;
        for (name, id) in view.branches() {
            pending.push(Pending::OrdBranch(escape(name), id.clone()));
        }
        for (name, id) in view.workspaces() {
            if name.as_slice() == pqvcs_kernel::history::View::DEFAULT_WORKSPACE {
                continue;
            }
            pending.push(Pending::OrdWorkspace(escape(name), id.clone()));
        }
    }
    match git {
        GitAccess::NotColocated => {}
        GitAccess::Unavailable(reason) => pending.push(unknown_adapter(
            Source::GitRef,
            "git",
            format!("Git cannot be read: {reason}"),
            "Fix the Git problem named above, then run this command again.",
        )),
        GitAccess::Ready(ctx) => match ctx.list_refs() {
            Ok(refs) => pending.extend(
                refs.into_iter()
                    .map(|(name, oid)| Pending::GitRef(name, oid)),
            ),
            Err(error) => pending.push(unknown_adapter(
                Source::GitRef,
                "git",
                format!("Git refs could not be listed: {error}"),
                "Run this command again.",
            )),
        },
    }
    if let Some(forge_candidates) = &request.forge_candidates {
        let (source, auth_hint) = match forge_candidates.kind {
            ForgeKind::GitHub => (
                Source::GithubPr,
                "Install gh and run `gh auth login`, check the network, then run this command again.",
            ),
            ForgeKind::GitLab => (
                Source::GitlabMr,
                "Install glab and run `glab auth login`, check the network, then run this command again.",
            ),
            ForgeKind::Gitea => (
                Source::GiteaPr,
                "Install tea and run `tea login add`, check the network, then run this command again.",
            ),
            ForgeKind::Forgejo => (
                Source::ForgejoPr,
                "Install tea and run `tea login add`, check the network, then run this command again.",
            ),
            ForgeKind::AzureDevOps => (
                Source::AzureDevOpsPr,
                "Set AZURE_DEVOPS_EXT_PAT or install az with the azure-devops extension and run `az login`, check the network, then run this command again.",
            ),
            ForgeKind::Bitbucket => (
                Source::BitbucketPr,
                "Set BITBUCKET_TOKEN (or configure Git credentials), check the network, then run this command again.",
            ),
            ForgeKind::BitbucketDataCenter => (
                Source::BitbucketDataCenterPr,
                "Set BITBUCKET_DC_TOKEN (or configure Git credentials), check the network, then run this command again.",
            ),
        };
        match &forge_candidates.result {
            Ok(prs) => pending.extend(
                prs.iter()
                    .cloned()
                    .map(|pr| Pending::Pr(forge_candidates.kind, pr)),
            ),
            Err(reason) => pending.push(unknown_adapter(
                source,
                &forge_candidates.repo_label,
                reason.clone(),
                auth_hint,
            )),
        }
    } else if let Some(repo_spec) = &request.github {
        github::validate_repo(repo_spec)?;
        // One past the bound, so a longer list is seen as truncated.
        match github::list(repo_spec, MAX_LIMIT.saturating_add(1)) {
            Ok(prs) => pending.extend(prs.into_iter().map(|pr| Pending::Pr(ForgeKind::GitHub, pr))),
            Err(reason) => pending.push(unknown_adapter(
                Source::GithubPr,
                repo_spec,
                reason,
                "Install gh and run `gh auth login`, check the network, then run this command again.",
            )),
        }
    }
    Ok(pending)
}

fn unknown_adapter(source: Source, name: &str, reason: String, next: &str) -> Pending {
    Pending::Note(source, name.to_owned(), reason, next.to_owned())
}

fn probe(item: &Pending, repo: &Repo, idx: &OpIndex, git: &GitAccess) -> Probe {
    match item {
        Pending::Explicit(spec) => probe_explicit(spec, repo, idx, git),
        Pending::OrdBranch(_, id) | Pending::OrdWorkspace(_, id) => probe_ord(repo, id),
        Pending::GitRef(name, oid) => match git {
            GitAccess::Ready(ctx) => ctx.probe(oid, &fetch_for_ref(name, oid)),
            _ => no_git(Some(oid.clone())),
        },
        Pending::Pr(kind, pr) => match git {
            GitAccess::Ready(ctx) => {
                let fetch_hint = match kind {
                    ForgeKind::GitHub | ForgeKind::Gitea | ForgeKind::Forgejo => {
                        format!("git fetch origin pull/{}/head", pr.number)
                    }
                    ForgeKind::GitLab => {
                        format!("git fetch origin merge-requests/{}/head", pr.number)
                    }
                    ForgeKind::AzureDevOps => {
                        format!("git fetch origin refs/pull/{}/merge", pr.number)
                    }
                    ForgeKind::Bitbucket => {
                        format!("git fetch origin {}", pr.branch)
                    }
                    ForgeKind::BitbucketDataCenter => {
                        format!("git fetch origin refs/pull-requests/{}/from", pr.number)
                    }
                };
                ctx.probe(&pr.head, &fetch_hint)
            }
            _ => no_git(Some(pr.head.clone())),
        },
        Pending::Note(_, _, reason, next) => {
            Probe::refused(State::Unknown, None, reason.clone(), Some(next.clone()))
        }
    }
}

fn no_git(head: Option<String>) -> Probe {
    Probe::refused(
        State::Unknown,
        head,
        "this repository has no usable colocated Git, so the commit cannot be read",
        Some("Run `ord git colocate`, then run this command again.".to_owned()),
    )
}

fn fetch_for_ref(name: &str, oid: &str) -> String {
    match name
        .strip_prefix("refs/remotes/")
        .and_then(|rest| rest.split('/').next())
    {
        Some(remote) => format!("git fetch {remote}"),
        None => format!("git fetch origin {oid}"),
    }
}

pub(super) fn probe_explicit(spec: &str, repo: &Repo, idx: &OpIndex, git: &GitAccess) -> Probe {
    if let Ok(id) = revset::resolve(repo, idx, spec) {
        return probe_ord(repo, &id);
    }
    let unknown = |why: String| {
        Probe::refused(
            State::Unknown,
            None,
            why,
            Some("Check the spelling, or pass a full object id.".to_owned()),
        )
    };
    match git {
        GitAccess::Ready(ctx) => probe_git_spec(ctx, spec),
        GitAccess::Unavailable(reason) => unknown(format!(
            "'{}' is not an ord revision, and Git cannot be read: {reason}",
            escape(spec.as_bytes())
        )),
        GitAccess::NotColocated => unknown(format!(
            "'{}' does not name an ord revision",
            escape(spec.as_bytes())
        )),
    }
}

fn probe_git_spec(ctx: &GitCtx, spec: &str) -> Probe {
    match ctx.resolve(spec) {
        Resolved::Oid(oid) | Resolved::FormatMismatch(oid) => {
            ctx.probe(&oid, &format!("git fetch origin {oid}"))
        }
        Resolved::NotFound => Probe::refused(
            State::Unknown,
            None,
            format!(
                "'{}' does not name an ord revision or a Git commit",
                escape(spec.as_bytes())
            ),
            Some("Check the spelling, or pass a full object id.".to_owned()),
        ),
        Resolved::Failed(error) => Probe::refused(State::Unknown, None, error, None),
    }
}

pub(super) fn render_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

/// Maps a store failure to a state: an absent object is `missing-objects`,
/// anything else (permission, I/O, damage) is `unreadable`.
fn store_failure(error: &CliError, head: Option<String>, what: &str) -> Probe {
    if matches!(error, CliError::Kernel(KernelError::NotFound(_))) {
        Probe::refused(
            State::MissingObjects,
            head,
            format!("{what} is not in the object store"),
            Some("Restore the object store from a copy, then run `ord verify`.".to_owned()),
        )
    } else {
        Probe::refused(
            State::Unreadable,
            head,
            format!("{what} could not be read: {error}"),
            None,
        )
    }
}

// shortcut: checks the head revision, its root tree object and the first
// parent, not the full tree closure. Upgrade when rehearsal (SCRUM-325) needs
// a guarantee that every blob is present.
fn probe_ord(repo: &Repo, id: &ObjectId) -> Probe {
    let head = Some(render_id(id));
    let store = repo.store();
    let change = match load_change(store, id) {
        Ok(change) => change,
        Err(error) => return store_failure(&error, head, "the revision"),
    };
    if let Err(error) = store.get(&change.tree) {
        return store_failure(&CliError::from(error), head, "the revision's tree");
    }
    let base = change.parents.first();
    if let Some(parent) = base {
        match store.contains(parent) {
            Ok(true) => {}
            Ok(false) => {
                return store_failure(
                    &CliError::Kernel(KernelError::NotFound(parent.clone())),
                    head,
                    "the base revision",
                );
            }
            Err(error) => return store_failure(&CliError::from(error), head, "the base revision"),
        }
    }
    Probe::available(render_id(id), base.map(render_id))
}
