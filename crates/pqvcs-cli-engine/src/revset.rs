//! Revision resolution: `@`, local branches, prefixes, and parent offsets
//! (Requirements 11.6, 11.7).
//!
//! - `@` is the Working_Copy_Change's Revision in the current View.
//! - Any branch name in [`View::branches`] resolves to its Revision; exact
//!   branch matching runs before suffix splitting and before prefix matching,
//!   so names containing `-`, `~`, `^`, `/`, `:` or `k`–`z` letters resolve directly.
//! - A Change_ID prefix (letters `k` to `z`, at least 4) names that Change's
//!   latest Revision among all Revisions the Operation_Log names as created,
//!   Rescue_Revisions included.
//! - A Revision prefix (lowercase hex, at least 6, optionally after the
//!   Repository's hash name and a colon, such as `sha384:`) names the
//!   Revision whose digest starts with it.
//! - `run:<prefix>` resolves an Agent_Run by Run_ID hex prefix to the run's
//!   after-run working-copy Revision (and `run:<prefix>:before` resolves to
//!   the pre-run working-copy Revision, useful when a run spans multiple
//!   changes). Exact branch matching runs first, so branches literally named
//!   `run:...` still win.
//! - Any base revision may be followed by repeated `-` suffixes (such as `@-`,
//!   `@--`, `topic-`, `run:<prefix>-`), `~N` offsets with `N >= 1` (such as
//!   `@~2`, `main~3`, `run:<prefix>~2`) walking `Change.parents.first()`, or
//!   `^` / `^N` parent selectors with `N >= 1` (such as `@^`, `@^1`, `@^2`)
//!   selecting the 1-indexed parent.
//!
//! An unknown name or out-of-bounds parent walk is [`CliError::UnknownRevision`];
//! a prefix that matches more than one is [`CliError::AmbiguousRevision`] with
//! up to five candidates.
//!
//! shortcut: prefixes read every created Revision's Change from the store on
//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_cli_core::diag::format_span_diagnostic;
use pqvcs_kernel::clock::{Clock, SystemClock};
#[cfg(test)]
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
#[cfg(test)]
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
#[cfg(test)]
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::LayeredPreferences;
use crate::repo::Repo;

/// All 24 built-in revset function names, used for typo hints and help.
pub const REVSET_FUNCTIONS: &[&str] = &[
    "all",
    "heads",
    "roots",
    "ancestors",
    "descendants",
    "children",
    "parents",
    "fork_point",
    "working_copies",
    "trunk",
    "mutable",
    "immutable",
    "bookmarks",
    "conflicts",
    "files",
    "diff_contains",
    "empty",
    "merges",
    "description",
    "author",
    "agent",
    "mine",
    "after",
    "before",
];

/// Shortest Change_ID prefix accepted.
pub const MIN_CHANGE_PREFIX: usize = 4;
/// Shortest Revision prefix accepted, in hex digits.
pub const MIN_REVISION_PREFIX: usize = 6;
/// Most candidates listed for an ambiguous prefix.
const MAX_CANDIDATES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Result of resolving a single-revision expression, including whether it
/// directly targets the live working-copy tip `@` (as opposed to an ancestor
/// such as `@~1`, a branch, a tag, or a hex/change ID).
pub struct ResolvedRevision {
    /// Resolved revision object ID.
    pub id: ObjectId,
    /// `true` when the expression resolves directly to the live working-copy
    /// tip `@` (including through revset aliases) with no parent-offset walk.
    pub targets_working_copy: bool,
}

/// The Revision `expr` names.
pub fn resolve(repo: &Repo, idx: &OpIndex, expr: &str) -> Result<ObjectId, CliError> {
    let view = current_view_from(repo.store(), idx)?;
    resolve_with(repo, repo.store(), idx, view.as_ref(), expr)
}

/// The Revision `expr` names, reading objects from `store` and using `view` as
/// the effective current [`View`] (so dry-run overlays see unsaved edits).
pub fn resolve_with(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
) -> Result<ObjectId, CliError> {
    resolve_with_metadata(repo, store, idx, view, expr).map(|resolved| resolved.id)
}

/// Like [`resolve_with`], also returning whether `expr` directly targets the
/// live working-copy tip `@` (including via revset aliases) rather than an
/// immutable ancestor, branch, tag, or revision/change ID.
pub fn resolve_with_metadata(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
) -> Result<ResolvedRevision, CliError> {
    let mut aliases = alias_source::AliasSource::lazy_disk(repo.dir());
    resolve_with_metadata_using_aliases(repo, store, idx, view, expr, &mut aliases)
}

/// Like [`resolve_with_metadata`], reusing already-loaded [`LayeredPreferences`]
/// instead of reading preference files from disk when alias expansion is needed.
pub fn resolve_with_metadata_with_prefs(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
    prefs: &LayeredPreferences,
) -> Result<ResolvedRevision, CliError> {
    let mut aliases = alias_source::AliasSource::from_prefs(prefs);
    resolve_with_metadata_using_aliases(repo, store, idx, view, expr, &mut aliases)
}

fn resolve_with_metadata_using_aliases(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
    aliases: &mut alias_source::AliasSource<'_>,
) -> Result<ResolvedRevision, CliError> {
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    let mut seen = BTreeSet::new();
    let mut cache = HashMap::new();
    alias_source::resolve_with_aliases_cached(
        store,
        repo.config().hash,
        repo.workspace_name().as_bytes(),
        idx,
        view,
        &mut remotes,
        expr,
        aliases,
        &mut seen,
        0,
        &mut cache,
    )
}

mod alias_source;
mod parity;
mod parser_args;
mod suggest;
use parity::RevsetPrefs;
use suggest::unknown_revision_with_suggestion;

mod eval;
mod lookup;
mod parser;
use eval::Evaluator;
#[cfg(test)]
use lookup::by_revision_prefix;
pub use lookup::current_remote_branches;
use lookup::{
    current_view_from, load_change_cached, parse_revset_path, resolve_exact_base,
    resolve_prefix_base, strip_caret_offset, strip_tilde_offset, walk_parents, ParentStep,
};
use parser::{Parser, SpannedString};
/// Metadata lookup used by revset predicates such as `author(...)`, `mine()`,
/// and `agent(...)`.
pub trait RevsetContext {
    /// Text fields searched by `author(text)` for `id` (such as the verified
    /// signer label and any unverified Git author metadata).
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError>;

    /// Whether `id` was created by an Operation signed by this computer's
    /// local `Device_Key` (never true for agent runs or unverified Git author
    /// metadata).
    fn is_mine(&mut self, _id: &ObjectId) -> Result<bool, CliError> {
        Ok(false)
    }

    /// Agent metadata for `id` when it was created by an Operation signed
    /// under an `Agent_Run` (never matches unverified Git author metadata).
    /// Returns `Some(fields)` containing the run ID hex, escaped workload ID
    /// (when available), and agent signer label; returns `None` for non-agent
    /// revisions.
    fn agent_fields(&mut self, _id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        Ok(None)
    }
}

/// A [`RevsetContext`] that provides no author, device-key, or agent metadata.
#[derive(Debug, Default)]
pub struct NoAuthorContext;

impl RevsetContext for NoAuthorContext {
    fn author_fields(&mut self, _id: &ObjectId) -> Result<Vec<String>, CliError> {
        Ok(Vec::new())
    }
}

mod ancestors;
pub use ancestors::{
    ancestors_of, ancestors_of_bounded_cached, ancestors_of_cached, ancestors_of_with,
};
mod date;
pub use date::{parse_date_spec, DateBound, DateSpec};
pub use parity::resolve_immutable_heads_with_cached;
mod stream;
mod stream_planner;
pub use stream::{
    make_topo_key, plan_log_stream, LazyRevsetStream, LogStreamPlan, StreamStep, TopoKey,
};

/// All Revisions reachable from `view.working_copy`, every branch in
/// `View::branches`, and every tag in `View::tags`, following every parent in
/// `Change.parents`.
pub fn all_reachable(repo: &Repo, idx: &OpIndex) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    all_reachable_cached(repo, repo.store(), idx, &mut cache)
}

/// All Revisions reachable from `view` using `store`.
pub fn all_reachable_with(
    store: &dyn ObjectStore,
    view: Option<&View>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut cache = HashMap::new();
    all_reachable_with_remotes_cached(store, view, &BTreeMap::new(), &mut cache)
}

/// All Revisions reachable from `view.working_copy`, every branch in
/// `View::branches`, and every tag in `View::tags`, populating `cache` so
/// callers can reuse decoded `Change` structs without re-reading from `store`.
pub fn all_reachable_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(store, idx)?;
    let remotes = current_remote_branches(repo, store, idx)?;
    all_reachable_with_remotes_cached(store, view.as_ref(), &remotes, cache)
}

pub(crate) fn all_reachable_with_remotes_cached(
    store: &dyn ObjectStore,
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let Some(view) = view else {
        return Ok(HashSet::new());
    };
    let roots = stream::collect_all_roots(view, remotes);
    ancestors_of_cached(store, roots, cache)
}

/// Evaluates a composable revset expression to its exact set of Revisions.
///
/// Supports single-revision atoms (`@`, exact branches, prefixes, `-`/`~N`/`^N`
/// offsets), ranges (`A..B`, `..B`, `A..`), functions (`all()`, `heads([x])`,
/// `ancestors(x)`, `descendants(x)`, `children(x)`, `parents(x)`,
/// `conflicts()`, `files(path)`, `diff_contains(pattern[, path])`, `empty()`,
/// `merges()`, `description(text)`, `author(text)`, `agent([query])`,
/// `mine()`, `after(date)`, `before(date)`), parentheses, and set operators
/// (`|`, `&`, `~`).
pub fn resolve_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(repo.store(), idx)?;
    let mut c = HashMap::new();
    resolve_set_with_cached(repo, repo.store(), idx, view.as_ref(), expr, ctx, &mut c)
}

/// Evaluates a revset using `store`, `view`, and a reusable `Change` cache.
pub fn resolve_set_with_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
    ctx: &mut impl RevsetContext,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    let aliases = if alias_source::can_resolve_set_without_aliases(
        expr,
        repo.workspace_name().as_bytes(),
        view,
        &mut remotes,
    )? {
        BTreeMap::new()
    } else {
        LayeredPreferences::load(Some(repo.dir()))?.revset_aliases()
    };
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view, &mut remotes, &aliases, &mut seen, 0)?;
    let revset_prefs = RevsetPrefs::load_if_needed(repo.dir(), &ast)?;
    let mut eval = Evaluator::new(
        repo,
        store,
        idx,
        view,
        &mut remotes,
        ctx,
        &aliases,
        revset_prefs,
        cache,
        SystemClock.now(),
    );
    eval.eval(&ast)
}

/// Evaluates a revset expression for `ord log -r`: a bare single-revision
/// expression (such as `main`, `@~2`, `@^2`, or `parked:HEAD:1`) expands to
/// `ancestors(rev)` so `ord log -r REV` walks history from `REV`, while
/// compound expressions (`A..B`, `all()`, `heads()`, `description(...)`,
/// `author(...)`, `conflicts()`, `|`, `&`, `~`, etc.) evaluate to their exact set.
pub fn resolve_log_set(
    repo: &Repo,
    idx: &OpIndex,
    expr: &str,
    ctx: &mut impl RevsetContext,
) -> Result<HashSet<ObjectId>, CliError> {
    let store = repo.store();
    let view = current_view_from(store, idx)?;
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    let aliases = if alias_source::can_resolve_set_without_aliases(
        expr,
        repo.workspace_name().as_bytes(),
        view.as_ref(),
        &mut remotes,
    )? {
        BTreeMap::new()
    } else {
        LayeredPreferences::load(Some(repo.dir()))?.revset_aliases()
    };
    let mut cache = HashMap::new();
    resolve_log_set_cached_with_remotes(
        repo,
        store,
        idx,
        view.as_ref(),
        &mut remotes,
        expr,
        &aliases,
        ctx,
        &mut cache,
    )
}

/// Evaluates a revset expression for `ord log -r`, populating `cache` with
/// every `Change` decoded during evaluation.
pub fn resolve_log_set_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    expr: &str,
    aliases: &BTreeMap<String, String>,
    ctx: &mut impl RevsetContext,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let view = current_view_from(store, idx)?;
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    resolve_log_set_cached_with_remotes(
        repo,
        store,
        idx,
        view.as_ref(),
        &mut remotes,
        expr,
        aliases,
        ctx,
        cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_log_set_cached_with_remotes(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    remotes: &mut alias_source::RemoteBranchSource<'_>,
    expr: &str,
    aliases: &BTreeMap<String, String>,
    ctx: &mut impl RevsetContext,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(expr, view, remotes, aliases, &mut seen, 0)?;
    let effective = match ast {
        RevsetExpr::Symbol(sym) => RevsetExpr::Ancestors(Box::new(RevsetExpr::Symbol(sym))),
        other => other,
    };
    let revset_prefs = RevsetPrefs::load_if_needed(repo.dir(), &effective)?;
    let mut eval = Evaluator::new(
        repo,
        store,
        idx,
        view,
        remotes,
        ctx,
        aliases,
        revset_prefs,
        cache,
        SystemClock.now(),
    );
    eval.eval(&effective)
}

/// Parsed revset AST.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevsetExpr {
    Symbol(String),
    All,
    Heads(Option<Box<RevsetExpr>>),
    Roots(Box<RevsetExpr>),
    Ancestors(Box<RevsetExpr>),
    Descendants(Box<RevsetExpr>),
    Children(Box<RevsetExpr>),
    Parents(Box<RevsetExpr>),
    ForkPoint(Box<RevsetExpr>),
    WorkingCopies,
    Trunk,
    Mutable,
    Immutable,
    Bookmarks(Option<String>),
    Conflicts,
    Files(Vec<Vec<u8>>),
    DiffContains {
        pattern: String,
        path: Option<Vec<Vec<u8>>>,
    },
    Empty,
    Merges,
    Description(String),
    Author(String),
    Agent(Option<String>),
    Mine,
    After(DateSpec),
    Before(DateSpec),
    Range {
        from: Option<Box<RevsetExpr>>,
        to: Option<Box<RevsetExpr>>,
    },
    DagRange {
        from: Option<Box<RevsetExpr>>,
        to: Option<Box<RevsetExpr>>,
    },
    Union(Box<RevsetExpr>, Box<RevsetExpr>),
    Intersect(Box<RevsetExpr>, Box<RevsetExpr>),
    Diff(Box<RevsetExpr>, Box<RevsetExpr>),
}

/// Parses `input` into a [`RevsetExpr`], checking exact branch and remote ref
/// names before operator splitting and revset alias expansion.
fn parse_revset_with_aliases(
    input: &str,
    view: Option<&View>,
    remotes: &mut alias_source::RemoteBranchSource<'_>,
    aliases: &BTreeMap<String, String>,
    seen: &mut BTreeSet<String>,
    depth: usize,
) -> Result<RevsetExpr, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidRevset(format_span_diagnostic(
            input,
            0,
            input.len(),
            "empty revset expression",
            Some("provide a revision or revset such as '@', 'main', or 'all()'"),
        )));
    }
    // Exact branch or remote ref name (or offset on one) takes priority over
    // operator ambiguity and revset aliases so names containing `-`, `~`,
    // `/`, `:` resolve cleanly.
    if alias_source::is_exact_ref_or_offset(view, remotes, trimmed)? {
        return Ok(RevsetExpr::Symbol(trimmed.to_owned()));
    }
    let mut parser = Parser {
        source: input,
        offset: 0,
        view,
        remotes,
        aliases,
        seen,
        depth,
    };
    let expr = parser.parse_union()?;
    parser.skip_ws();
    if !parser.rest().is_empty() {
        return Err(parser.error_at(
            parser.offset,
            parser.source.len(),
            &format!(
                "unexpected trailing token '{}'",
                escape(parser.rest().as_bytes())
            ),
            Some("check operators ('|', '&', '~', '..') or run 'ord help revsets'"),
        ));
    }
    Ok(expr)
}

/// Signature-dependent tests: they record signed Operations, so they run in
/// both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod ancestors_tests;
#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod stream_tests;
