//! Jujutsu-parity revset evaluation helpers (`working_copies()`, `trunk()`,
//! `mutable()`, `immutable()`, `bookmarks([pattern])`, `roots(x)`,
//! `fork_point(x)`, and inclusive `::` DAG ranges).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use pqvcs_cli_core::commit_graph::CommitGraphCache;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::stream::collect_all_roots;
use super::{
    alias_source, ancestors_of_cached, load_change_cached, parse_revset_with_aliases, Evaluator,
    RevsetContext, RevsetExpr,
};
use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{LayeredPreferences, MAX_REVSET_ALIAS_DEPTH};
use crate::repo::Repo;

/// Optional revset preference overrides (`revset.trunk`, `revset.immutable_heads`).
#[derive(Debug, Clone, Default)]
pub(super) struct RevsetPrefs {
    pub(super) trunk: Option<String>,
    pub(super) immutable_heads: Option<String>,
}

impl RevsetPrefs {
    pub(super) fn from_prefs(prefs: &LayeredPreferences) -> Self {
        Self {
            trunk: prefs.revset_trunk().map(str::to_owned),
            immutable_heads: prefs.revset_immutable_heads().map(str::to_owned),
        }
    }

    pub(super) fn load_if_needed(repo_dir: &Path, expr: &RevsetExpr) -> Result<Self, CliError> {
        if expr_needs_revset_prefs(expr) {
            let prefs = LayeredPreferences::load(Some(repo_dir))?;
            Ok(Self::from_prefs(&prefs))
        } else {
            Ok(Self::default())
        }
    }
}

pub(super) fn expr_needs_revset_prefs(expr: &RevsetExpr) -> bool {
    match expr {
        RevsetExpr::Trunk | RevsetExpr::Immutable | RevsetExpr::Mutable => true,
        RevsetExpr::Heads(Some(inner))
        | RevsetExpr::Ancestors(inner)
        | RevsetExpr::Descendants(inner)
        | RevsetExpr::Children(inner)
        | RevsetExpr::Parents(inner)
        | RevsetExpr::Roots(inner)
        | RevsetExpr::ForkPoint(inner) => expr_needs_revset_prefs(inner),
        RevsetExpr::Range { from, to } | RevsetExpr::DagRange { from, to } => {
            from.as_deref().is_some_and(expr_needs_revset_prefs)
                || to.as_deref().is_some_and(expr_needs_revset_prefs)
        }
        RevsetExpr::Union(a, b) | RevsetExpr::Intersect(a, b) | RevsetExpr::Diff(a, b) => {
            expr_needs_revset_prefs(a) || expr_needs_revset_prefs(b)
        }
        _ => false,
    }
}

pub(super) fn eval_working_copies(view: Option<&View>) -> HashSet<ObjectId> {
    let Some(view) = view else {
        return HashSet::new();
    };
    let mut out = HashSet::with_capacity(view.workspaces().len().saturating_add(1));
    for (_, rev) in view.all_working_copies() {
        out.insert(rev.clone());
    }
    out
}

pub(super) fn eval_bookmarks(view: Option<&View>, pattern: Option<&str>) -> HashSet<ObjectId> {
    let Some(view) = view else {
        return HashSet::new();
    };
    let mut out = HashSet::new();
    for (name, rev) in view.branches() {
        let matched = match pattern {
            None => true,
            Some(pat) => {
                let text = utf8_or_escape(name);
                bookmark_matches(&text, pat)
            }
        };
        if matched {
            out.insert(rev.clone());
        }
    }
    out
}

fn bookmark_matches(name: &str, pattern: &str) -> bool {
    let name_lower = name.to_lowercase();
    let pat_lower = pattern.to_lowercase();
    if pat_lower.contains('*') || pat_lower.contains('?') {
        glob_match(name_lower.as_bytes(), pat_lower.as_bytes())
    } else {
        name_lower.contains(&pat_lower)
    }
}

/// Matches `text` against a `*` / `?` glob `pat`.
pub fn glob_match(text: &[u8], pat: &[u8]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while let Some(&tb) = text.get(ti) {
        if pat.get(pi).is_some_and(|&pb| pb == b'?' || pb == tb) {
            ti = ti.saturating_add(1);
            pi = pi.saturating_add(1);
        } else if pat.get(pi) == Some(&b'*') {
            star_pi = Some(pi);
            star_ti = ti;
            pi = pi.saturating_add(1);
        } else if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ti = star_ti.saturating_add(1);
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pat.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == pat.len()
}

pub(super) fn eval_roots(
    store: &dyn ObjectStore,
    changes: &mut HashMap<ObjectId, Change>,
    base: HashSet<ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut out = HashSet::new();
    for id in &base {
        let parents = load_change_cached(store, id, changes)?.parents.clone();
        if !parents.iter().any(|p| base.contains(p)) {
            out.insert(id.clone());
        }
    }
    Ok(out)
}

pub(super) fn eval_fork_point(
    store: &dyn ObjectStore,
    changes: &mut HashMap<ObjectId, Change>,
    seeds: HashSet<ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut iter = seeds.into_iter();
    let Some(first) = iter.next() else {
        return Ok(HashSet::new());
    };
    let mut common = ancestors_of_cached(store, [first], changes)?;
    for seed in iter {
        let anc = ancestors_of_cached(store, [seed], changes)?;
        common.retain(|id| anc.contains(id));
        if common.is_empty() {
            return Ok(common);
        }
    }
    let mut non_heads = HashSet::new();
    for id in &common {
        let parents = load_change_cached(store, id, changes)?.parents.clone();
        for parent in parents {
            if common.contains(&parent) {
                non_heads.insert(parent);
            }
        }
    }
    Ok(common
        .into_iter()
        .filter(|id| !non_heads.contains(id))
        .collect())
}

pub(super) fn default_trunk(
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
) -> HashSet<ObjectId> {
    const REMOTE_CANDIDATES: &[&[u8]] = &[
        b"origin/main",
        b"origin/master",
        b"origin/trunk",
        b"upstream/main",
        b"upstream/master",
        b"upstream/trunk",
    ];
    for &candidate in REMOTE_CANDIDATES {
        if let Some(rev) = remotes.get(candidate) {
            let mut set = HashSet::with_capacity(1);
            set.insert(rev.clone());
            return set;
        }
    }
    for suffix in [&b"/main"[..], &b"/master"[..], &b"/trunk"[..]] {
        if let Some((_, rev)) = remotes.iter().find(|(name, _)| name.ends_with(suffix)) {
            let mut set = HashSet::with_capacity(1);
            set.insert(rev.clone());
            return set;
        }
    }
    if let Some(view) = view {
        for &candidate in &[&b"main"[..], &b"master"[..], &b"trunk"[..]] {
            if let Some(rev) = view.branch(candidate) {
                let mut set = HashSet::with_capacity(1);
                set.insert(rev.clone());
                return set;
            }
        }
    }
    HashSet::new()
}

pub(super) fn eval_trunk<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
) -> Result<HashSet<ObjectId>, CliError> {
    let Some(raw) = eval.revset_prefs.trunk.clone() else {
        let remotes = eval.remotes.get_or_load()?;
        return Ok(default_trunk(eval.view, remotes));
    };
    if eval.config_depth >= MAX_REVSET_ALIAS_DEPTH {
        return Err(CliError::InvalidRevset(
            "recursive 'revset.trunk' configuration exceeded maximum depth".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    let ast = parse_revset_with_aliases(&raw, eval.view, eval.remotes, eval.aliases, &mut seen, 0)?;
    eval.config_depth = eval.config_depth.saturating_add(1);
    let res = eval.eval(&ast);
    eval.config_depth = eval.config_depth.saturating_sub(1);
    res
}

pub(super) fn eval_immutable_heads<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
) -> Result<HashSet<ObjectId>, CliError> {
    if let Some(raw) = eval.revset_prefs.immutable_heads.clone() {
        if eval.config_depth >= MAX_REVSET_ALIAS_DEPTH {
            return Err(CliError::InvalidRevset(
                "recursive 'revset.immutable_heads' configuration exceeded maximum depth"
                    .to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        let ast =
            parse_revset_with_aliases(&raw, eval.view, eval.remotes, eval.aliases, &mut seen, 0)?;
        eval.config_depth = eval.config_depth.saturating_add(1);
        let heads = eval.eval(&ast);
        eval.config_depth = eval.config_depth.saturating_sub(1);
        return heads;
    }
    let mut heads = eval_trunk(eval)?;
    if let Some(view) = eval.view {
        for (_, rev) in view.tags() {
            heads.insert(rev.clone());
        }
    }
    for rev in eval.remotes.get_or_load()?.values() {
        heads.insert(rev.clone());
    }
    Ok(heads)
}

pub(super) fn eval_immutable<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
) -> Result<HashSet<ObjectId>, CliError> {
    let heads = eval_immutable_heads(eval)?;
    ancestors_of_cached(eval.store, heads, eval.changes)
}

pub(super) fn eval_mutable<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
) -> Result<HashSet<ObjectId>, CliError> {
    let upper_roots = eval.all_roots()?;
    let excluded_roots: Vec<ObjectId> = eval_immutable_heads(eval)?.into_iter().collect();
    eval.ancestors_excluding(&upper_roots, &excluded_roots)
}

impl<'a, 'r, 'b, C: RevsetContext> Evaluator<'a, 'r, 'b, C> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        repo: &'a Repo,
        store: &'a dyn ObjectStore,
        idx: &'a OpIndex,
        view: Option<&'a View>,
        remotes: &'r mut alias_source::RemoteBranchSource<'b>,
        ctx: &'a mut C,
        aliases: &'a BTreeMap<String, String>,
        revset_prefs: RevsetPrefs,
        changes: &'a mut HashMap<ObjectId, Change>,
        now_ms: u64,
    ) -> Self {
        Self {
            repo,
            store,
            hash: repo.config().hash,
            folding: repo.config().name_folding(),
            workspace_name: repo.workspace_name().as_bytes(),
            idx,
            view,
            remotes,
            ctx,
            aliases,
            revset_prefs,
            config_depth: 0,
            all_cache: None,
            changes,
            children_cache: None,
            commit_graph: None,
            now_ms,
        }
    }

    pub(super) fn all_roots(&mut self) -> Result<Vec<ObjectId>, CliError> {
        self.view.map_or(Ok(Vec::new()), |v| {
            Ok(collect_all_roots(v, self.remotes.get_or_load()?))
        })
    }

    pub(super) fn ancestors_excluding(
        &mut self,
        upper_roots: &[ObjectId],
        excluded_roots: &[ObjectId],
    ) -> Result<HashSet<ObjectId>, CliError> {
        let store = self.store;
        let repo = self.repo;
        let graph = self
            .commit_graph
            .get_or_insert_with(|| CommitGraphCache::load(repo));
        graph.ancestors_excluding(store, upper_roots, excluded_roots, Some(self.changes))
    }
}

/// Resolves the head revisions of `immutable()` (configured `revset.immutable_heads`
/// or `trunk() | tags | remotes`) without walking historical ancestors down to root.
pub fn resolve_immutable_heads_with_cached(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    ctx: &mut impl RevsetContext,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut remotes = alias_source::RemoteBranchSource::lazy(repo, store, idx);
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let revset_prefs = RevsetPrefs::from_prefs(&prefs);
    let aliases = if revset_prefs.trunk.is_some() || revset_prefs.immutable_heads.is_some() {
        prefs.revset_aliases()
    } else {
        BTreeMap::new()
    };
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
    eval_immutable_heads(&mut eval)
}

pub(super) fn eval_range<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
    from: Option<&RevsetExpr>,
    to: Option<&RevsetExpr>,
) -> Result<HashSet<ObjectId>, CliError> {
    match from {
        Some(from_expr) => {
            let upper_roots: Vec<ObjectId> = match to {
                Some(sub) => eval.eval(sub)?.into_iter().collect(),
                None => eval.all_roots()?,
            };
            let lower_roots: Vec<ObjectId> = eval.eval(from_expr)?.into_iter().collect();
            eval.ancestors_excluding(&upper_roots, &lower_roots)
        }
        None => match to {
            Some(sub) => {
                let roots = eval.eval(sub)?;
                ancestors_of_cached(eval.store, roots, eval.changes)
            }
            None => eval.all(),
        },
    }
}

pub(super) fn eval_dag_range<C: RevsetContext>(
    eval: &mut Evaluator<'_, '_, '_, C>,
    from: Option<&RevsetExpr>,
    to: Option<&RevsetExpr>,
) -> Result<HashSet<ObjectId>, CliError> {
    match (from, to) {
        (None, Some(to_expr)) => {
            let roots = eval.eval(to_expr)?;
            ancestors_of_cached(eval.store, roots, eval.changes)
        }
        (Some(from_expr), None) => {
            let seeds = eval.eval(from_expr)?;
            eval.descendants_of(seeds)
        }
        (Some(from_expr), Some(to_expr)) => {
            let from_seeds = eval.eval(from_expr)?;
            let desc = eval.descendants_of(from_seeds)?;
            let to_seeds = eval.eval(to_expr)?;
            let anc = ancestors_of_cached(eval.store, to_seeds, eval.changes)?;
            Ok(desc.into_iter().filter(|id| anc.contains(id)).collect())
        }
        (None, None) => eval.all(),
    }
}
