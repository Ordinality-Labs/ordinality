//! Lazy and preloaded revset alias resolution helpers so built-in revision
//! tokens (`@`, `@~N`, `@^N`, exact branches/tags/remotes) avoid loading
//! preference files from disk.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::{
    current_remote_branches, is_exact_ref_or_offset, resolve_exact_base, resolve_prefix_base,
    strip_caret_offset, strip_tilde_offset, unknown_revision_with_suggestion, walk_parents,
    ParentStep, ResolvedRevision,
};
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{LayeredPreferences, MAX_REVSET_ALIAS_DEPTH};
use crate::repo::Repo;

/// Source of revset aliases that defers disk reads (and map construction)
/// until an expression actually needs alias lookup or error suggestions.
pub(super) enum AliasSource<'a> {
    /// Load from disk via `LayeredPreferences::load(Some(repo_dir))` on first access.
    LazyDisk {
        repo_dir: &'a Path,
        loaded: Option<BTreeMap<String, String>>,
    },
    /// Load via a caller-supplied loader (for example `RunContext::layered_preferences`)
    /// on first access.
    LazyLoader {
        loader: Option<Box<dyn FnOnce() -> Result<LayeredPreferences, CliError> + 'a>>,
        loaded: Option<BTreeMap<String, String>>,
    },
    /// Extract from already-loaded preferences on first access without disk I/O.
    PreloadedPrefs {
        prefs: &'a LayeredPreferences,
        extracted: Option<BTreeMap<String, String>>,
    },
    /// Borrow an already-extracted revset alias map directly.
    PreloadedMap(&'a BTreeMap<String, String>),
}

impl<'a> AliasSource<'a> {
    pub(super) fn lazy_disk(repo_dir: &'a Path) -> Self {
        Self::LazyDisk {
            repo_dir,
            loaded: None,
        }
    }

    pub(super) fn lazy_loader(
        loader: impl FnOnce() -> Result<LayeredPreferences, CliError> + 'a,
    ) -> Self {
        Self::LazyLoader {
            loader: Some(Box::new(loader)),
            loaded: None,
        }
    }

    pub(super) fn from_prefs(prefs: &'a LayeredPreferences) -> Self {
        Self::PreloadedPrefs {
            prefs,
            extracted: None,
        }
    }

    pub(super) fn from_map(map: &'a BTreeMap<String, String>) -> Self {
        Self::PreloadedMap(map)
    }

    pub(super) fn get_or_load(&mut self) -> Result<&BTreeMap<String, String>, CliError> {
        match self {
            Self::LazyDisk { repo_dir, loaded } => {
                if loaded.is_none() {
                    let aliases = LayeredPreferences::load(Some(repo_dir))?.revset_aliases();
                    *loaded = Some(aliases);
                }
                Ok(loaded.as_ref().unwrap_or_else(|| unreachable!()))
            }
            Self::LazyLoader { loader, loaded } => {
                if loaded.is_none() {
                    let aliases = match loader.take() {
                        Some(load) => load()?.revset_aliases(),
                        None => BTreeMap::new(),
                    };
                    *loaded = Some(aliases);
                }
                Ok(loaded.as_ref().unwrap_or_else(|| unreachable!()))
            }
            Self::PreloadedPrefs { prefs, extracted } => {
                if extracted.is_none() {
                    *extracted = Some(prefs.revset_aliases());
                }
                Ok(extracted.as_ref().unwrap_or_else(|| unreachable!()))
            }
            Self::PreloadedMap(map) => Ok(map),
        }
    }
}

/// Source of remote-tracking branches that defers Git mapping-cache reads until
/// an expression actually needs remote ref lookup or error suggestions.
pub(super) enum RemoteBranchesSource<'a> {
    /// Load via `current_remote_branches(repo, store, idx)` on first access.
    Lazy {
        repo: &'a Repo,
        store: &'a dyn ObjectStore,
        idx: &'a OpIndex,
        loaded: Option<BTreeMap<Vec<u8>, ObjectId>>,
    },
    /// Borrow an already-loaded remote-branch map directly.
    Preloaded(&'a BTreeMap<Vec<u8>, ObjectId>),
}

impl<'a> RemoteBranchesSource<'a> {
    pub(super) fn lazy(repo: &'a Repo, store: &'a dyn ObjectStore, idx: &'a OpIndex) -> Self {
        Self::Lazy {
            repo,
            store,
            idx,
            loaded: None,
        }
    }

    pub(super) fn from_map(map: &'a BTreeMap<Vec<u8>, ObjectId>) -> Self {
        Self::Preloaded(map)
    }

    pub(super) fn get_or_load(&mut self) -> Result<&BTreeMap<Vec<u8>, ObjectId>, CliError> {
        match self {
            Self::Lazy {
                repo,
                store,
                idx,
                loaded,
            } => {
                if loaded.is_none() {
                    *loaded = Some(current_remote_branches(repo, *store, idx)?);
                }
                Ok(loaded.as_ref().unwrap_or_else(|| unreachable!()))
            }
            Self::Preloaded(map) => Ok(map),
        }
    }
}

pub(super) fn resolve_with_metadata_using_aliases(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    expr: &str,
    aliases: &mut AliasSource<'_>,
) -> Result<ResolvedRevision, CliError> {
    let mut remotes = RemoteBranchesSource::lazy(repo, store, idx);
    let mut seen = BTreeSet::new();
    let mut cache = HashMap::new();
    resolve_with_aliases_cached(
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

fn resolve_exact_base_lazy(
    workspace_name: &[u8],
    view: Option<&View>,
    remotes: &mut RemoteBranchesSource<'_>,
    name: &str,
) -> Result<Option<ObjectId>, CliError> {
    if let Some(remote_name) = name
        .strip_prefix("remote:")
        .or_else(|| name.strip_prefix("refs/remotes/"))
    {
        return Ok(remotes.get_or_load()?.get(remote_name.as_bytes()).cloned());
    }
    if let Some(view) = view {
        if name == "@" {
            return Ok(view.workspace(workspace_name).cloned());
        }
        if let Some(tag_name) = name.strip_prefix("tag:") {
            return Ok(view.tag(tag_name.as_bytes()).cloned());
        }
        if let Some(rev) = view
            .branch(name.as_bytes())
            .or_else(|| view.tag(name.as_bytes()))
        {
            return Ok(Some(rev.clone()));
        }
        if let Some(ws_name) = name.strip_suffix('@')
            && !ws_name.is_empty()
        {
            return Ok(view.workspace(ws_name.as_bytes()).cloned());
        }
    }
    Ok(remotes.get_or_load()?.get(name.as_bytes()).cloned())
}

/// Returns `true` when `expr` resolves directly as a built-in revset token
/// (`@`, `@-`, `@~N`, `@^N`, exact branch/tag/remote with optional parent
/// offsets, or a parameterless built-in function) and therefore can never
/// expand a revset alias.
pub(super) fn can_resolve_set_without_aliases(
    expr: &str,
    workspace_name: &[u8],
    view: Option<&View>,
    remotes: &BTreeMap<Vec<u8>, ObjectId>,
) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if matches!(
        trimmed,
        "all()" | "heads()" | "empty()" | "merges()" | "conflicts()" | "mine()"
    ) {
        return true;
    }
    if is_exact_ref_or_offset(view, remotes, trimmed) {
        return true;
    }
    let mut remaining = trimmed;
    loop {
        if resolve_exact_base(workspace_name, view, remotes, remaining).is_some() {
            return true;
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        if let Some((prefix, _)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        if let Some((prefix, _)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return false;
            }
            remaining = prefix;
            continue;
        }
        return false;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_with_aliases_cached(
    store: &dyn ObjectStore,
    hash: HashAlgorithm,
    workspace_name: &[u8],
    idx: &OpIndex,
    view: Option<&View>,
    remotes: &mut RemoteBranchesSource<'_>,
    expr: &str,
    aliases: &mut AliasSource<'_>,
    seen: &mut BTreeSet<String>,
    depth: usize,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ResolvedRevision, CliError> {
    let unknown = || CliError::UnknownRevision(expr.to_owned());
    if expr.is_empty() {
        return Err(unknown());
    }
    let mut remaining = expr;
    let mut steps: Vec<ParentStep> = Vec::new();
    loop {
        if let Some(base) = resolve_exact_base_lazy(workspace_name, view, remotes, remaining)? {
            let targets_working_copy = (remaining == "@"
                || remaining
                    .strip_suffix('@')
                    .is_some_and(|ws| ws.as_bytes() == workspace_name))
                && steps.is_empty();
            let id = walk_parents(store, base, &steps, expr, cache)?;
            return Ok(ResolvedRevision {
                id,
                targets_working_copy,
            });
        }
        if crate::prefs::validate_revset_alias_name(remaining).is_ok()
            && let Some(target) = aliases.get_or_load()?.get(remaining).cloned()
        {
            if !seen.insert(remaining.to_owned()) {
                return Err(CliError::InvalidRevset(format!(
                    "recursive revset alias '{}'",
                    escape(remaining.as_bytes())
                )));
            }
            if depth >= MAX_REVSET_ALIAS_DEPTH {
                seen.remove(remaining);
                return Err(CliError::InvalidRevset(format!(
                    "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                )));
            }
            let base = resolve_with_aliases_cached(
                store,
                hash,
                workspace_name,
                idx,
                view,
                remotes,
                target.trim(),
                aliases,
                seen,
                depth.saturating_add(1),
                cache,
            );
            seen.remove(remaining);
            let base = base?;
            let id = walk_parents(store, base.id, &steps, expr, cache)?;
            return Ok(ResolvedRevision {
                id,
                targets_working_copy: base.targets_working_copy && steps.is_empty(),
            });
        }
        if let Some(prefix) = remaining.strip_suffix('-') {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(1));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, count)) = strip_tilde_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::First(count));
            remaining = prefix;
            continue;
        }
        if let Some((prefix, parent_idx)) = strip_caret_offset(remaining) {
            if prefix.is_empty() {
                return Err(unknown());
            }
            steps.push(ParentStep::Nth(parent_idx));
            remaining = prefix;
            continue;
        }
        let base = match resolve_prefix_base(store, hash, idx, view, remaining, expr, cache) {
            Ok(id) => id,
            Err(CliError::UnknownRevision(_)) if !remaining.starts_with("run:") => {
                let loaded_remotes = remotes.get_or_load()?;
                let loaded_aliases = aliases.get_or_load()?;
                return Err(unknown_revision_with_suggestion(
                    remaining,
                    expr,
                    view,
                    loaded_remotes,
                    loaded_aliases,
                ));
            }
            Err(other) => return Err(other),
        };
        let id = walk_parents(store, base, &steps, expr, cache)?;
        return Ok(ResolvedRevision {
            id,
            targets_working_copy: false,
        });
    }
}

#[cfg(test)]
mod tests;
