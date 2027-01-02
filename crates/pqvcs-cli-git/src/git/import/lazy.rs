//! Lazy resource wrappers for colocated Git imports.

use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitId, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::attributes::AttributesLoader;
use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::convert::{self, AttributeScratch, FilterState};
use super::super::drift::{ParkedName, ParkedNumbering};
use super::super::mapping::Mapping;
use super::super::objects::CatFile;
use super::super::refs::{self, GitState};
use super::super::tree_summary_cache::TreeSummaryCache;
use super::walk::Walk;
use super::{effective_parents, load, store, ParsedGitTreeCache, ProbeCache, TreeBudgetCache};

/// Maximum number of missing-tree frontier fetch rounds before failing fast.
const MAX_PROMISOR_TREE_FETCH_PASSES: usize = 64;

/// Maximum number of object IDs passed to a single `git fetch` invocation.
/// Kept well below the 32,767-character Windows `CreateProcessW` limit for both
/// SHA-1 and SHA-256 repositories.
const PROMISOR_FETCH_CHUNK_SIZE: usize = 200;

/// Lazily initializes a [`CatFile`] reader configured with
/// `--no-replace-objects`, reading loose and packed objects in-process and only
/// starting a `git --no-replace-objects cat-file --batch` child as a fallback.
///
/// When `cfg` indicates a partial-clone promisor repository, the fallback
/// child runs with `GIT_NO_LAZY_FETCH=1` so unguarded per-blob network stalls
/// are prevented and missing promisor objects fail fast with recovery guidance.
pub(super) struct LazyCatFile<'a> {
    git: &'a Git,
    cfg: &'a GitConfig,
    reader: Option<CatFile>,
}

impl<'a> LazyCatFile<'a> {
    pub(super) fn new(git: &'a Git, cfg: &'a GitConfig) -> Self {
        Self {
            git,
            cfg,
            reader: None,
        }
    }

    pub(super) fn get_mut(&mut self) -> Result<&mut CatFile, CliError> {
        match self.reader {
            Some(ref mut reader) => Ok(reader),
            None => Ok(self
                .reader
                .insert(CatFile::start_without_replacements_guarded(
                    self.git, self.cfg,
                )?)),
        }
    }

    pub(super) fn ensure_promisor_objects(
        &mut self,
        object_store: &dyn ObjectStore,
        mapping: &Mapping,
        shallow: &HashSet<GitId>,
        walk: &Walk,
        caches: &mut ImportCaches,
    ) -> Result<(), CliError> {
        let git = self.git;
        let cfg = self.cfg;
        let reader = self.get_mut()?;
        ensure_promisor_objects_batched(
            git,
            cfg,
            object_store,
            mapping,
            shallow,
            walk,
            reader,
            &mut caches.tree_cache,
        )
    }
}

fn promisor_remote_name(cfg: &GitConfig) -> String {
    cfg.partial_clone_remote
        .as_deref()
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_else(|| "origin".to_owned())
}

fn missing_promisor_objects_error(cfg: &GitConfig, missing_count: usize) -> CliError {
    let remote = promisor_remote_name(cfg);
    CliError::Git {
        command: "fetch".to_owned(),
        status: None,
        stderr: format!(
            "partial-clone repository is missing {missing_count} promisor object(s) from remote '{remote}'; \
             reconnect and run 'git fetch --refetch {remote}' or 'ord git fetch' to materialize missing objects"
        ),
    }
}

/// Batch-fetches specific missing promisor Git object IDs from the configured
/// promisor remote in chunks of 200 via `git fetch --no-tags --no-write-fetch-head`.
///
/// Fails fast with actionable recovery guidance naming the remote and missing
/// object count when offline or when the fetch fails.
pub(crate) fn fetch_promisor_objects_batched(
    git: &Git,
    cfg: &GitConfig,
    oids: &[GitId],
) -> Result<(), CliError> {
    fetch_promisor_objects_batched_with_filter(git, cfg, oids, None)
}

fn fetch_promisor_objects_batched_with_filter(
    git: &Git,
    cfg: &GitConfig,
    oids: &[GitId],
    filter: Option<&str>,
) -> Result<(), CliError> {
    if oids.is_empty() {
        return Ok(());
    }
    let mut seen: HashSet<String> = HashSet::with_capacity(oids.len());
    let mut missing: Vec<String> = Vec::with_capacity(oids.len());
    for id in oids {
        let hex_id = hex::encode(id.bytes());
        if seen.insert(hex_id.clone()) {
            missing.push(hex_id);
        }
    }
    fetch_promisor_hexes_batched(git, cfg, &missing, filter)
}

fn fetch_promisor_hexes_batched(
    git: &Git,
    cfg: &GitConfig,
    missing: &[String],
    filter: Option<&str>,
) -> Result<(), CliError> {
    if missing.is_empty() {
        return Ok(());
    }
    let remote = promisor_remote_name(cfg);
    let filter_arg = filter.map(|spec| format!("--filter={spec}"));
    for chunk in missing.chunks(PROMISOR_FETCH_CHUNK_SIZE) {
        let mut fetch_args: Vec<&std::ffi::OsStr> = vec![
            std::ffi::OsStr::new("fetch"),
            std::ffi::OsStr::new("--no-tags"),
            std::ffi::OsStr::new("--no-write-fetch-head"),
        ];
        if let Some(arg) = filter_arg.as_deref() {
            fetch_args.push(std::ffi::OsStr::new(arg));
        }
        fetch_args.push(std::ffi::OsStr::new(remote.as_str()));
        for oid in chunk {
            fetch_args.push(std::ffi::OsStr::new(oid.as_str()));
        }
        if let Err(err) = git.run(&fetch_args, b"") {
            return Err(CliError::Git {
                command: "fetch".to_owned(),
                status: None,
                stderr: format!(
                    "partial-clone repository is missing {} promisor object(s) from remote '{remote}' \
                     and batch fetch failed ({err}); reconnect and run 'git fetch --refetch {remote}' \
                     or 'ord git fetch' to materialize missing objects",
                    missing.len()
                ),
            });
        }
    }
    Ok(())
}

/// Checks in-process whether any tree objects reachable from `walk.order` are
/// missing locally in a partial-clone promisor repository and, if so,
/// batch-fetches only those missing trees in chunks of 200 with
/// `--filter=blob:none` before reloading `reader`'s `PackStore`.
///
/// Missing blobs are intentionally NOT fetched here so partial/sparse clones
/// and offline imports can record canonical `GitPromisorRef` targets instead
/// of downloading omitted blobs.
#[allow(clippy::too_many_arguments)]
pub(super) fn ensure_promisor_objects_batched(
    git: &Git,
    cfg: &GitConfig,
    object_store: &dyn ObjectStore,
    mapping: &Mapping,
    shallow: &HashSet<GitId>,
    walk: &Walk,
    reader: &mut CatFile,
    tree_cache: &mut ParsedGitTreeCache,
) -> Result<(), CliError> {
    if !cfg.is_partial_clone() || walk.order.is_empty() {
        return Ok(());
    }

    let mut frontier: Vec<(GitId, Option<GitId>)> = Vec::with_capacity(walk.order.len());
    for commit_id in &walk.order {
        let body = walk
            .bodies
            .get(commit_id)
            .ok_or(CliError::GitData("walked commit body missing"))?;
        let parsed = parse_commit_body(commit_id.format(), body).map_err(KernelError::from)?;
        let git_parents = effective_parents(commit_id, &parsed.parents, shallow);
        let parent_git_tree = if let Some(parent) = git_parents.first()
            && mapping.revision_for_git(parent).is_some()
            && let Some(record_id) = mapping.commit_record(parent)
        {
            let record: GitCommitRecord = load(object_store, record_id)?;
            if record.body.is_empty() {
                None
            } else {
                Some(
                    parse_commit_body(commit_id.format(), &record.body)
                        .map_err(KernelError::from)?
                        .tree,
                )
            }
        } else {
            None
        };
        frontier.push((parsed.tree, parent_git_tree));
    }

    let mut visited: HashSet<GitId> = HashSet::new();
    let mut last_fetched: HashSet<GitId> = HashSet::new();

    for pass in 0..=MAX_PROMISOR_TREE_FETCH_PASSES {
        let mut work: Vec<(GitId, Option<GitId>)> = Vec::with_capacity(frontier.len());
        for item in frontier.into_iter().rev() {
            work.push(item);
        }
        let mut missing_this_pass: Vec<GitId> = Vec::new();
        let mut missing_seen: HashSet<GitId> = HashSet::new();
        let mut next_frontier: Vec<(GitId, Option<GitId>)> = Vec::new();

        while let Some((tree_id, parent_tree_id)) = work.pop() {
            if visited.contains(&tree_id) || missing_seen.contains(&tree_id) {
                continue;
            }
            if parent_tree_id.as_ref() == Some(&tree_id) {
                if tree_cache
                    .get_or_parse_local(reader, cfg.object_format, &tree_id)?
                    .is_some()
                {
                    visited.insert(tree_id);
                } else {
                    missing_seen.insert(tree_id.clone());
                    missing_this_pass.push(tree_id.clone());
                    next_frontier.push((tree_id, None));
                }
                continue;
            }

            let Some(entries) =
                tree_cache.get_or_parse_local(reader, cfg.object_format, &tree_id)?
            else {
                missing_seen.insert(tree_id.clone());
                missing_this_pass.push(tree_id.clone());
                next_frontier.push((tree_id, parent_tree_id));
                continue;
            };
            visited.insert(tree_id);

            if !entries.iter().any(|entry| entry.mode == 0o040000) {
                continue;
            }

            let parent_entries = match parent_tree_id.as_ref() {
                Some(parent_id) => {
                    tree_cache.get_or_parse_local(reader, cfg.object_format, parent_id)?
                }
                None => None,
            };

            if let Some(parent_entries) = parent_entries.as_ref() {
                let parent_dirs: HashMap<&[u8], &GitId> = parent_entries
                    .iter()
                    .filter(|entry| entry.mode == 0o040000)
                    .map(|entry| (entry.name.as_slice(), &entry.id))
                    .collect();
                for entry in entries.iter().rev() {
                    if entry.mode != 0o040000 {
                        continue;
                    }
                    let parent_child = parent_dirs.get(entry.name.as_slice()).copied();
                    if parent_child == Some(&entry.id) {
                        continue;
                    }
                    if !visited.contains(&entry.id) && !missing_seen.contains(&entry.id) {
                        work.push((entry.id.clone(), parent_child.cloned()));
                    }
                }
            } else {
                for entry in entries.iter().rev() {
                    if entry.mode != 0o040000 {
                        continue;
                    }
                    if !visited.contains(&entry.id) && !missing_seen.contains(&entry.id) {
                        work.push((entry.id.clone(), None));
                    }
                }
            }
        }

        if missing_this_pass.is_empty() {
            return Ok(());
        }
        if pass == MAX_PROMISOR_TREE_FETCH_PASSES
            || missing_this_pass.iter().any(|id| last_fetched.contains(id))
        {
            return Err(missing_promisor_objects_error(cfg, missing_this_pass.len()));
        }

        fetch_promisor_objects_batched_with_filter(
            git,
            cfg,
            &missing_this_pass,
            Some("blob:none"),
        )?;
        reader.reload_packs();
        last_fetched = missing_this_pass.into_iter().collect();
        frontier = next_frontier;
    }

    Ok(())
}

/// Commit-import and working-copy checkout caches, initialized on demand only
/// when commit walking or working-copy checkout runs.
pub(super) struct ImportCaches {
    pub(super) empty_tree: ObjectId,
    pub(super) probe_cache: ProbeCache,
    pub(super) budget_cache: TreeBudgetCache,
    pub(super) tree_cache: ParsedGitTreeCache,
    pub(super) attrs_loader: AttributesLoader,
    pub(super) scratch: AttributeScratch,
    pub(super) filter_state: FilterState,
    pub(super) tree_summary_cache: TreeSummaryCache,
    pub(super) driver_fingerprints: BTreeMap<Vec<u8>, String>,
}

impl ImportCaches {
    pub(super) fn get_or_init<'a>(
        slot: &'a mut Option<Self>,
        repo: &Repo,
        object_store: &dyn ObjectStore,
        cfg: &GitConfig,
    ) -> Result<&'a mut Self, CliError> {
        match slot {
            Some(caches) => Ok(caches),
            None => {
                #[cfg(debug_assertions)]
                record_import_caches_init();
                let tree_summary_cache = TreeSummaryCache::load(repo);
                let mut budget_cache = HashMap::new();
                tree_summary_cache.seed_git_budget_cache(&mut budget_cache);
                let mut attrs_loader = AttributesLoader::new(repo, cfg);
                tree_summary_cache.seed_attrs_loader(&mut attrs_loader);
                Ok(slot.insert(Self {
                    empty_tree: store(object_store, &Tree::empty())?,
                    probe_cache: HashMap::new(),
                    budget_cache,
                    tree_cache: ParsedGitTreeCache::default(),
                    attrs_loader,
                    scratch: AttributeScratch::new(repo, cfg),
                    filter_state: FilterState::load(repo),
                    tree_summary_cache,
                    driver_fingerprints: convert::compute_driver_fingerprints(repo.root(), cfg),
                }))
            }
        }
    }

    pub(super) fn save_best_effort(&mut self, repo: &Repo) {
        self.filter_state.save_best_effort(repo);
        self.tree_summary_cache
            .merge_git_budget_cache(&self.budget_cache);
        self.tree_summary_cache
            .merge_attrs_loader(&self.attrs_loader);
        self.tree_summary_cache.save_best_effort(repo);
    }

    pub(super) fn save_slot_best_effort(slot: &mut Option<Self>, repo: &Repo) {
        if let Some(caches) = slot.as_mut() {
            caches.save_best_effort(repo);
        }
    }
}

/// Lazily loads [`ParkedNumbering`] on the first parking allocation so
/// drift-free imports avoid scanning historical `View` objects in `idx.ops()`.
pub(super) struct LazyParkedNumbering<'a> {
    object_store: &'a dyn ObjectStore,
    idx: &'a OpIndex,
    state: &'a GitState,
    sync: Option<&'a GitSyncRecord>,
    view: &'a View,
    cfg: &'a GitConfig,
    loaded: Option<ParkedNumbering>,
}

impl<'a> LazyParkedNumbering<'a> {
    pub(super) fn new(
        object_store: &'a dyn ObjectStore,
        idx: &'a OpIndex,
        state: &'a GitState,
        sync: Option<&'a GitSyncRecord>,
        view: &'a View,
        cfg: &'a GitConfig,
    ) -> Self {
        Self {
            object_store,
            idx,
            state,
            sync,
            view,
            cfg,
            loaded: None,
        }
    }

    pub(super) fn allocate(&mut self, base: &[u8]) -> Result<ParkedName, CliError> {
        let numbering = match self.loaded {
            Some(ref mut numbering) => numbering,
            None => self.loaded.insert(parked_numbering(
                self.object_store,
                self.idx,
                self.state,
                self.sync,
                self.view,
                self.cfg,
            )?),
        };
        Ok(numbering.allocate(base))
    }
}

fn parked_numbering(
    object_store: &dyn ObjectStore,
    idx: &OpIndex,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
    cfg: &GitConfig,
) -> Result<ParkedNumbering, CliError> {
    #[cfg(debug_assertions)]
    record_parked_numbering_call();
    let mut numbering = ParkedNumbering::new(refs::files_name_folding(cfg));
    for (branch, _) in view.branches() {
        numbering.observe_branch(branch);
    }
    for name in state.refs.keys() {
        numbering.observe_ref(name);
    }
    if let Some(sync) = sync {
        for (name, _) in sync.refs() {
            numbering.observe_ref(name);
        }
    }
    let mut seen = HashSet::new();
    for op in idx.ops() {
        for view_id in op.input_view.iter().chain(std::iter::once(&op.output_view)) {
            if !seen.insert(view_id.clone()) {
                continue;
            }
            #[cfg(debug_assertions)]
            record_parked_numbering_view_load();
            let historical: View = load(object_store, view_id)?;
            for (branch, _) in historical.branches() {
                numbering.observe_branch(branch);
            }
        }
    }
    Ok(numbering)
}

#[cfg(debug_assertions)]
std::thread_local! {
    static SHALLOW_COMMITS_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REACHABLE_FROM_SYNC_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LATEST_REVISIONS_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PARKED_NUMBERING_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PARKED_NUMBERING_VIEW_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static IMPORT_CACHES_INITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
pub(super) fn record_shallow_commits_call() {
    SHALLOW_COMMITS_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_shallow_commits_calls() -> usize {
    SHALLOW_COMMITS_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_reachable_from_sync_call() {
    REACHABLE_FROM_SYNC_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_reachable_from_sync_calls() -> usize {
    REACHABLE_FROM_SYNC_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_latest_revisions_load() {
    LATEST_REVISIONS_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_latest_revisions_loads() -> usize {
    LATEST_REVISIONS_LOADS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_parked_numbering_call() {
    PARKED_NUMBERING_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_parked_numbering_calls() -> usize {
    PARKED_NUMBERING_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_parked_numbering_view_load() {
    PARKED_NUMBERING_VIEW_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_parked_numbering_view_loads() -> usize {
    PARKED_NUMBERING_VIEW_LOADS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
pub(super) fn record_import_caches_init() {
    IMPORT_CACHES_INITS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_import_caches_inits() -> usize {
    IMPORT_CACHES_INITS.with(|count| count.replace(0))
}
