//! Promisor-aware tree comparison and leaf equivalence helpers.
//!
//! Treats an unedited hydrated `Blob` / `FileManifest` leaf as equivalent to
//! its parent `GitPromisorRef` leaf when the persisted hydration map matches
//! (respecting `.gitattributes` and Git smudge configuration), falling back
//! safely to local-only Git object inspection without network fetches when the
//! cache entry is missing or stale.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{EmptyDirs, TreeCache, TreeDiffEntry};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitObjectType, GitPromisorRef};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::attributes::{Attributes, AttributesLoader};
use super::super::binary::Git;
use super::super::config::{find_and_read_read_only, FoundGitConfig, GitConfig};
use super::super::convert::{self, AttributeScratch, Smudged};
use super::super::objects::CatFile;
use super::hydration_cache::{smudge_context_hash, HydrationCache, SmudgeContextHash};
use super::try_load_promisor_ref;

struct EphemeralStore<'a> {
    inner: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    mem: RefCell<HashMap<ObjectId, Vec<u8>>>,
}

impl<'a> EphemeralStore<'a> {
    fn new(inner: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            inner,
            alg,
            mem: RefCell::new(HashMap::new()),
        }
    }
}

impl ObjectStore for EphemeralStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = ObjectId::of_encoded(self.alg, encoded);
        self.mem.borrow_mut().insert(id.clone(), encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(bytes) = self.mem.borrow().get(id) {
            return Ok(bytes.clone());
        }
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.mem.borrow().contains_key(id) {
            return Ok(true);
        }
        self.inner.contains(id)
    }
}

/// Lazily-initialized promisor-to-hydrated leaf equivalence checker.
///
/// For non-partial clones or diffs without `GitPromisorRef` leaves, no Git
/// configuration, `.gitattributes`, hydration cache, or Git process is loaded.
#[allow(missing_debug_implementations)]
pub struct PromisorEquivalence<'a> {
    repo: &'a Repo,
    store: &'a dyn ObjectStore,
    old_tree: Option<ObjectId>,
    new_tree: Option<ObjectId>,
    cache: Option<HydrationCache>,
    git_ctx: Option<Option<(Git, Box<GitConfig>)>>,
    attrs_by_tree: HashMap<Option<ObjectId>, Rc<Attributes>>,
    cat_file: Option<CatFile>,
    local_verified: HashMap<(ObjectId, SmudgeContextHash), Option<ObjectId>>,
}

impl<'a> PromisorEquivalence<'a> {
    /// Creates a new equivalence checker for comparisons between `old_tree`
    /// and `new_tree`.
    pub fn new(
        repo: &'a Repo,
        store: &'a dyn ObjectStore,
        old_tree: Option<ObjectId>,
        new_tree: Option<ObjectId>,
    ) -> Self {
        Self {
            repo,
            store,
            old_tree,
            new_tree,
            cache: None,
            git_ctx: None,
            attrs_by_tree: HashMap::new(),
            cat_file: None,
            local_verified: HashMap::new(),
        }
    }

    /// Returns `true` when `old` and `new` represent the same logical file
    /// content at `path`, including when one side is a deferred
    /// `GitPromisorRef` and the other is its unedited hydrated `Blob` or
    /// `FileManifest`.
    ///
    /// Never triggers network fetches.
    pub fn entries_equivalent(
        &mut self,
        path: &[u8],
        old: &Entry,
        new: &Entry,
    ) -> Result<bool, CliError> {
        if old.kind != new.kind {
            return Ok(false);
        }
        if old.target == new.target {
            return Ok(true);
        }
        if !matches!(
            old.kind,
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink
        ) {
            return Ok(false);
        }

        let old_promisor = try_load_promisor_ref(self.store, &old.target)?;
        let new_promisor = try_load_promisor_ref(self.store, &new.target)?;
        self.entries_equivalent_with_promisors(
            path,
            old,
            old_promisor.as_ref(),
            new,
            new_promisor.as_ref(),
        )
    }

    /// Like [`Self::entries_equivalent`], but uses caller-supplied promisor
    /// classification results for `old` and `new` without probing `store`
    /// again.
    pub fn entries_equivalent_with_promisors(
        &mut self,
        path: &[u8],
        old: &Entry,
        old_promisor: Option<&GitPromisorRef>,
        new: &Entry,
        new_promisor: Option<&GitPromisorRef>,
    ) -> Result<bool, CliError> {
        if old.kind != new.kind {
            return Ok(false);
        }
        if old.target == new.target {
            return Ok(true);
        }
        if !matches!(
            old.kind,
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink
        ) {
            return Ok(false);
        }

        let (promisor_target, promisor_ref, hydrated_target, attr_tree_id) =
            match (old_promisor, new_promisor) {
                (Some(promisor), None) => {
                    (&old.target, promisor, &new.target, self.old_tree.clone())
                }
                (None, Some(promisor)) => {
                    (&new.target, promisor, &old.target, self.new_tree.clone())
                }
                _ => return Ok(false),
            };

        if !self.ensure_git_ctx()? {
            return Ok(false);
        }
        let hash_alg = self.repo.config().hash;
        let kind = old.kind;

        let path_attrs = if kind == EntryKind::Symlink {
            None
        } else {
            self.ensure_attrs_for_tree(&attr_tree_id)?;
            let attrs = self.attrs_by_tree.get(&attr_tree_id);
            match attrs {
                Some(attrs) => Some(attrs.for_path(path)?),
                None => None,
            }
        };

        let ctx_hash = {
            let Some((_, cfg)) = self.git_ctx.as_ref().and_then(Option::as_ref) else {
                return Ok(false);
            };
            smudge_context_hash(kind, path, path_attrs.as_ref(), cfg, hash_alg)
        };

        if let Some(ctx) = ctx_hash {
            if self.cache.is_none() {
                self.cache = Some(HydrationCache::load(self.repo));
            }
            if let Some(cached_id) = self
                .cache
                .as_ref()
                .and_then(|c| c.get(promisor_target, &ctx))
                && cached_id == hydrated_target
            {
                return Ok(true);
            }
            if let Some(memo) = self.local_verified.get(&(promisor_target.clone(), ctx)) {
                return Ok(memo.as_ref() == Some(hydrated_target));
            }
        }

        let computed = self.compute_local_hydrated_id(
            path,
            kind,
            promisor_ref,
            path_attrs.as_ref(),
            &attr_tree_id,
        )?;
        if let Some(ctx) = ctx_hash {
            self.local_verified
                .insert((promisor_target.clone(), ctx), computed.clone());
        }
        Ok(computed.as_ref() == Some(hydrated_target))
    }

    fn ensure_git_ctx(&mut self) -> Result<bool, CliError> {
        if self.git_ctx.is_none() {
            let loaded = match find_and_read_read_only(self.repo)? {
                FoundGitConfig::Ready(git, cfg) => Some((git, cfg)),
                FoundGitConfig::Unavailable(_) => None,
            };
            self.git_ctx = Some(loaded);
        }
        Ok(self.git_ctx.as_ref().is_some_and(Option::is_some))
    }

    fn ensure_attrs_for_tree(&mut self, tree_id: &Option<ObjectId>) -> Result<(), CliError> {
        if self.attrs_by_tree.contains_key(tree_id) {
            return Ok(());
        }
        let Some((_, cfg)) = self.git_ctx.as_ref().and_then(Option::as_ref) else {
            return Ok(());
        };
        let attrs = match tree_id {
            Some(tid) => {
                let mut loader = AttributesLoader::new(self.repo, cfg);
                loader.load_in(self.store, tid)?
            }
            None => {
                let overlay = EphemeralStore::new(self.store, self.repo.config().hash);
                let empty_tree = overlay.put(&Tree::empty().encode()?)?;
                let mut loader = AttributesLoader::new(self.repo, cfg);
                loader.load_in(&overlay, &empty_tree)?
            }
        };
        self.attrs_by_tree.insert(tree_id.clone(), attrs);
        Ok(())
    }

    /// Reads the promisor blob strictly from local Git storage (with
    /// `no_lazy_fetch` enabled, so no network fetch can ever occur), smudges
    /// it according to `.gitattributes` and `GitConfig`, and computes its
    /// Ordinality `ObjectId` without writing to the repository store.
    fn compute_local_hydrated_id(
        &mut self,
        path: &[u8],
        kind: EntryKind,
        promisor: &GitPromisorRef,
        path_attrs: Option<&super::super::attributes::PathAttrs>,
        attr_tree_id: &Option<ObjectId>,
    ) -> Result<Option<ObjectId>, CliError> {
        let Some((git, cfg)) = self.git_ctx.as_ref().and_then(Option::as_ref) else {
            return Ok(None);
        };
        if self.cat_file.is_none() {
            self.cat_file = Some(CatFile::start_without_replacements_guarded(git, cfg)?);
        }
        let Some(reader) = self.cat_file.as_mut() else {
            return Ok(None);
        };
        let Some(raw_blob) = reader.try_read_local(&promisor.id, GitObjectType::Blob)? else {
            return Ok(None);
        };

        let hash_alg = self.repo.config().hash;
        let overlay = EphemeralStore::new(self.store, hash_alg);
        let params = ChunkerParams::default();

        match kind {
            EntryKind::Symlink => {
                let encoded = Blob { content: raw_blob }.encode()?;
                Ok(Some(ObjectId::of_encoded(hash_alg, &encoded)))
            }
            EntryKind::File | EntryKind::Executable => {
                let Some(attrs_for_path) = path_attrs else {
                    let id = store_file(&overlay, hash_alg, &raw_blob, &params)?;
                    return Ok(Some(id));
                };
                let smudged_bytes = if convert::asks_git(attrs_for_path) {
                    let Some(attrs) = self.attrs_by_tree.get(attr_tree_id) else {
                        return Ok(None);
                    };
                    let mut scratch = AttributeScratch::new(self.repo, cfg);
                    let items = [(path, &promisor.id)];
                    let mut out =
                        convert::smudge_batch_with_attributes(git, &mut scratch, attrs, &items)?;
                    out.pop().unwrap_or_default()
                } else {
                    match convert::smudge(attrs_for_path, cfg, &raw_blob)? {
                        Smudged::Bytes(bytes) => bytes,
                        Smudged::AskGit => {
                            let Some(attrs) = self.attrs_by_tree.get(attr_tree_id) else {
                                return Ok(None);
                            };
                            let mut scratch = AttributeScratch::new(self.repo, cfg);
                            let items = [(path, &promisor.id)];
                            let mut out = convert::smudge_batch_with_attributes(
                                git,
                                &mut scratch,
                                attrs,
                                &items,
                            )?;
                            out.pop().unwrap_or_default()
                        }
                    }
                };
                let id = store_file(&overlay, hash_alg, &smudged_bytes, &params)?;
                Ok(Some(id))
            }
            EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => Ok(None),
        }
    }
}

/// Structurally diffs `old_root` and `new_root` via [`TreeCache::diff_trees_with`],
/// filtering out leaf pairs where one side is a deferred `GitPromisorRef` and
/// the other is its unedited hydrated `Blob` or `FileManifest`.
pub fn diff_trees_promisor_aware(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    old_root: &ObjectId,
    new_root: &ObjectId,
    empty_dirs: EmptyDirs,
) -> Result<BTreeMap<Vec<u8>, TreeDiffEntry>, CliError> {
    if old_root == new_root {
        return Ok(BTreeMap::new());
    }
    let raw_diff = cache.diff_trees_with(old_root, new_root, empty_dirs)?;
    if raw_diff.is_empty() {
        return Ok(raw_diff);
    }
    let mut equiv = PromisorEquivalence::new(
        repo,
        cache.store(),
        Some(old_root.clone()),
        Some(new_root.clone()),
    );
    let mut filtered = BTreeMap::new();
    for (path, entry) in raw_diff {
        if let (Some(old), Some(new)) = (&entry.old, &entry.new)
            && equiv.entries_equivalent(&path, old, new)?
        {
            continue;
        }
        filtered.insert(path, entry);
    }
    Ok(filtered)
}

/// Returns `true` when `old_root` and `new_root` are logically identical,
/// treating unedited hydrated leaves as equal to their corresponding
/// `GitPromisorRef` entries.
pub fn trees_promisor_equivalent(
    repo: &Repo,
    store: &dyn ObjectStore,
    old_root: &ObjectId,
    new_root: &ObjectId,
) -> Result<bool, CliError> {
    if old_root == new_root {
        return Ok(true);
    }
    let mut cache = TreeCache::new(store);
    let diff = diff_trees_promisor_aware(repo, &mut cache, old_root, new_root, EmptyDirs::Keep)?;
    Ok(diff.is_empty())
}
