//! Iterative Git-to-Ordinality tree conversion with parent subtree reuse and
//! deferred batched smudging.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::git::{ForeignEntry, GitId, GitLink, GitObjectType, GitPromisorRef};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

#[cfg(debug_assertions)]
use super::record_conversion_dir_enter;
use super::{
    foreign_warning, is_supported_git_mode, join, load, object, store, store_blob,
    validate_git_tree_budget, ParsedGitTreeCache, TreeBudgetCache,
};
use crate::git::attributes::{Attributes, AttributesLoader};
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::{self, AttributeScratch, FilterReusePolicy, Smudged};
use crate::git::objects::{CatFile, GitTreeEntry};

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum AttrReuse<'a> {
    /// Keep Git checkout semantics: reuse any entry whose raw Git `(mode, id)`
    /// matches the previous tree, regardless of attribute changes.
    #[cfg(debug_assertions)]
    Ignore,
    /// Gate directory and file reuse on attribute equivalence and filter reuse
    /// policy.
    Check {
        parent_attrs: Option<&'a Attributes>,
        changed_dirs: &'a HashSet<Vec<u8>>,
        filter_policy: Option<&'a FilterReusePolicy>,
    },
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct PendingSmudge {
    path: Vec<u8>,
    id: GitId,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum DeferredImportEntry {
    Ready(TreeEntry),
    PendingSmudge {
        name: Vec<u8>,
        kind: EntryKind,
        smudge_index: usize,
    },
    PendingDir {
        name: Vec<u8>,
        tree_index: usize,
    },
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct Conversion<'a> {
    #[doc(hidden)]
    pub repo: &'a Repo,
    #[doc(hidden)]
    pub store: &'a dyn ObjectStore,
    #[doc(hidden)]
    pub git: &'a Git,
    #[doc(hidden)]
    pub cfg: &'a GitConfig,
    #[doc(hidden)]
    pub attrs: &'a Attributes,
    #[doc(hidden)]
    pub attr_reuse: AttrReuse<'a>,
    #[doc(hidden)]
    pub reader: &'a mut CatFile,
    #[doc(hidden)]
    pub budget_cache: &'a mut TreeBudgetCache,
    #[doc(hidden)]
    pub tree_cache: &'a mut ParsedGitTreeCache,
    #[doc(hidden)]
    pub attrs_loader: Option<&'a mut AttributesLoader>,
    /// The first parent's foreign entries, carried into reused directories.
    #[doc(hidden)]
    pub inherited: &'a [ForeignEntry],
    #[doc(hidden)]
    pub scratch: &'a mut AttributeScratch,
    #[doc(hidden)]
    pub foreign: Vec<ForeignEntry>,
    #[doc(hidden)]
    pub warnings: Vec<String>,
    #[doc(hidden)]
    pub pending_smudge: Vec<PendingSmudge>,
    #[doc(hidden)]
    pub pending_trees: Vec<Vec<DeferredImportEntry>>,
}

impl Conversion<'_> {
    fn foreign(&mut self, path: Vec<u8>, mode: u64, id: GitId, commit: &GitId) {
        if let Some(warning) = foreign_warning(&path, commit) {
            self.warnings.push(warning);
        }
        self.foreign.push(ForeignEntry {
            path,
            mode: u32::try_from(mode).unwrap_or(u32::MAX),
            id,
        });
    }

    /// Keeps the first parent's foreign entries below the unchanged
    /// directory `dir`: equal Git tree IDs mean equal contents.
    fn carry_foreign(&mut self, dir: &[u8], commit: &GitId) {
        let prefix = join(dir, b"");
        let inherited = self.inherited;
        for entry in inherited
            .iter()
            .filter(|entry| entry.path.starts_with(&prefix))
        {
            self.foreign(
                entry.path.clone(),
                u64::from(entry.mode),
                entry.id.clone(),
                commit,
            );
        }
    }

    fn convert_leaf_deferred(
        &mut self,
        path: &[u8],
        entry: &GitTreeEntry,
    ) -> Result<DeferredImportEntry, CliError> {
        let partial_clone = self.cfg.is_partial_clone();
        match entry.mode {
            0o100644 | 0o100664 | 0o100755 => {
                let kind = if entry.mode == 0o100755 {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                let attrs_for_path = self.attrs.for_path(path)?;
                if convert::asks_git(&attrs_for_path) {
                    if partial_clone
                        && self.reader.check_in_process(&entry.id).is_none()
                        && self
                            .reader
                            .try_read_local(&entry.id, GitObjectType::Blob)?
                            .is_none()
                    {
                        let promisor = GitPromisorRef {
                            id: entry.id.clone(),
                            filter: self.cfg.partial_clone_filter.clone(),
                        };
                        return Ok(DeferredImportEntry::Ready(TreeEntry {
                            name: entry.name.clone(),
                            kind,
                            target: store(self.store, &promisor)?,
                        }));
                    }
                    let smudge_index = self.pending_smudge.len();
                    self.pending_smudge.push(PendingSmudge {
                        path: path.to_vec(),
                        id: entry.id.clone(),
                    });
                    return Ok(DeferredImportEntry::PendingSmudge {
                        name: entry.name.clone(),
                        kind,
                        smudge_index,
                    });
                }
                let blob = if partial_clone {
                    match self.reader.try_read_local(&entry.id, GitObjectType::Blob)? {
                        Some(blob) => blob,
                        None => {
                            let promisor = GitPromisorRef {
                                id: entry.id.clone(),
                                filter: self.cfg.partial_clone_filter.clone(),
                            };
                            return Ok(DeferredImportEntry::Ready(TreeEntry {
                                name: entry.name.clone(),
                                kind,
                                target: store(self.store, &promisor)?,
                            }));
                        }
                    }
                } else {
                    object(self.reader, &entry.id, GitObjectType::Blob)?
                };
                match convert::smudge(&attrs_for_path, self.cfg, &blob)? {
                    Smudged::Bytes(bytes) => {
                        let target = store_file(
                            self.store,
                            self.repo.config().hash,
                            &bytes,
                            &ChunkerParams::default(),
                        )?;
                        Ok(DeferredImportEntry::Ready(TreeEntry {
                            name: entry.name.clone(),
                            kind,
                            target,
                        }))
                    }
                    Smudged::AskGit => {
                        let smudge_index = self.pending_smudge.len();
                        self.pending_smudge.push(PendingSmudge {
                            path: path.to_vec(),
                            id: entry.id.clone(),
                        });
                        Ok(DeferredImportEntry::PendingSmudge {
                            name: entry.name.clone(),
                            kind,
                            smudge_index,
                        })
                    }
                }
            }
            0o120000 => {
                let blob = if partial_clone {
                    match self.reader.try_read_local(&entry.id, GitObjectType::Blob)? {
                        Some(blob) => blob,
                        None => {
                            let promisor = GitPromisorRef {
                                id: entry.id.clone(),
                                filter: self.cfg.partial_clone_filter.clone(),
                            };
                            return Ok(DeferredImportEntry::Ready(TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Symlink,
                                target: store(self.store, &promisor)?,
                            }));
                        }
                    }
                } else {
                    object(self.reader, &entry.id, GitObjectType::Blob)?
                };
                Ok(DeferredImportEntry::Ready(TreeEntry {
                    name: entry.name.clone(),
                    kind: EntryKind::Symlink,
                    target: store_blob(self.store, &blob)?,
                }))
            }
            0o160000 => {
                let link = GitLink {
                    id: entry.id.clone(),
                };
                Ok(DeferredImportEntry::Ready(TreeEntry {
                    name: entry.name.clone(),
                    kind: EntryKind::Submodule,
                    target: store(self.store, &link)?,
                }))
            }
            _ => Err(CliError::GitData("unsupported mode in Git tree")),
        }
    }

    fn finish_pending_trees(&mut self) -> Result<ObjectId, CliError> {
        let items: Vec<(&[u8], &GitId)> = self
            .pending_smudge
            .iter()
            .map(|item| (item.path.as_slice(), &item.id))
            .collect();
        let smudged_bytes =
            convert::smudge_batch_with_attributes(self.git, self.scratch, self.attrs, &items)?;
        let hash_alg = self.repo.config().hash;
        let params = ChunkerParams::default();
        let mut smudged_ids = Vec::with_capacity(smudged_bytes.len());
        for bytes in &smudged_bytes {
            smudged_ids.push(store_file(self.store, hash_alg, bytes, &params)?);
        }
        self.pending_smudge.clear();
        let pending_trees = std::mem::take(&mut self.pending_trees);
        let mut resolved_trees: Vec<ObjectId> = Vec::with_capacity(pending_trees.len());
        for deferred_entries in pending_trees {
            let mut entries = Vec::with_capacity(deferred_entries.len());
            for entry in deferred_entries {
                match entry {
                    DeferredImportEntry::Ready(entry) => entries.push(entry),
                    DeferredImportEntry::PendingSmudge {
                        name,
                        kind,
                        smudge_index,
                    } => {
                        let target = smudged_ids
                            .get(smudge_index)
                            .ok_or(CliError::GitData("missing smudged blob ID"))?
                            .clone();
                        entries.push(TreeEntry { name, kind, target });
                    }
                    DeferredImportEntry::PendingDir { name, tree_index } => {
                        let target = resolved_trees
                            .get(tree_index)
                            .ok_or(CliError::GitData("missing resolved child tree ID"))?
                            .clone();
                        entries.push(TreeEntry {
                            name,
                            kind: EntryKind::Directory,
                            target,
                        });
                    }
                }
            }
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(entries)?;
            let target = store(self.store, &tree)?;
            if let Some(loader) = self.attrs_loader.as_deref_mut() {
                loader.record_converted_tree(&target, &tree);
            }
            resolved_trees.push(target);
        }
        resolved_trees
            .pop()
            .ok_or(CliError::GitData("missing root resolved tree ID"))
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_directory(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        tree_id: &GitId,
        prefix: Vec<u8>,
        depth: usize,
        parent_git: Option<&GitId>,
        parent_ord: Option<&ObjectId>,
        ancestor_attr_changed: bool,
        budget_validated: bool,
        budget_charged: bool,
    ) -> Result<ConvertFrame, CliError> {
        #[cfg(debug_assertions)]
        record_conversion_dir_enter();
        let entries = self
            .tree_cache
            .get_or_parse(self.reader, self.cfg.object_format, tree_id)?;
        if budget_charged {
            budget.check_depth(depth)?;
        } else {
            budget.enter_raw(
                depth,
                prefix.len(),
                entries.iter().map(|entry| entry.name.len()),
            )?;
        }
        let parent_git_entries = parent_git
            .map(|id| {
                self.tree_cache
                    .get_or_parse(self.reader, self.cfg.object_format, id)
            })
            .transpose()?
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| (entry.name.clone(), (entry.mode, entry.id.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let parent_ord_tree = parent_ord
            .map(|id| load::<Tree>(self.store, id))
            .transpose()?
            .unwrap_or_default();
        Ok(ConvertFrame {
            parent_name,
            prefix,
            depth,
            ancestor_attr_changed,
            budget_validated,
            budget_charged,
            entries,
            entry_index: 0,
            parent_git_entries,
            parent_ord_tree,
            converted: Vec::new(),
            has_pending: false,
        })
    }

    #[doc(hidden)]
    pub fn directory(
        &mut self,
        tree_id: &GitId,
        prefix: &[u8],
        parent_git: Option<&GitId>,
        parent_ord: Option<&ObjectId>,
        commit: &GitId,
    ) -> Result<ObjectId, CliError> {
        let root_validated = parent_git.is_none() || parent_ord.is_none();
        if root_validated {
            validate_git_tree_budget(
                self.reader,
                self.cfg.object_format,
                tree_id,
                prefix,
                true,
                self.budget_cache,
                self.tree_cache,
            )?;
        }
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root_attr_changed = match self.attr_reuse {
            #[cfg(debug_assertions)]
            AttrReuse::Ignore => false,
            AttrReuse::Check { changed_dirs, .. } => changed_dirs.contains(prefix),
        };
        let root = self.enter_directory(
            &mut budget,
            None,
            tree_id,
            prefix.to_vec(),
            initial_depth,
            parent_git,
            parent_ord,
            root_attr_changed,
            root_validated,
            false,
        )?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty Git tree conversion stack"));
                };
                while let Some(entry) = frame.entries.get(frame.entry_index) {
                    frame.entry_index = frame.entry_index.saturating_add(1);
                    let path = join(&frame.prefix, &entry.name);
                    let valid = check_entry_name(&entry.name).is_ok();
                    let supported = is_supported_git_mode(entry.mode);
                    if !valid || !supported {
                        self.foreign(path, entry.mode, entry.id.clone(), commit);
                        continue;
                    }
                    let parent_entry = frame.parent_git_entries.get(&entry.name);
                    let parent_ord_entry = frame.parent_ord_tree.get(&entry.name);
                    if parent_entry.is_some_and(|(mode, id)| *mode == entry.mode && *id == entry.id)
                        && let Some(parent_ord_entry) = parent_ord_entry
                    {
                        let can_reuse = match self.attr_reuse {
                            #[cfg(debug_assertions)]
                            AttrReuse::Ignore => true,
                            AttrReuse::Check {
                                parent_attrs,
                                filter_policy,
                                ..
                            } => {
                                let external_ok = filter_policy
                                    .is_none_or(FilterReusePolicy::external_attrs_match);
                                if !external_ok {
                                    false
                                } else if entry.mode == 0o040000 {
                                    !frame.ancestor_attr_changed && match filter_policy {
                                        Some(policy) => {
                                            !self.attrs.has_non_reusable_delegated_rules_in_subtree(
                                                &path, policy,
                                            ) && parent_attrs.is_none_or(|parent| {
                                                !parent.has_non_reusable_delegated_rules_in_subtree(
                                                    &path, policy,
                                                )
                                            })
                                        }
                                        None => !self.attrs.has_delegated_rules_in_subtree(&path),
                                    }
                                } else if matches!(entry.mode, 0o100644 | 0o100664 | 0o100755) {
                                    let dir_reusable = match filter_policy {
                                        Some(policy) => {
                                            !self.attrs.has_non_reusable_delegated_rules_for_dir(
                                                &frame.prefix,
                                                policy,
                                            ) && parent_attrs.is_none_or(|parent| {
                                                !parent.has_non_reusable_delegated_rules_for_dir(
                                                    &frame.prefix,
                                                    policy,
                                                )
                                            })
                                        }
                                        None => {
                                            !self.attrs.has_delegated_rules_for_dir(&frame.prefix)
                                        }
                                    };
                                    if !frame.ancestor_attr_changed && dir_reusable {
                                        true
                                    } else {
                                        let path_attrs = self.attrs.for_path(&path)?;
                                        let filter_reusable = match filter_policy {
                                            Some(policy) => policy.is_path_reusable(&path_attrs),
                                            None => !convert::asks_git(&path_attrs),
                                        };
                                        if !filter_reusable {
                                            false
                                        } else if let Some(parent_attrs) = parent_attrs {
                                            parent_attrs.for_path(&path)? == path_attrs
                                        } else {
                                            false
                                        }
                                    }
                                } else {
                                    true
                                }
                            }
                        };
                        if can_reuse {
                            if entry.mode == 0o040000 {
                                if !frame.budget_charged
                                    && let Some(&stats) =
                                        self.budget_cache.get(&(entry.id.clone(), true))
                                {
                                    budget.charge_stats(
                                        stats,
                                        frame.depth.saturating_add(1),
                                        path.len(),
                                    )?;
                                }
                                self.carry_foreign(&path, commit);
                            }
                            frame
                                .converted
                                .push(DeferredImportEntry::Ready(parent_ord_entry.clone()));
                            continue;
                        }
                    }
                    if entry.mode == 0o040000 {
                        let child_parent_git = parent_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        let child_parent_ord = parent_ord_entry
                            .filter(|entry| entry.kind == EntryKind::Directory)
                            .map(|entry| entry.target.clone());
                        let child_attr_changed = match self.attr_reuse {
                            #[cfg(debug_assertions)]
                            AttrReuse::Ignore => false,
                            AttrReuse::Check { changed_dirs, .. } => {
                                frame.ancestor_attr_changed || changed_dirs.contains(&path)
                            }
                        };
                        next_child = Some((
                            entry.name.clone(),
                            entry.id.clone(),
                            path,
                            frame.depth.saturating_add(1),
                            child_parent_git,
                            child_parent_ord,
                            child_attr_changed,
                            frame.budget_validated,
                            frame.budget_charged,
                        ));
                        break;
                    }
                    let converted_entry = self.convert_leaf_deferred(&path, entry)?;
                    if matches!(converted_entry, DeferredImportEntry::PendingSmudge { .. }) {
                        frame.has_pending = true;
                    }
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((
                name,
                id,
                path,
                depth,
                child_parent_git,
                child_parent_ord,
                child_attr_changed,
                parent_budget_validated,
                parent_budget_charged,
            )) = next_child
            {
                let child_unparented = child_parent_git.is_none() || child_parent_ord.is_none();
                let child_budget_validated = parent_budget_validated || child_unparented;
                let mut child_budget_charged = parent_budget_charged;
                if !parent_budget_validated && child_unparented {
                    validate_git_tree_budget(
                        self.reader,
                        self.cfg.object_format,
                        &id,
                        &path,
                        true,
                        self.budget_cache,
                        self.tree_cache,
                    )?;
                    if !child_budget_charged
                        && let Some(&stats) = self.budget_cache.get(&(id.clone(), true))
                    {
                        budget.charge_stats(stats, depth, path.len())?;
                        child_budget_charged = true;
                    }
                }
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &id,
                    path,
                    depth,
                    child_parent_git.as_ref(),
                    child_parent_ord.as_ref(),
                    child_attr_changed,
                    child_budget_validated,
                    child_budget_charged,
                )?;
                stack.push(child);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Err(CliError::GitData("empty Git tree conversion stack"));
            };
            if frame.has_pending {
                let tree_index = self.pending_trees.len();
                self.pending_trees.push(frame.converted);
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.has_pending = true;
                    parent
                        .converted
                        .push(DeferredImportEntry::PendingDir { name, tree_index });
                } else {
                    return self.finish_pending_trees();
                }
            } else {
                let mut entries: Vec<TreeEntry> = frame
                    .converted
                    .into_iter()
                    .map(|entry| match entry {
                        DeferredImportEntry::Ready(entry) => Ok(entry),
                        DeferredImportEntry::PendingSmudge { .. }
                        | DeferredImportEntry::PendingDir { .. } => Err(CliError::GitData(
                            "unexpected pending entry in ready import tree",
                        )),
                    })
                    .collect::<Result<_, _>>()?;
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                let tree = Tree::new(entries)?;
                let target = store(self.store, &tree)?;
                if let Some(loader) = self.attrs_loader.as_deref_mut() {
                    loader.record_converted_tree(&target, &tree);
                }
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.converted.push(DeferredImportEntry::Ready(TreeEntry {
                        name,
                        kind: EntryKind::Directory,
                        target,
                    }));
                } else {
                    return Ok(target);
                }
            }
        }
    }
}

struct ConvertFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    ancestor_attr_changed: bool,
    budget_validated: bool,
    budget_charged: bool,
    entries: Rc<[GitTreeEntry]>,
    entry_index: usize,
    parent_git_entries: HashMap<Vec<u8>, (u64, GitId)>,
    parent_ord_tree: Tree,
    converted: Vec<DeferredImportEntry>,
    has_pending: bool,
}
