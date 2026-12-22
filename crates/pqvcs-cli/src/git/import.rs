//! Importing Git commits and managed refs before the working-copy snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    check_entry_name, fold, Change, ChangeId, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::Attributes;
use super::binary::Git;
use super::config::{self, GitConfig, RefStorage};
use super::convert::{self, AttributeScratch, Smudged};
use super::drift::{
    base_for_parked_branch, base_for_ref, branch_for_ref, parked_message, ref_for_branch,
    ref_for_tag, tag_for_ref, Parked, ParkedNumbering,
};
use super::mapping::Mapping;
use super::objects::{parse_tree, CatFile};
use super::refs::{self, GitState};
use super::{MAX_GIT_CONFIG_BYTES, MAX_SHALLOW_FILE_BYTES};
use crate::display::escape;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{validate_ord_tree_budget, TreeBudget, TreeStats};
use crate::CliError;

const IMPORT_LIMIT: usize = 10_000;
const IMPORT_LIMIT_ENV: &str = "ORD_TEST_IMPORT_LIMIT";

fn print_warning(message: &str) {
    eprintln!("ord: warning: {message}");
}

enum FastFilesRead {
    State(GitState),
    Fallback {
        git_dir: std::path::PathBuf,
        format: ObjectFormat,
    },
    Skipped,
}

fn fast_files_state_with_mapping(
    repo: &Repo,
    format: pqvcs_kernel::git::ObjectFormat,
    mapping: Option<&Mapping>,
) -> FastFilesRead {
    let git_dir = repo.root().join(".git");
    if !git_dir.is_dir() {
        return FastFilesRead::Skipped;
    }
    let Ok(BoundedFile::Bytes(config)) =
        read_bounded(&git_dir.join("config"), MAX_GIT_CONFIG_BYTES)
    else {
        return FastFilesRead::Skipped;
    };
    let lower = config.to_ascii_lowercase();
    if lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable")
    {
        return FastFilesRead::Skipped;
    }
    match refs::read_files_state_fast(&git_dir, format, mapping) {
        Ok(Some(state)) => FastFilesRead::State(state),
        Ok(None) => FastFilesRead::Fallback { git_dir, format },
        Err(_) => FastFilesRead::Skipped,
    }
}

#[cfg(test)]
fn fast_files_state(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Option<GitState> {
    match fast_files_state_with_mapping(repo, format, None) {
        FastFilesRead::State(state) => Some(state),
        FastFilesRead::Fallback { .. } | FastFilesRead::Skipped => None,
    }
}

fn same_git_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(ca, cb)| ca == cb)
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store<T: Canonical>(repo: &Repo, object: &T) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn sync_refs(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn same_state(state: &GitState, sync: &GitSyncRecord) -> bool {
    state.head == sync.head
        && state.refs.len() == sync.refs().len()
        && state
            .refs
            .iter()
            .zip(sync.refs())
            .all(|((name, id), (sync_name, sync_id))| name == sync_name && id == sync_id)
}

fn import_limit() -> usize {
    crate::env::var(IMPORT_LIMIT_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(IMPORT_LIMIT)
}

fn read_commit(reader: &mut CatFile, id: &GitId) -> Result<Vec<u8>, CliError> {
    match reader.read(id)? {
        Some((GitObjectType::Commit, body)) => {
            if git_object_id(id.format(), GitObjectType::Commit, &body) == *id {
                Ok(body)
            } else {
                Err(CliError::GitData(
                    "Git commit body does not hash to its object ID",
                ))
            }
        }
        Some(_) => Err(CliError::GitData("Git ref does not name a commit")),
        None => Err(CliError::GitData("Git commit is missing")),
    }
}

/// The tree of a commit only when the commit and every tree below it are
/// still present. Missing objects return `None`; malformed objects and type
/// mismatches remain import errors.
fn available_commit_tree(reader: &mut CatFile, commit: &GitId) -> Result<Option<GitId>, CliError> {
    fn trees_present(
        reader: &mut CatFile,
        format: ObjectFormat,
        tree: &GitId,
    ) -> Result<bool, CliError> {
        let mut budget = TreeBudget::default();
        let mut visited = HashSet::new();
        let mut work = vec![(0_usize, 0_usize, tree.clone())];
        while let Some((depth, prefix_len, id)) = work.pop() {
            budget.check_depth(depth)?;
            if !visited.insert(id.clone()) {
                continue;
            }
            let Some((kind, body)) = reader.read(&id)? else {
                return Ok(false);
            };
            if kind != GitObjectType::Tree {
                return Err(CliError::GitData(
                    "unexpected Git object type during import",
                ));
            }
            let entries = parse_tree(format, &body)?;
            budget.enter_raw(
                depth,
                prefix_len,
                entries.iter().map(|entry| entry.name.len()),
            )?;
            let child_depth = depth.saturating_add(1);
            let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
            for entry in entries.into_iter().rev() {
                if entry.mode == 0o040000 {
                    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                    work.push((child_depth, child_prefix_len, entry.id));
                }
            }
        }
        Ok(true)
    }

    let Some((kind, body)) = reader.read(commit)? else {
        return Ok(None);
    };
    if kind != GitObjectType::Commit {
        return Err(CliError::GitData("Git ref does not name a commit"));
    }
    if git_object_id(commit.format(), GitObjectType::Commit, &body) != *commit {
        return Err(CliError::GitData(
            "Git commit body does not hash to its object ID",
        ));
    }
    let tree = parse_commit_body(commit.format(), &body)
        .map_err(KernelError::from)?
        .tree;
    if !trees_present(reader, commit.format(), &tree)? {
        return Ok(None);
    }
    Ok(Some(tree))
}

/// The commits Git's shallow file declares as history boundaries: Git treats
/// them as roots although their bodies still name the omitted parents.
fn shallow_commits(git: &Git, format: ObjectFormat) -> Result<HashSet<GitId>, CliError> {
    let path = git.git_dir().join("shallow");
    let text = match read_bounded(&path, MAX_SHALLOW_FILE_BYTES) {
        Ok(BoundedFile::Bytes(text)) => text,
        Ok(BoundedFile::NotFound) => return Ok(HashSet::new()),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git shallow file is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git shallow file exceeds size limit"));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    };
    text.split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let bytes =
                hex::decode(line).map_err(|_| CliError::GitData("malformed Git shallow file"))?;
            GitId::new(format, &bytes).map_err(|_| CliError::GitData("malformed Git shallow file"))
        })
        .collect()
}

/// The parents import follows: none for a declared shallow commit.
fn effective_parents<'a>(
    id: &GitId,
    parents: &'a [GitId],
    shallow: &HashSet<GitId>,
) -> &'a [GitId] {
    if shallow.contains(id) {
        &[]
    } else {
        parents
    }
}

fn reachable_from_sync(
    reader: &mut CatFile,
    mapping: &Mapping,
    shallow: &HashSet<GitId>,
    sync: Option<&GitSyncRecord>,
) -> Result<HashSet<GitId>, CliError> {
    let mut reachable = HashSet::new();
    let Some(sync) = sync else {
        return Ok(reachable);
    };
    let refs = sync_refs(sync);
    let mut work: Vec<GitId> = head_commit(&sync.head, &refs).into_iter().collect();
    work.extend(sync.refs().iter().map(|(_, id)| id.clone()));
    while let Some(id) = work.pop() {
        if mapping.revision_for_git(&id).is_some() || !reachable.insert(id.clone()) {
            continue;
        }
        let body = match reader.read(&id)? {
            Some((GitObjectType::Commit, body)) => body,
            Some(_) | None => continue,
        };
        let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
        work.extend_from_slice(effective_parents(&id, &parsed.parents, shallow));
    }
    Ok(reachable)
}

enum Visit {
    Enter(GitId),
    Finish(GitId),
}

struct Walk {
    order: Vec<GitId>,
    bodies: HashMap<GitId, Vec<u8>>,
}

/// Walks parents-first from `roots`. Every root is required: it is visited
/// even when reached first as another root's ancestor, and it never counts
/// against the limit, which only bounds the optional unmapped ancestors.
fn walk_commits(
    reader: &mut CatFile,
    mapping: &Mapping,
    sync_reachable: &HashSet<GitId>,
    shallow: &HashSet<GitId>,
    roots: &[GitId],
    tips_only: bool,
) -> Result<Walk, CliError> {
    let required: HashSet<&GitId> = roots.iter().collect();
    let optional_limit = import_limit().saturating_sub(required.len());
    let mut optional = 0_usize;
    let mut order = Vec::new();
    let mut bodies = HashMap::new();
    let mut active = HashSet::new();
    let mut done = HashSet::new();
    let mut boundary = HashSet::new();
    let mut work: Vec<Visit> = roots
        .iter()
        .rev()
        .map(|id| Visit::Enter(id.clone()))
        .collect();
    while let Some(visit) = work.pop() {
        match visit {
            Visit::Enter(id) => {
                let root = required.contains(&id);
                if mapping.revision_for_git(&id).is_some()
                    || (!root && sync_reachable.contains(&id))
                    || done.contains(&id)
                    || active.contains(&id)
                    || boundary.contains(&id)
                {
                    continue;
                }
                if !root {
                    if tips_only || optional >= optional_limit {
                        boundary.insert(id);
                        continue;
                    }
                    optional = optional.saturating_add(1);
                }
                let body = read_commit(reader, &id)?;
                let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
                let parents = effective_parents(&id, &parsed.parents, shallow).to_vec();
                active.insert(id.clone());
                bodies.insert(id.clone(), body);
                work.push(Visit::Finish(id));
                for parent in parents.iter().rev() {
                    work.push(Visit::Enter(parent.clone()));
                }
            }
            Visit::Finish(id) => {
                active.remove(&id);
                if done.insert(id.clone()) {
                    order.push(id);
                }
            }
        }
    }
    Ok(Walk { order, bodies })
}

fn object(reader: &mut CatFile, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
    match reader.read(id)? {
        Some((kind, body)) if kind == expected => Ok(body),
        Some(_) => Err(CliError::GitData(
            "unexpected Git object type during import",
        )),
        None => Err(CliError::GitData("Git object is missing during import")),
    }
}

fn sor_alias(name: &[u8]) -> bool {
    let end = name
        .iter()
        .rposition(|&b| b != b' ' && b != b'.')
        .map_or(0, |p| p.saturating_add(1));
    let trimmed = name.get(..end).unwrap_or_default();
    let folded = match std::str::from_utf8(trimmed) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => trimmed.to_ascii_uppercase(),
    };
    folded == b".SOR"
        || folded
            .strip_prefix(b"SOR~")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
}

fn sor_alias_in_path(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(sor_alias)
}

fn foreign_warning(path: &[u8], commit: &GitId) -> Option<String> {
    sor_alias_in_path(path).then(|| {
        format!(
            "imported commit {} leaves Git path {} inside .sor as a foreign entry",
            hex::encode(commit.bytes()),
            escape(path)
        )
    })
}

type TreeBudgetCache = HashMap<(GitId, bool), TreeStats>;

#[cfg(test)]
std::thread_local! {
    static TREE_BUDGET_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_tree_budget_read() {
    TREE_BUDGET_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_tree_budget_reads() -> usize {
    TREE_BUDGET_READS.with(|count| count.replace(0))
}

fn validate_git_tree_budget(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    prefix: &[u8],
    skip_invalid_names: bool,
    cache: &mut TreeBudgetCache,
) -> Result<(), CliError> {
    struct Frame {
        id: GitId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, GitId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    if let Some(&stats) = cache.get(&(tree_id.clone(), skip_invalid_names)) {
        stats.check_at(initial_depth, prefix.len())?;
        return Ok(());
    }
    let budget = TreeBudget::default();
    let enter = |reader: &mut CatFile,
                 id: GitId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        #[cfg(test)]
        record_tree_budget_read();
        let body = object(reader, &id, GitObjectType::Tree)?;
        let entries = parse_tree(format, &body)?;
        let mut stats = TreeStats::default();
        let mut pending_dirs = Vec::new();
        for entry in entries {
            let valid = !skip_invalid_names || check_entry_name(&entry.name).is_ok();
            if entry.mode == 0o040000 && valid {
                pending_dirs.push((entry.name.len(), entry.id));
            } else {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
        pending_dirs.reverse();
        Ok(Frame {
            id,
            parent_name_len,
            depth,
            stats,
            pending_dirs,
        })
    };

    let mut stack = vec![enter(reader, tree_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = cache.get(&(child_id.clone(), skip_invalid_names)) {
                    child_stats.check_at(child_depth, 0)?;
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(reader, child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        if let Some(parent) = stack.last_mut() {
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            return Ok(());
        }
    }
}

enum AttrReuse<'a> {
    /// Keep Git checkout semantics: reuse any entry whose raw Git `(mode, id)`
    /// matches the previous tree, regardless of attribute changes.
    Ignore,
    /// Gate directory and file reuse on attribute equivalence and absence of
    /// delegated conversion rules.
    Check {
        parent_attrs: Option<&'a Attributes>,
        changed_dirs: &'a HashSet<Vec<u8>>,
    },
}

struct Conversion<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    attr_reuse: AttrReuse<'a>,
    reader: &'a mut CatFile,
    budget_cache: &'a mut TreeBudgetCache,
    /// The first parent's foreign entries, carried into reused directories.
    inherited: &'a [ForeignEntry],
    scratch: AttributeScratch,
    foreign: Vec<ForeignEntry>,
    warnings: Vec<String>,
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

    fn convert_file(
        &mut self,
        path: &[u8],
        entry: &super::objects::GitTreeEntry,
    ) -> Result<ObjectId, CliError> {
        let blob = object(self.reader, &entry.id, GitObjectType::Blob)?;
        let attrs = self.attrs.for_path(path)?;
        let bytes = match convert::smudge(&attrs, self.cfg, &blob)? {
            Smudged::Bytes(bytes) => bytes,
            Smudged::AskGit => convert::smudge_with_attributes(
                self.git,
                &mut self.scratch,
                self.attrs,
                path,
                &entry.id,
            )?,
        };
        Ok(store_file(
            self.repo.store(),
            self.repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?)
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
        parent_sor: Option<&ObjectId>,
        ancestor_attr_changed: bool,
    ) -> Result<ConvertFrame, CliError> {
        let body = object(self.reader, tree_id, GitObjectType::Tree)?;
        let entries = parse_tree(self.cfg.object_format, &body)?;
        budget.enter_raw(
            depth,
            prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let parent_git_body = parent_git
            .map(|id| object(self.reader, id, GitObjectType::Tree))
            .transpose()?;
        let parent_git_entries = parent_git_body
            .as_deref()
            .map(|body| parse_tree(self.cfg.object_format, body))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|entry| (entry.name, (entry.mode, entry.id)))
            .collect();
        let parent_sor_tree = parent_sor
            .map(|id| load::<Tree>(self.repo, id))
            .transpose()?
            .unwrap_or_default();
        Ok(ConvertFrame {
            parent_name,
            prefix,
            depth,
            ancestor_attr_changed,
            entries: entries.into_iter(),
            parent_git_entries,
            parent_sor_tree,
            converted: Vec::new(),
        })
    }

    fn directory(
        &mut self,
        tree_id: &GitId,
        prefix: &[u8],
        parent_git: Option<&GitId>,
        parent_sor: Option<&ObjectId>,
        commit: &GitId,
    ) -> Result<ObjectId, CliError> {
        validate_git_tree_budget(
            self.reader,
            self.cfg.object_format,
            tree_id,
            prefix,
            true,
            self.budget_cache,
        )?;
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root_attr_changed = match self.attr_reuse {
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
            parent_sor,
            root_attr_changed,
        )?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty Git tree conversion stack"));
                };
                for entry in frame.entries.by_ref() {
                    let path = join(&frame.prefix, &entry.name);
                    let valid = check_entry_name(&entry.name).is_ok();
                    let supported = matches!(
                        entry.mode,
                        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
                    );
                    if !valid || !supported {
                        self.foreign(path, entry.mode, entry.id, commit);
                        continue;
                    }
                    let parent_entry = frame.parent_git_entries.get(&entry.name);
                    let parent_sor_entry = frame.parent_sor_tree.get(&entry.name);
                    if parent_entry.is_some_and(|(mode, id)| *mode == entry.mode && *id == entry.id)
                    {
                        if let Some(parent_sor_entry) = parent_sor_entry {
                            let can_reuse = match self.attr_reuse {
                                AttrReuse::Ignore => true,
                                AttrReuse::Check { parent_attrs, .. } => {
                                    if entry.mode == 0o040000 {
                                        !frame.ancestor_attr_changed
                                            && !self.attrs.has_delegated_rules()
                                    } else if matches!(entry.mode, 0o100644 | 0o100664 | 0o100755) {
                                        if !frame.ancestor_attr_changed
                                            && !self.attrs.has_delegated_rules()
                                        {
                                            true
                                        } else {
                                            let path_attrs = self.attrs.for_path(&path)?;
                                            if path_attrs.filter
                                                || path_attrs.ident
                                                || path_attrs.encoding
                                            {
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
                                    self.carry_foreign(&path, commit);
                                }
                                frame.converted.push(parent_sor_entry.clone());
                                continue;
                            }
                        }
                    }
                    if entry.mode == 0o040000 {
                        let child_parent_git = parent_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        let child_parent_sor = parent_sor_entry
                            .filter(|entry| entry.kind == EntryKind::Directory)
                            .map(|entry| entry.target.clone());
                        let child_attr_changed = match self.attr_reuse {
                            AttrReuse::Ignore => false,
                            AttrReuse::Check { changed_dirs, .. } => {
                                frame.ancestor_attr_changed || changed_dirs.contains(&path)
                            }
                        };
                        next_child = Some((
                            entry.name,
                            entry.id,
                            path,
                            frame.depth.saturating_add(1),
                            child_parent_git,
                            child_parent_sor,
                            child_attr_changed,
                        ));
                        break;
                    }
                    let converted_entry = match entry.mode {
                        0o100644 | 0o100664 | 0o100755 => {
                            let kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            TreeEntry {
                                name: entry.name.clone(),
                                kind,
                                target: self.convert_file(&path, &entry)?,
                            }
                        }
                        0o120000 => {
                            let blob = object(self.reader, &entry.id, GitObjectType::Blob)?;
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Symlink,
                                target: store_blob(self.repo.store(), &blob)?,
                            }
                        }
                        0o160000 => {
                            let link = GitLink {
                                id: entry.id.clone(),
                            };
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Submodule,
                                target: store(self.repo, &link)?,
                            }
                        }
                        _ => return Err(CliError::GitData("unsupported mode in Git tree")),
                    };
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((
                name,
                id,
                path,
                depth,
                child_parent_git,
                child_parent_sor,
                child_attr_changed,
            )) = next_child
            {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &id,
                    path,
                    depth,
                    child_parent_git.as_ref(),
                    child_parent_sor.as_ref(),
                    child_attr_changed,
                )?;
                stack.push(child);
                continue;
            }
            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty Git tree conversion stack"));
            };
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            let target = store(self.repo, &tree)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing directory entry name"))?;
                parent.converted.push(TreeEntry {
                    name,
                    kind: EntryKind::Directory,
                    target,
                });
            } else {
                return Ok(target);
            }
        }
    }
}

struct ConvertFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    ancestor_attr_changed: bool,
    entries: std::vec::IntoIter<super::objects::GitTreeEntry>,
    parent_git_entries: HashMap<Vec<u8>, (u64, GitId)>,
    parent_sor_tree: Tree,
    converted: Vec<TreeEntry>,
}

#[derive(Default)]
struct GitTreeShape {
    leaves: BTreeMap<Vec<u8>, (u64, GitId)>,
    /// Directories whose representable Git entries are all foreign or absent.
    /// Conversion still puts such a directory in the ord Tree, so the checkout
    /// overlay has to carry it even though no leaf path names it.
    empty_dirs: BTreeSet<Vec<u8>>,
}

fn flatten_git_tree(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree: &GitId,
    prefix: &[u8],
    representable_path: bool,
    budget_cache: &mut TreeBudgetCache,
    out: &mut GitTreeShape,
) -> Result<(), CliError> {
    validate_git_tree_budget(reader, format, tree, prefix, false, budget_cache)?;
    let mut budget = TreeBudget::default();
    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let mut work = vec![(
        tree.clone(),
        prefix.to_vec(),
        initial_depth,
        representable_path,
    )];
    while let Some((tree_id, dir_prefix, depth, is_representable_path)) = work.pop() {
        let body = object(reader, &tree_id, GitObjectType::Tree)?;
        let entries = parse_tree(format, &body)?;
        budget.enter_raw(
            depth,
            dir_prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let mut representable = false;
        let mut subdirs = Vec::new();
        for entry in entries {
            let path = join(&dir_prefix, &entry.name);
            let name_valid = check_entry_name(&entry.name).is_ok();
            let supported = matches!(
                entry.mode,
                0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
            );
            if name_valid && supported {
                representable = true;
            }
            if entry.mode == 0o040000 {
                subdirs.push((
                    entry.id,
                    path,
                    depth.saturating_add(1),
                    is_representable_path && name_valid,
                ));
            } else {
                out.leaves.insert(path, (entry.mode, entry.id));
            }
        }
        if !representable && is_representable_path && !dir_prefix.is_empty() {
            out.empty_dirs.insert(dir_prefix);
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

/// The entries a checkout overlay can hold flat: leaves plus empty-directory
/// markers. Non-empty directories are implied by the paths below them.
fn checkout_entries(repo: &Repo, tree: &ObjectId) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root: Tree = load(repo, tree)?;
    let mut out = BTreeMap::new();
    crate::wc::tree::flatten(
        repo.store(),
        &root,
        &mut out,
        None,
        crate::wc::tree::EmptyDirs::Keep,
    )?;
    Ok(out)
}

/// Whether `path` or a structural neighbor already has an entry in `entries`.
fn entry_blocks_path(entries: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
    if entries.contains_key(path) {
        return true;
    }
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    if entries
        .range(prefix.clone()..)
        .next()
        .is_some_and(|(candidate, _)| candidate.starts_with(&prefix))
    {
        return true;
    }
    path.iter().enumerate().any(|(index, byte)| {
        *byte == b'/'
            && path
                .get(..index)
                .is_some_and(|ancestor| entries.contains_key(ancestor))
    })
}

fn conflicts_with_target(path: &[u8], target_paths: &BTreeSet<Vec<u8>>) -> bool {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    if target_paths
        .range(prefix.clone()..)
        .next()
        .is_some_and(|candidate| candidate.starts_with(&prefix))
    {
        return true;
    }
    path.iter().enumerate().any(|(index, byte)| {
        *byte == b'/'
            && path
                .get(..index)
                .is_some_and(|ancestor| target_paths.contains(ancestor))
    })
}

struct CheckoutMove<'a> {
    old_commit: Option<&'a GitId>,
    new_commit: &'a GitId,
    old_working_tree: &'a ObjectId,
    fallback_tree: &'a ObjectId,
}

/// Builds the exact tree a Git checkout from `old_commit` to `new_commit`
/// leaves behind. Passing the old Git tree and working-copy tree to the
/// converter makes entries Git did not touch reuse the bytes they already had;
/// only entries whose raw Git object or mode changed are converted afresh.
/// Reusing either the whole target Revision or a whole fresh-checkout
/// conversion is wrong when conversion changes bytes at the Git boundary,
/// because checkout rewrites only changed entries.
#[allow(clippy::too_many_arguments)]
fn checkout_tree_for_move(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    checkout: CheckoutMove<'_>,
    probe_cache: &mut ProbeCache,
    budget_cache: &mut TreeBudgetCache,
) -> Result<ObjectId, CliError> {
    let old_git_tree = match checkout.old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit)? else {
                // Exact reconstruction needs the displaced tip's raw Git tree.
                // Git may have pruned it before ord first saw the move. Keep
                // the pre-overlay behavior for that degraded case rather than
                // blocking every later sync; the following snapshot reconciles
                // any line-ending differences it can observe.
                return Ok(checkout.fallback_tree.clone());
            };
            Some(tree)
        }
    };
    let body = object(reader, checkout.new_commit, GitObjectType::Commit)?;
    let parsed =
        parse_commit_body(checkout.new_commit.format(), &body).map_err(KernelError::from)?;
    let probe = attribute_probe_tree(
        repo,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        probe_cache,
    )?;
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg)?;
    let mut conversion = Conversion {
        repo,
        git,
        cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader,
        budget_cache,
        inherited: &[],
        scratch: AttributeScratch::new(repo, cfg),
        foreign: Vec::new(),
        warnings: Vec::new(),
    };
    let converted = conversion.directory(
        &parsed.tree,
        b"",
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        checkout.new_commit,
    )?;
    for warning in &conversion.warnings {
        print_warning(warning);
    }

    let converted_flat = checkout_entries(repo, &converted)?;
    let old_working_flat = checkout_entries(repo, checkout.old_working_tree)?;
    let mut hybrid = old_working_flat.clone();
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            budget_cache,
            &mut old_shape,
        )?;
    }
    let mut new_shape = GitTreeShape::default();
    flatten_git_tree(
        reader,
        cfg.object_format,
        &parsed.tree,
        b"",
        true,
        budget_cache,
        &mut new_shape,
    )?;

    let mut paths = BTreeSet::new();
    paths.extend(old_shape.leaves.keys().cloned());
    paths.extend(new_shape.leaves.keys().cloned());
    let mut updated_target_paths = BTreeSet::new();
    for path in paths {
        if old_shape.leaves.get(&path) == new_shape.leaves.get(&path) {
            continue;
        }
        if new_shape.leaves.contains_key(&path) {
            updated_target_paths.insert(path.clone());
        }
        if let Some(entry) = converted_flat.get(&path) {
            hybrid.insert(path.clone(), entry.clone());
        } else {
            hybrid.remove(&path);
        }
    }

    let local_only: Vec<Vec<u8>> = old_working_flat
        .into_keys()
        .filter(|path| !old_shape.leaves.contains_key(path) && !new_shape.leaves.contains_key(path))
        .collect();
    for path in local_only {
        if conflicts_with_target(&path, &updated_target_paths) {
            hybrid.remove(&path);
        }
    }

    // Empty directories are target-state markers: they arise only where a Git
    // tree directory has no representable ord entries (for example because
    // every entry below it is foreign). Replace the old set with the target's
    // set, but do not represent one as empty when local entries below it mean
    // the checkout left it non-empty.
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    for path in &new_shape.empty_dirs {
        if entry_blocks_path(&hybrid, path) {
            continue;
        }
        hybrid.insert(
            path.clone(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
        );
    }

    crate::wc::tree::build_tree(repo.store(), &hybrid)
}

type ProbeCache = HashMap<GitId, (Option<ObjectId>, TreeStats)>;

#[cfg(test)]
std::thread_local! {
    static ATTRIBUTE_PROBE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_attribute_probe_tree_read() {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_attribute_probe_tree_reads() -> usize {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.replace(0))
}

struct AttributeProbe {
    tree: Option<ObjectId>,
    pruned: bool,
    changed_attr_dirs: HashSet<Vec<u8>>,
}

struct PendingProbeDir {
    name: Vec<u8>,
    prefix: Vec<u8>,
    tree_id: GitId,
    parent_git: Option<GitId>,
    parent_sor: Option<ObjectId>,
    ancestor_attr_changed: bool,
}

struct ProbeFrame {
    tree_id: GitId,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    stats: TreeStats,
    pruned: bool,
    converted: Vec<TreeEntry>,
    pending_dirs: Vec<PendingProbeDir>,
}

fn is_gitattributes_entry(entry: &super::objects::GitTreeEntry) -> bool {
    matches!(entry.mode, 0o100644 | 0o100664 | 0o100755) && entry.name == b".gitattributes"
}

#[allow(clippy::too_many_arguments)]
fn enter_probe_frame(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    budget: &mut TreeBudget,
    tree_id: GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix: Vec<u8>,
    ancestor_attr_changed: bool,
    track_attr_changes: bool,
    changed_attr_dirs: &mut HashSet<Vec<u8>>,
) -> Result<ProbeFrame, CliError> {
    #[cfg(test)]
    record_attribute_probe_tree_read();
    let body = object(reader, &tree_id, GitObjectType::Tree)?;
    let entries = parse_tree(format, &body)?;
    budget.enter_raw(
        depth,
        prefix.len(),
        entries.iter().map(|entry| entry.name.len()),
    )?;
    let pruning_parent = (!ancestor_attr_changed)
        .then(|| parent_git.zip(parent_sor))
        .flatten();
    let has_subdir = entries
        .iter()
        .any(|entry| entry.mode == 0o040000 && check_entry_name(&entry.name).is_ok());

    let mut current_attr: Option<(u64, GitId, EntryKind, ObjectId)> = None;
    if let Some(entry) = entries.iter().find(|entry| is_gitattributes_entry(entry)) {
        let blob = object(reader, &entry.id, GitObjectType::Blob)?;
        let target = store_file(
            repo.store(),
            repo.config().hash,
            &blob,
            &ChunkerParams::default(),
        )?;
        let kind = if entry.mode == 0o100755 {
            EntryKind::Executable
        } else {
            EntryKind::File
        };
        current_attr = Some((entry.mode, entry.id.clone(), kind, target));
    }

    let mut dir_attr_changed = false;
    let parent_context = match pruning_parent {
        Some((parent_git_id, parent_sor_id)) if has_subdir => {
            let parent_git_entries = if parent_git_id == &tree_id {
                None
            } else {
                #[cfg(test)]
                record_attribute_probe_tree_read();
                let parent_body = object(reader, parent_git_id, GitObjectType::Tree)?;
                Some(parse_tree(format, &parent_body)?)
            };
            if track_attr_changes {
                if let Some(parent_entries) = parent_git_entries.as_ref() {
                    let parent_attr = parent_entries
                        .iter()
                        .find(|entry| is_gitattributes_entry(entry))
                        .map(|entry| (entry.mode, &entry.id));
                    let cur_attr = current_attr.as_ref().map(|(mode, id, _, _)| (*mode, id));
                    dir_attr_changed = cur_attr != parent_attr;
                }
            }
            let parent_sor_tree: Tree = load(repo, parent_sor_id)?;
            Some((parent_git_entries, parent_sor_tree))
        }
        Some((parent_git_id, parent_sor_id)) if track_attr_changes && parent_git_id != &tree_id => {
            let parent_sor_tree: Tree = load(repo, parent_sor_id)?;
            let parent_sor_attr = parent_sor_tree
                .get(b".gitattributes")
                .filter(|entry| matches!(entry.kind, EntryKind::File | EntryKind::Executable));
            dir_attr_changed = match (current_attr.as_ref(), parent_sor_attr) {
                (None, None) => false,
                (Some((_, _, kind, target)), Some(prev))
                    if prev.kind == *kind && prev.target == *target =>
                {
                    false
                }
                (Some((mode, id, _, _)), Some(_)) => {
                    #[cfg(test)]
                    record_attribute_probe_tree_read();
                    let parent_body = object(reader, parent_git_id, GitObjectType::Tree)?;
                    let parent_entries = parse_tree(format, &parent_body)?;
                    let parent_attr = parent_entries
                        .iter()
                        .find(|entry| is_gitattributes_entry(entry))
                        .map(|entry| (entry.mode, &entry.id));
                    Some((*mode, id)) != parent_attr
                }
                (Some(_), None) | (None, Some(_)) => true,
            };
            None
        }
        _ => None,
    };
    if dir_attr_changed {
        changed_attr_dirs.insert(prefix.clone());
    }
    let child_ancestor_attr_changed = ancestor_attr_changed || dir_attr_changed;
    let parent_git_by_name: Option<HashMap<&[u8], (u64, &GitId)>> = parent_context
        .as_ref()
        .and_then(|(parent_entries, _)| parent_entries.as_ref())
        .map(|parent_entries| {
            parent_entries
                .iter()
                .map(|entry| (entry.name.as_slice(), (entry.mode, &entry.id)))
                .collect()
        });

    let mut stats = TreeStats::default();
    let mut pruned = false;
    let mut converted = Vec::new();
    let mut pending_dirs = Vec::new();
    for entry in entries {
        if check_entry_name(&entry.name).is_err() {
            stats.add_entry(entry.name.len(), None)?;
            continue;
        }
        match entry.mode {
            0o040000 => {
                let mut child_parent_git = None;
                let mut child_parent_sor = None;
                if !child_ancestor_attr_changed {
                    if let Some((_, parent_sor_tree)) = parent_context.as_ref() {
                        let parent_sor_dir = parent_sor_tree
                            .get(&entry.name)
                            .filter(|sor_entry| sor_entry.kind == EntryKind::Directory)
                            .map(|sor_entry| &sor_entry.target);
                        let parent_git_entry = match parent_git_by_name.as_ref() {
                            Some(by_name) => by_name.get(entry.name.as_slice()).copied(),
                            None => Some((entry.mode, &entry.id)),
                        };
                        if parent_git_entry
                            .is_some_and(|(mode, id)| mode == 0o040000 && *id == entry.id)
                            && parent_sor_dir.is_some()
                        {
                            pruned = true;
                            stats.add_entry(entry.name.len(), None)?;
                            continue;
                        }
                        child_parent_git = parent_git_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        child_parent_sor = parent_sor_dir.cloned();
                    }
                }
                let child_prefix = join(&prefix, &entry.name);
                pending_dirs.push(PendingProbeDir {
                    name: entry.name,
                    prefix: child_prefix,
                    tree_id: entry.id,
                    parent_git: child_parent_git,
                    parent_sor: child_parent_sor,
                    ancestor_attr_changed: child_ancestor_attr_changed,
                });
            }
            0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                stats.add_entry(entry.name.len(), None)?;
                if let Some((_, _, kind, target)) = current_attr.take() {
                    converted.push(TreeEntry {
                        name: entry.name,
                        kind,
                        target,
                    });
                }
            }
            _ => {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
    }
    pending_dirs.reverse();
    Ok(ProbeFrame {
        tree_id,
        parent_name,
        depth,
        stats,
        pruned,
        converted,
        pending_dirs,
    })
}

/// Stores the incoming commit's `.gitattributes` files in a Tree of their
/// directories, raw as Git stores them. This is only a probe for attribute
/// rules: ordinary blobs are neither read nor smudged here; the real
/// conversion below converts them under the incoming rules.
///
/// Subtrees unchanged relative to `(parent_git, parent_sor)` are skipped
/// when no ancestor `.gitattributes` changed, because `.gitattributes` rules
/// only apply to descendant paths. Full (unpruned) subtree probes are memoized
/// by Git tree ID in `cache`.
#[allow(clippy::too_many_arguments)]
fn probe_attributes(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
    track_attr_changes: bool,
) -> Result<AttributeProbe, CliError> {
    let pruning_parent = parent_git.zip(parent_sor);
    if pruning_parent.is_none() {
        if let Some((cached, stats)) = cache.get(tree_id) {
            stats.check_at(0, 0)?;
            return Ok(AttributeProbe {
                tree: cached.clone(),
                pruned: false,
                changed_attr_dirs: HashSet::new(),
            });
        }
    } else if let Some((None, stats)) = cache.get(tree_id) {
        let safe_no_attr_change = !track_attr_changes
            || parent_git.is_some_and(|parent_id| {
                parent_id == tree_id || matches!(cache.get(parent_id), Some((None, _)))
            });
        if safe_no_attr_change {
            stats.check_at(0, 0)?;
            return Ok(AttributeProbe {
                tree: None,
                pruned: false,
                changed_attr_dirs: HashSet::new(),
            });
        }
    }

    let mut budget = TreeBudget::default();
    let mut changed_attr_dirs = HashSet::new();
    let root = enter_probe_frame(
        repo,
        reader,
        format,
        &mut budget,
        tree_id.clone(),
        parent_git,
        parent_sor,
        None,
        0,
        Vec::new(),
        false,
        track_attr_changes,
        &mut changed_attr_dirs,
    )?;
    let mut stack = vec![root];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Err(CliError::GitData("empty attribute probe stack"));
            };
            while let Some(child) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                let child_pruning = (!child.ancestor_attr_changed)
                    .then(|| child.parent_git.as_ref().zip(child.parent_sor.as_ref()))
                    .flatten();
                if child_pruning.is_none() {
                    if let Some((cached, child_stats)) = cache.get(&child.tree_id) {
                        frame
                            .stats
                            .add_entry(child.name.len(), Some(*child_stats))?;
                        if let Some(target) = cached {
                            frame.converted.push(TreeEntry {
                                name: child.name,
                                kind: EntryKind::Directory,
                                target: target.clone(),
                            });
                        }
                        continue;
                    }
                } else if let Some((None, child_stats)) = cache.get(&child.tree_id) {
                    let safe_no_attr_change = !track_attr_changes
                        || child.parent_git.as_ref().is_some_and(|parent_id| {
                            parent_id == &child.tree_id
                                || matches!(cache.get(parent_id), Some((None, _)))
                        });
                    if safe_no_attr_change {
                        frame
                            .stats
                            .add_entry(child.name.len(), Some(*child_stats))?;
                        continue;
                    }
                }
                next_child = Some((child, child_depth));
                break;
            }
        }
        if let Some((child, child_depth)) = next_child {
            let child_frame = enter_probe_frame(
                repo,
                reader,
                format,
                &mut budget,
                child.tree_id,
                child.parent_git.as_ref(),
                child.parent_sor.as_ref(),
                Some(child.name),
                child_depth,
                child.prefix,
                child.ancestor_attr_changed,
                track_attr_changes,
                &mut changed_attr_dirs,
            )?;
            stack.push(child_frame);
            continue;
        }
        let Some(mut frame) = stack.pop() else {
            return Err(CliError::GitData("empty attribute probe stack"));
        };
        let result = if frame.converted.is_empty() {
            None
        } else {
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            Some(store(repo, &tree)?)
        };
        if !frame.pruned {
            cache.insert(frame.tree_id, (result.clone(), frame.stats));
        }
        if let Some(parent) = stack.last_mut() {
            parent.pruned |= frame.pruned;
            if let Some(name) = frame.parent_name {
                parent.stats.add_entry(name.len(), Some(frame.stats))?;
                if let Some(target) = result {
                    parent.converted.push(TreeEntry {
                        name,
                        kind: EntryKind::Directory,
                        target,
                    });
                }
            }
        } else {
            frame.stats.check_at(0, 0)?;
            return Ok(AttributeProbe {
                tree: result,
                pruned: frame.pruned,
                changed_attr_dirs,
            });
        }
    }
}

fn attribute_probe_tree(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
) -> Result<Option<ObjectId>, CliError> {
    Ok(probe_attributes(
        repo, reader, format, tree_id, parent_git, parent_sor, cache, false,
    )?
    .tree)
}

fn flatten_tree(
    repo: &Repo,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    validate_ord_tree_budget(repo.store(), tree, prefix)?;
    let mut budget = TreeBudget::default();
    let mut work = vec![(tree.clone(), prefix.to_vec())];
    while let Some((tree_id, dir_prefix)) = work.pop() {
        let tree: Tree = load(repo, &tree_id)?;
        budget.enter(&tree, &dir_prefix)?;
        let mut subdirs = Vec::new();
        for entry in tree.entries() {
            let path = join(&dir_prefix, &entry.name);
            out.insert(
                path.clone(),
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
            if entry.kind == EntryKind::Directory {
                subdirs.push((entry.target.clone(), path));
            }
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

fn latest_revisions(repo: &Repo, idx: &OpIndex) -> Result<HashMap<ChangeId, ObjectId>, CliError> {
    let mut latest = HashMap::new();
    for revision in idx.revisions() {
        let change: Change = load(repo, revision)?;
        latest.insert(change.id, revision.clone());
    }
    Ok(latest)
}

fn state_values(state: &GitState) -> Vec<GitId> {
    let mut values: Vec<GitId> = state.refs.values().cloned().collect();
    if let Some(head) = head_commit(&state.head, &state.refs) {
        values.push(head);
    }
    values.sort();
    values.dedup();
    values
}

fn changed_values(state: &GitState, sync: Option<&GitSyncRecord>) -> Vec<GitId> {
    let Some(sync) = sync else {
        return state_values(state);
    };
    let old_refs = sync_refs(sync);
    let mut names: HashSet<&[u8]> = state.refs.keys().map(Vec::as_slice).collect();
    names.extend(old_refs.keys().map(Vec::as_slice));
    let mut values = Vec::new();
    for name in names {
        if state.refs.get(name) != old_refs.get(name) {
            if let Some(id) = state.refs.get(name) {
                values.push(id.clone());
            }
        }
    }
    let old_head = head_commit(&sync.head, &old_refs);
    let new_head = head_commit(&state.head, &state.refs);
    if state.head != sync.head || new_head != old_head {
        values.extend(new_head);
    }
    values.sort();
    values.dedup();
    values
}

fn revision_for_git(
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    git: &GitId,
) -> Option<ObjectId> {
    mapping
        .revision_for_git(git)
        .or_else(|| imported.get(git))
        .cloned()
}

/// Whether `target` is `start` itself or one of its first-class Revision
/// ancestors. Predecessor links are snapshot history inside one Change, not
/// commit ancestry, so they are not followed here.
fn revision_reaches(repo: &Repo, start: &ObjectId, target: &ObjectId) -> Result<bool, CliError> {
    let mut seen = HashSet::new();
    let mut work = vec![start.clone()];
    while let Some(id) = work.pop() {
        if id == *target {
            return Ok(true);
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let change: Change = load(repo, &id)?;
        work.extend(change.parents);
    }
    Ok(false)
}

fn parked_numbering(
    repo: &Repo,
    idx: &OpIndex,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
) -> Result<ParkedNumbering, CliError> {
    let mut numbering = ParkedNumbering::default();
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
            let historical: View = load(repo, view_id)?;
            for (branch, _) in historical.branches() {
                numbering.observe_branch(branch);
            }
        }
    }
    Ok(numbering)
}

type RefPlan = (
    BTreeMap<Vec<u8>, ObjectId>,
    BTreeMap<Vec<u8>, ObjectId>,
    Vec<Parked>,
);

fn update_refs(
    repo: &Repo,
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
    numbering: &mut ParkedNumbering,
) -> Result<RefPlan, CliError> {
    let old_refs = sync.map(sync_refs).unwrap_or_default();
    let mut branches: BTreeMap<Vec<u8>, ObjectId> = view.branches().iter().cloned().collect();
    let mut tags: BTreeMap<Vec<u8>, ObjectId> = view.tags().iter().cloned().collect();
    let mut parked = Vec::new();
    let mut names: BTreeSet<Vec<u8>> = state.refs.keys().cloned().collect();
    names.extend(old_refs.keys().cloned());
    names.extend(
        view.branches()
            .iter()
            .map(|(branch, _)| ref_for_branch(branch)),
    );
    names.extend(view.tags().iter().map(|(tag, _)| ref_for_tag(tag)));
    let mut drift = Vec::new();
    // First apply every ordinary move and deletion. Parking decisions are
    // made only against this final branch map: a parked ref deleted in the
    // same Git state must not protect a displaced commit merely because ref
    // iteration used to visit it before its deletion.
    for name in names {
        if let Some(tag) = tag_for_ref(&name) {
            let g = state.refs.get(&name);
            let s = old_refs.get(&name);
            if g == s {
                continue;
            }
            let c = tags.get(&tag).cloned();
            let c_matches_git = match (c.as_ref(), g) {
                (None, None) => true,
                (Some(revision), Some(git)) => mapping.git_for_revision(revision) == Some(git),
                _ => false,
            };
            if c_matches_git {
                continue;
            }
            let c_unchanged = match (c.as_ref(), s) {
                (None, None) => true,
                (Some(revision), Some(old)) => mapping.git_for_revision(revision) == Some(old),
                _ => false,
            };
            if c_unchanged {
                match g {
                    Some(git) => {
                        let revision = revision_for_git(mapping, imported, git)
                            .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
                        tags.insert(tag, revision);
                    }
                    None => {
                        tags.remove(&tag);
                    }
                }
            }
            continue;
        }
        let Some(branch) = branch_for_ref(&name) else {
            continue;
        };
        let g = state.refs.get(&name);
        let s = old_refs.get(&name);
        if g == s {
            continue;
        }
        let c = branches.get(&branch).cloned();
        let c_matches_git = match (c.as_ref(), g) {
            (None, None) => true,
            (Some(revision), Some(git)) => mapping.git_for_revision(revision) == Some(git),
            _ => false,
        };
        if c_matches_git {
            continue;
        }
        let c_unchanged = match (c.as_ref(), s) {
            (None, None) => true,
            (Some(revision), Some(old)) => mapping.git_for_revision(revision) == Some(old),
            _ => false,
        };
        if c_unchanged {
            match g {
                Some(git) => {
                    let revision = revision_for_git(mapping, imported, git)
                        .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
                    branches.insert(branch, revision);
                }
                None => {
                    branches.remove(&branch);
                }
            }
            continue;
        }

        if let Some(git) = g {
            drift.push((name, branch, git.clone(), c));
        }
    }

    for (name, _branch, git, c) in drift {
        // Drift: the Repository's branch stays put. A Git-side commit that is
        // not already part of that branch's Revision ancestry gets a new
        // Parked_Branch, so the losing Git value remains named and reachable.
        let git_revision = revision_for_git(mapping, imported, &git)
            .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
        let reachable = match &c {
            Some(repository_revision) => {
                revision_reaches(repo, repository_revision, &git_revision)?
            }
            None => false,
        };
        if reachable {
            continue;
        }
        let Some(base) = base_for_ref(&name) else {
            continue;
        };
        let mut already_parked = false;
        for (existing, revision) in &branches {
            if base_for_parked_branch(existing) == Some(base.as_slice())
                && revision_reaches(repo, revision, &git_revision)?
            {
                already_parked = true;
                break;
            }
        }
        if already_parked {
            continue;
        }
        let name = numbering.allocate(&base);
        branches.insert(name.branch.clone(), git_revision.clone());
        parked.push(Parked {
            branch: name.branch,
            git_ref: name.git_ref,
            revision: git_revision,
        });
    }
    Ok((branches, tags, parked))
}

fn filter_wc_state(repo: &Repo, tree: &ObjectId) -> Result<(), CliError> {
    let mut flat = BTreeMap::new();
    flatten_tree(repo, tree, b"", &mut flat)?;
    let mut state = WcState::load(repo)?;
    state.records.retain(|path, record| {
        let keep_special = match &record.state {
            PathState::Unmaterialized { .. }
            | PathState::Pending { .. }
            | PathState::ConflictWritten { .. } => flat.get(path) == record.state.entry().as_ref(),
            PathState::Normal(_) | PathState::SymlinkAsFile { .. } => true,
        };
        keep_special
    });
    state.save(repo)
}

/// Summary of commits and parked refs imported from colocated Git.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    /// Number of Git commits imported into the repository.
    pub commits: usize,
    /// Parked Git refs created during import (for example, `refs/sor/parked/main/1`).
    pub parked_refs: Vec<Vec<u8>>,
}

impl ImportSummary {
    /// Returns `true` when no commits were imported and no refs were parked.
    pub fn is_empty(&self) -> bool {
        self.commits == 0 && self.parked_refs.is_empty()
    }

    /// Merges another import summary into this one.
    pub fn extend(&mut self, other: Self) {
        self.commits = self.commits.saturating_add(other.commits);
        self.parked_refs.extend(other.parked_refs);
    }
}

struct Prepared {
    view: View,
    commits: Vec<ObjectId>,
    revisions: Vec<ObjectId>,
    parked: Vec<Parked>,
}

fn prepare_import(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    state: &GitState,
    sync_override: Option<&GitSyncRecord>,
) -> Result<Prepared, CliError> {
    let sync = sync_override.or_else(|| mapping.sync_point());
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git import needs a current view",
    ))?;
    let old_view: View = load(repo, view_id)?;
    let old_working: Change = load(repo, &old_view.working_copy)?;
    let tips_only = sync.is_none();
    let values = changed_values(state, sync);
    let roots: Vec<GitId> = values
        .into_iter()
        .filter(|id| mapping.revision_for_git(id).is_none())
        .collect();
    let shallow = shallow_commits(git, cfg.object_format)?;
    let mut reader = CatFile::start_without_replacements(git)?;
    let sync_reachable = reachable_from_sync(&mut reader, mapping, &shallow, sync)?;
    let walk = walk_commits(
        &mut reader,
        mapping,
        &sync_reachable,
        &shallow,
        &roots,
        tips_only,
    )?;

    let empty_tree = store(repo, &Tree::empty())?;
    let mut probe_cache: ProbeCache = HashMap::new();
    let mut budget_cache: TreeBudgetCache = HashMap::new();
    let mut imported: HashMap<GitId, ObjectId> = HashMap::new();
    let mut imported_foreign: HashMap<GitId, Vec<ForeignEntry>> = HashMap::new();
    let mut latest = latest_revisions(repo, idx)?;
    let mut commits = Vec::new();
    let mut revisions = Vec::new();
    let mut used_working_change = false;
    let wc_first_git = old_working
        .parents
        .first()
        .and_then(|revision| mapping.git_for_revision(revision));

    for git_id in &walk.order {
        let body = walk
            .bodies
            .get(git_id)
            .ok_or(CliError::GitData("walked commit body missing"))?;
        let parsed = parse_commit_body(git_id.format(), body).map_err(KernelError::from)?;
        let git_parents = effective_parents(git_id, &parsed.parents, &shallow);
        let is_shallow = shallow.contains(git_id);
        let mut parents = Vec::new();
        let mut boundary_parents = Vec::new();
        for parent in &parsed.parents {
            if !is_shallow {
                if let Some(revision) = mapping
                    .revision_for_git(parent)
                    .or_else(|| imported.get(parent))
                {
                    parents.push(revision.clone());
                    continue;
                }
            }
            boundary_parents.push(parent.clone());
        }
        boundary_parents.sort_by(|a, b| a.bytes().cmp(b.bytes()));
        boundary_parents.dedup();

        let first_parent_git = git_parents.first().cloned();
        let first_parent_revision = first_parent_git
            .as_ref()
            .and_then(|parent| {
                mapping
                    .revision_for_git(parent)
                    .or_else(|| imported.get(parent))
            })
            .cloned();
        let (parent_tree, parent_git_tree) = first_parent_revision
            .as_ref()
            .map(
                |revision| -> Result<(Option<ObjectId>, Option<GitId>), CliError> {
                    let change: Change = load(repo, revision)?;
                    let body = if let Some(parent) = first_parent_git.as_ref() {
                        if let Some(body) = walk.bodies.get(parent) {
                            body.clone()
                        } else if let Some(record_id) = mapping.commit_record(parent) {
                            let record: GitCommitRecord = load(repo, record_id)?;
                            record.body
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    let tree = if body.is_empty() {
                        None
                    } else {
                        Some(
                            parse_commit_body(git_id.format(), &body)
                                .map_err(KernelError::from)?
                                .tree,
                        )
                    };
                    Ok((Some(change.tree), tree))
                },
            )
            .transpose()?
            .unwrap_or((None, None));
        let inherited = match (&first_parent_git, &parent_git_tree) {
            (Some(parent), Some(_)) => {
                if let Some(foreign) = imported_foreign.get(parent) {
                    foreign.clone()
                } else if let Some(record_id) = mapping.commit_record(parent) {
                    load::<GitCommitRecord>(repo, record_id)?
                        .foreign_entries()
                        .to_vec()
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        let probe = probe_attributes(
            repo,
            &mut reader,
            cfg.object_format,
            &parsed.tree,
            parent_git_tree.as_ref(),
            parent_tree.as_ref(),
            &mut probe_cache,
            true,
        )?;
        let attrs_tree = probe.tree.unwrap_or_else(|| empty_tree.clone());
        let mut attrs = Attributes::from_tree(repo, &attrs_tree, cfg)?;
        if probe.pruned && attrs.has_delegated_rules() {
            let full_probe = probe_attributes(
                repo,
                &mut reader,
                cfg.object_format,
                &parsed.tree,
                None,
                None,
                &mut probe_cache,
                false,
            )?;
            let full_attrs_tree = full_probe.tree.unwrap_or_else(|| empty_tree.clone());
            attrs = Attributes::from_tree(repo, &full_attrs_tree, cfg)?;
        }
        let parent_attrs = if !probe.changed_attr_dirs.is_empty() || attrs.has_delegated_rules() {
            parent_tree
                .as_ref()
                .map(|tree| Attributes::from_tree(repo, tree, cfg))
                .transpose()?
        } else {
            None
        };
        let mut conversion = Conversion {
            repo,
            git,
            cfg,
            attrs: &attrs,
            attr_reuse: AttrReuse::Check {
                parent_attrs: parent_attrs.as_ref(),
                changed_dirs: &probe.changed_attr_dirs,
            },
            reader: &mut reader,
            budget_cache: &mut budget_cache,
            inherited: &inherited,
            scratch: AttributeScratch::new(repo, cfg),
            foreign: Vec::new(),
            warnings: Vec::new(),
        };
        let tree = conversion.directory(
            &parsed.tree,
            b"",
            parent_git_tree.as_ref(),
            parent_tree.as_ref(),
            git_id,
        )?;
        for warning in &conversion.warnings {
            print_warning(warning);
        }

        let takes_working_id = parsed.sor_change.is_none()
            && wc_first_git.is_some()
            && git_parents.first() == wc_first_git
            && !used_working_change;
        let change_id = if let Some(id) = parsed.sor_change {
            id
        } else if takes_working_id {
            old_working.id
        } else {
            ChangeId::random()?
        };
        if change_id == old_working.id {
            used_working_change = true;
        }
        let predecessor = latest.get(&change_id).cloned();
        let time = parsed
            .committer_time
            .and_then(|seconds| seconds.checked_mul(1_000))
            .unwrap_or(0);
        let change = Change {
            id: change_id,
            parents,
            predecessors: predecessor.into_iter().collect(),
            tree,
            description: parsed.message.to_vec(),
            time,
        };
        let revision = store(repo, &change)?;
        let record = GitCommitRecord::with_boundary_parents(
            git_id.clone(),
            body.clone(),
            revision.clone(),
            Origin::Observed,
            conversion.foreign,
            boundary_parents,
        )?;
        let record_id = store(repo, &record)?;
        imported_foreign.insert(git_id.clone(), record.foreign_entries().to_vec());
        latest.insert(change_id, revision.clone());
        imported.insert(git_id.clone(), revision.clone());
        commits.push(record_id);
        revisions.push(revision);
    }

    let mut numbering = parked_numbering(repo, idx, state, sync, &old_view)?;
    let (mut branches, tags, mut parked) = update_refs(
        repo,
        mapping,
        &imported,
        state,
        sync,
        &old_view,
        &mut numbering,
    )?;
    let mut working_copy = old_view.working_copy.clone();
    let old_refs = sync.map(sync_refs).unwrap_or_default();
    let old_head = sync.and_then(|sync| head_commit(&sync.head, &old_refs));
    let new_head = head_commit(&state.head, &state.refs);
    let repo_head_changed = if sync.is_none() && idx.ops().len() > 1 {
        true
    } else {
        match (old_working.parents.first(), old_head.as_ref()) {
            (None, None) => false,
            (Some(parent), Some(old)) => mapping.git_for_revision(parent) != Some(old),
            _ => true,
        }
    };
    let git_head_changed = sync.is_none_or(|sync| state.head != sync.head) || new_head != old_head;
    let wc_parent_head_matches = wc_first_git == new_head.as_ref();
    if git_head_changed && !repo_head_changed && !wc_parent_head_matches {
        if let Some(head_git) = &new_head {
            let parent = mapping
                .revision_for_git(head_git)
                .or_else(|| imported.get(head_git))
                .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
            let parent_change: Change = load(repo, parent)?;
            let tree = checkout_tree_for_move(
                repo,
                git,
                cfg,
                &mut reader,
                &empty_tree,
                CheckoutMove {
                    old_commit: old_head.as_ref(),
                    new_commit: head_git,
                    old_working_tree: &old_working.tree,
                    fallback_tree: &parent_change.tree,
                },
                &mut probe_cache,
                &mut budget_cache,
            )?;
            let revision = store(
                repo,
                &Change {
                    id: ChangeId::random()?,
                    parents: vec![parent.clone()],
                    predecessors: Vec::new(),
                    tree: tree.clone(),
                    description: Vec::new(),
                    time: SystemClock.now(),
                },
            )?;
            working_copy = revision;
            filter_wc_state(repo, &tree)?;
        }
    } else if git_head_changed && repo_head_changed {
        if let Some(head_git) = &new_head {
            let head_revision = revision_for_git(mapping, &imported, head_git)
                .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
            let mut branch_reaches = false;
            for branch_revision in branches.values() {
                if revision_reaches(repo, branch_revision, &head_revision)? {
                    branch_reaches = true;
                    break;
                }
            }
            if !branch_reaches {
                let name = numbering.allocate(b"HEAD");
                branches.insert(name.branch.clone(), head_revision.clone());
                parked.push(Parked {
                    branch: name.branch,
                    git_ref: name.git_ref,
                    revision: head_revision,
                });
            }
        }
    }

    let view = View::new_with_tags(
        working_copy,
        branches.into_iter().collect::<Vec<(Vec<u8>, ObjectId)>>(),
        tags.into_iter().collect::<Vec<(Vec<u8>, ObjectId)>>(),
    )?;
    Ok(Prepared {
        view,
        commits,
        revisions,
        parked,
    })
}

fn print_parked(repo: &Repo, parked: &Parked) -> Result<(), CliError> {
    let change: Change = load(repo, &parked.revision)?;
    let rendered = change.id.render();
    let prefix: String = rendered.chars().take(8).collect();
    let message = parked_message(
        &parked.branch,
        &parked.git_ref,
        &change.description,
        &prefix,
    );
    let _ = writeln!(std::io::stderr(), "{message}");
    Ok(())
}

fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
    }
}

/// Reports whether colocated Git refs or `HEAD` have drifted from the last
/// recorded sync point and would be imported by `commands::prepare`.
///
/// Strictly read-only: never invokes mutating Git commands or writes to `.sor/`.
/// Returns `Ok(false)` if the repository is not colocated or if Git is
/// unavailable or refuses ownership.
pub(crate) fn has_pending_import(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    if !super::colocate::is_colocated(repo) {
        return Ok(false);
    }
    let mapping = super::mapping::load_read_only(repo, idx)?;
    let effective_sync = mapping.sync_point();
    let mut fast_fallback = None;
    if let Some(sync) = effective_sync {
        if let Some(bridge) = super::colocate::read_config(repo)? {
            match fast_files_state_with_mapping(repo, bridge.object_format, Some(&mapping)) {
                FastFilesRead::State(state) => {
                    if same_state(&state, sync) {
                        return Ok(false);
                    }
                }
                FastFilesRead::Fallback { git_dir, format } => {
                    fast_fallback = Some((git_dir, format));
                }
                FastFilesRead::Skipped => {}
            }
        }
    }
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(_) => return Ok(false),
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    let state = if matches!(cfg.ref_storage, RefStorage::Files)
        && fast_fallback.as_ref().is_some_and(|(git_dir, format)| {
            cfg.object_format == *format && same_git_dir(git.git_dir(), git_dir)
        }) {
        refs::read_state_fallback(git.git_dir(), &cfg, &git)?
    } else {
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping))?
    };
    if effective_sync.is_some_and(|sync| same_state(&state, sync)) {
        return Ok(false);
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        return Ok(false);
    }
    Ok(true)
}

fn import_impl(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
    mut ctx: Option<&mut crate::commands::BridgeContext>,
) -> Result<Option<(GitState, ImportSummary)>, CliError> {
    if !super::colocate::is_colocated(repo) {
        return Ok(None);
    }
    let mapping = match ctx.as_deref_mut().and_then(|c| c.take_mapping(idx)) {
        Some(mapping) => mapping,
        None => super::mapping::load(repo, idx)?,
    };
    let effective_sync = baseline.or_else(|| mapping.sync_point());
    let mut fast_fallback = None;
    if baseline.is_none() {
        if let Some(sync) = effective_sync {
            if let Some(bridge) = super::colocate::read_config(repo)? {
                match fast_files_state_with_mapping(repo, bridge.object_format, Some(&mapping)) {
                    FastFilesRead::State(state) => {
                        if same_state(&state, sync) {
                            if let Some(ctx) = ctx.as_deref_mut() {
                                ctx.set_mapping(idx, mapping);
                                ctx.set_git_state(state.clone());
                            }
                            return Ok(Some((state, ImportSummary::default())));
                        }
                    }
                    FastFilesRead::Fallback { git_dir, format } => {
                        fast_fallback = Some((git_dir, format));
                    }
                    FastFilesRead::Skipped => {}
                }
            }
        }
    }
    let git = match ctx
        .as_deref_mut()
        .and_then(crate::commands::BridgeContext::take_git)
    {
        Some(git) => git,
        None => match Git::find(repo.root()) {
            Ok(git) => git,
            Err(unavailable) => {
                print_warning(&format!(
                    "Git bridge is off for this command ({}); install or repair Git 2.34 or newer, then run 'ord git sync'",
                    unavailable.0
                ));
                return Ok(None);
            }
        },
    };
    let cfg = match ctx
        .as_deref_mut()
        .and_then(crate::commands::BridgeContext::take_config)
    {
        Some(cfg) => cfg,
        None => match config::read(&git, repo) {
            Ok(cfg) => cfg,
            Err(CliError::GitOwnershipRefused(message)) => {
                print_warning(&format!(
                    "Git bridge is off for this command: Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                    escape(message.trim().as_bytes())
                ));
                return Ok(None);
            }
            Err(error) => return Err(error),
        },
    };
    let state = if matches!(cfg.ref_storage, RefStorage::Files)
        && fast_fallback.as_ref().is_some_and(|(git_dir, format)| {
            cfg.object_format == *format && same_git_dir(git.git_dir(), git_dir)
        }) {
        refs::read_state_fallback(git.git_dir(), &cfg, &git)?
    } else {
        refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(&mapping))?
    };
    if effective_sync.is_some_and(|sync| same_state(&state, sync)) {
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.set_mapping(idx, mapping);
            ctx.set_git(git);
            ctx.set_config(cfg);
            ctx.set_git_state(state.clone());
        }
        return Ok(Some((state, ImportSummary::default())));
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.set_mapping(idx, mapping);
            ctx.set_git(git);
            ctx.set_config(cfg);
            ctx.set_git_state(state.clone());
        }
        return Ok(Some((state, ImportSummary::default())));
    }
    let observed = copy_state(&state);
    let prepared = prepare_import(repo, idx, &mapping, &git, &cfg, &state, baseline)?;
    let summary = ImportSummary {
        commits: prepared.commits.len(),
        parked_refs: prepared
            .parked
            .iter()
            .map(|parked| parked.git_ref.clone())
            .collect(),
    };
    let (sync_head, sync_refs) = if let Some(publish) = publish {
        (publish.head.clone(), publish.refs().to_vec())
    } else {
        (
            state.head.clone(),
            state
                .refs
                .iter()
                .map(|(name, id)| (name.clone(), id.clone()))
                .collect(),
        )
    };
    let sync = GitSyncRecord::new(
        cfg.object_format,
        sync_head,
        sync_refs,
        prepared.commits,
        prepared.revisions,
    )?;
    let sync_id = store(repo, &sync)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_IMPORT,
        &prepared.view,
        std::slice::from_ref(&sync_id),
        None,
    )?;
    for parked in &prepared.parked {
        print_parked(repo, parked)?;
    }
    if let Some(ctx) = ctx {
        ctx.invalidate_mapping();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed.clone());
    }
    Ok(Some((observed, summary)))
}

/// Imports Git-side changes using the command's signer.
pub fn import(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    import_impl(repo, idx, signer, None, None, None)?;
    Ok(())
}

/// Imports Git-side changes using the command's signer and returns a summary of
/// imported commits and parked refs.
pub fn import_with_summary(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<ImportSummary, CliError> {
    Ok(import_impl(repo, idx, signer, None, None, None)?
        .map(|(_, summary)| summary)
        .unwrap_or_default())
}

/// Imports Git-side changes using the command's signer, populating `ctx` with
/// any `Mapping`, `Git`, `GitConfig`, and `GitState` read during the import.
pub(crate) fn import_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    ctx: &mut crate::commands::BridgeContext,
) -> Result<ImportSummary, CliError> {
    Ok(import_impl(repo, idx, signer, None, None, Some(ctx))?
        .map(|(_, summary)| summary)
        .unwrap_or_default())
}

/// Imports against a transient recovery baseline. The recorded Sync_Point is
/// still the state read from Git; the baseline only decides which values are
/// Git-side changes for the drift rule.
pub(crate) fn import_with_baseline(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
) -> Result<(), CliError> {
    import_impl(repo, idx, signer, baseline, None, None)?;
    Ok(())
}

/// Imports one export-retry observation. `baseline` is the transient state
/// reconciled by the previous attempt, while `publish` is the last completed
/// Sync_Point. The operation retains the imported commits and View changes but
/// publishes only `publish`'s refs and `HEAD`; the successful export is what
/// advances the visible Sync_Point state.
pub(crate) fn import_transient(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
) -> Result<Option<(GitState, ImportSummary)>, CliError> {
    import_impl(repo, idx, signer, baseline, publish, None)
}

#[cfg(test)]
mod tests;
