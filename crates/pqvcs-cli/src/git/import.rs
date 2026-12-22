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

enum OptionalTree {
    Present(Vec<super::objects::GitTreeEntry>),
    Missing,
}

fn read_optional_git_tree(
    reader: &mut CatFile,
    format: ObjectFormat,
    id: &GitId,
) -> Result<OptionalTree, CliError> {
    match reader.read(id)? {
        Some((GitObjectType::Tree, body)) => Ok(OptionalTree::Present(parse_tree(format, &body)?)),
        Some(_) => Err(CliError::GitData(
            "unexpected Git object type during import",
        )),
        None => Ok(OptionalTree::Missing),
    }
}

/// The root tree of a commit when the commit and its root tree are present.
/// Missing objects return `None`; malformed objects and type mismatches remain
/// import errors. Descendant trees are checked lazily only when needed.
fn available_commit_root_tree(
    reader: &mut CatFile,
    commit: &GitId,
) -> Result<Option<GitId>, CliError> {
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
    #[cfg(test)]
    record_checkout_move_git_tree_read();
    match read_optional_git_tree(reader, commit.format(), &tree)? {
        OptionalTree::Present(_) => Ok(Some(tree)),
        OptionalTree::Missing => Ok(None),
    }
}

/// The tree of a commit only when the commit and every tree below it are
/// still present. Missing objects return `None`; malformed objects and type
/// mismatches remain import errors.
#[cfg(test)]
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
    static IN_CHECKOUT_MOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CHECKOUT_MOVE_GIT_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CHECKOUT_MOVE_ORD_TREE_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FLATTEN_TREE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_tree_budget_read() {
    TREE_BUDGET_READS.with(|count| count.set(count.get().saturating_add(1)));
    IN_CHECKOUT_MOVE.with(|active| {
        if active.get() {
            record_checkout_move_git_tree_read();
        }
    });
}

#[cfg(test)]
fn take_tree_budget_reads() -> usize {
    TREE_BUDGET_READS.with(|count| count.replace(0))
}

#[cfg(test)]
fn record_checkout_move_git_tree_read() {
    CHECKOUT_MOVE_GIT_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_checkout_move_git_tree_reads() -> usize {
    CHECKOUT_MOVE_GIT_TREE_READS.with(|count| count.replace(0))
}

#[cfg(test)]
fn record_checkout_move_ord_tree_load() {
    CHECKOUT_MOVE_ORD_TREE_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_checkout_move_ord_tree_loads() -> usize {
    CHECKOUT_MOVE_ORD_TREE_LOADS.with(|count| count.replace(0))
}

#[cfg(test)]
fn record_flatten_tree_call() {
    FLATTEN_TREE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_flatten_tree_calls() -> usize {
    FLATTEN_TREE_CALLS.with(|count| count.replace(0))
}

#[cfg(test)]
struct CheckoutMoveScope(bool);

#[cfg(test)]
impl CheckoutMoveScope {
    fn enter() -> Self {
        let prev = IN_CHECKOUT_MOVE.with(|active| active.replace(true));
        Self(prev)
    }
}

#[cfg(test)]
impl Drop for CheckoutMoveScope {
    fn drop(&mut self) {
        IN_CHECKOUT_MOVE.with(|active| active.set(self.0));
    }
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

fn is_supported_git_mode(mode: u64) -> bool {
    matches!(
        mode,
        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
    )
}

#[allow(clippy::too_many_arguments)]
fn convert_git_file(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    attrs: &Attributes,
    reader: &mut CatFile,
    scratch: &mut AttributeScratch,
    path: &[u8],
    entry_id: &GitId,
) -> Result<ObjectId, CliError> {
    let blob = object(reader, entry_id, GitObjectType::Blob)?;
    let attrs_for_path = attrs.for_path(path)?;
    let bytes = match convert::smudge(&attrs_for_path, cfg, &blob)? {
        Smudged::Bytes(bytes) => bytes,
        Smudged::AskGit => convert::smudge_with_attributes(git, scratch, attrs, path, entry_id)?,
    };
    Ok(store_file(
        repo.store(),
        repo.config().hash,
        &bytes,
        &ChunkerParams::default(),
    )?)
}

#[allow(clippy::too_many_arguments)]
fn convert_git_leaf(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    attrs: &Attributes,
    reader: &mut CatFile,
    scratch: &mut AttributeScratch,
    path: &[u8],
    entry: &super::objects::GitTreeEntry,
) -> Result<TreeEntry, CliError> {
    match entry.mode {
        0o100644 | 0o100664 | 0o100755 => {
            let kind = if entry.mode == 0o100755 {
                EntryKind::Executable
            } else {
                EntryKind::File
            };
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind,
                target: convert_git_file(repo, git, cfg, attrs, reader, scratch, path, &entry.id)?,
            })
        }
        0o120000 => {
            let blob = object(reader, &entry.id, GitObjectType::Blob)?;
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind: EntryKind::Symlink,
                target: store_blob(repo.store(), &blob)?,
            })
        }
        0o160000 => {
            let link = GitLink {
                id: entry.id.clone(),
            };
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind: EntryKind::Submodule,
                target: store(repo, &link)?,
            })
        }
        _ => Err(CliError::GitData("unsupported mode in Git tree")),
    }
}

struct Conversion<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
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

    fn convert_leaf(
        &mut self,
        path: &[u8],
        entry: &super::objects::GitTreeEntry,
    ) -> Result<TreeEntry, CliError> {
        convert_git_leaf(
            self.repo,
            self.git,
            self.cfg,
            self.attrs,
            self.reader,
            &mut self.scratch,
            path,
            entry,
        )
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
        let root = self.enter_directory(
            &mut budget,
            None,
            tree_id,
            prefix.to_vec(),
            initial_depth,
            parent_git,
            parent_sor,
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
                    let supported = is_supported_git_mode(entry.mode);
                    if !valid || !supported {
                        self.foreign(path, entry.mode, entry.id, commit);
                        continue;
                    }
                    let parent_entry = frame.parent_git_entries.get(&entry.name);
                    let parent_sor_entry = frame.parent_sor_tree.get(&entry.name);
                    if parent_entry.is_some_and(|(mode, id)| *mode == entry.mode && *id == entry.id)
                    {
                        if let Some(parent_sor_entry) = parent_sor_entry {
                            if entry.mode == 0o040000 {
                                self.carry_foreign(&path, commit);
                            }
                            frame.converted.push(parent_sor_entry.clone());
                            continue;
                        }
                    }
                    if entry.mode == 0o040000 {
                        let child_parent_git = parent_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        let child_parent_sor = parent_sor_entry
                            .filter(|entry| entry.kind == EntryKind::Directory)
                            .map(|entry| entry.target.clone());
                        next_child = Some((
                            entry.name,
                            entry.id,
                            path,
                            frame.depth.saturating_add(1),
                            child_parent_git,
                            child_parent_sor,
                        ));
                        break;
                    }
                    let converted_entry = self.convert_leaf(&path, &entry)?;
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((name, id, path, depth, child_parent_git, child_parent_sor)) = next_child {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &id,
                    path,
                    depth,
                    child_parent_git.as_ref(),
                    child_parent_sor.as_ref(),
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
    entries: std::vec::IntoIter<super::objects::GitTreeEntry>,
    parent_git_entries: HashMap<Vec<u8>, (u64, GitId)>,
    parent_sor_tree: Tree,
    converted: Vec<TreeEntry>,
}

#[cfg(test)]
#[derive(Default)]
struct GitTreeShape {
    leaves: BTreeMap<Vec<u8>, (u64, GitId)>,
    /// Directories whose representable Git entries are all foreign or absent.
    /// Conversion still puts such a directory in the ord Tree, so the checkout
    /// overlay has to carry it even though no leaf path names it.
    empty_dirs: BTreeSet<Vec<u8>>,
}

#[cfg(test)]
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

struct CheckoutMove<'a> {
    old_commit: Option<&'a GitId>,
    new_commit: &'a GitId,
    old_working_tree: &'a ObjectId,
    fallback_tree: &'a ObjectId,
}

enum MoveOutcome {
    Tree(ObjectId),
    MissingOldTree,
}

struct PendingMoveEntry {
    name: Vec<u8>,
    old_git: Option<super::objects::GitTreeEntry>,
    new_git: Option<super::objects::GitTreeEntry>,
    old_wc: Option<TreeEntry>,
}

struct MoveFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    old_wc_id: Option<ObjectId>,
    old_wc_entries: Option<Vec<TreeEntry>>,
    /// If the parent had a local-only non-directory entry at `parent_name`,
    /// keep it here until we know whether this directory contains any updated
    /// target leaf. If `!has_updated_target`, the local entry wins.
    old_wc_leaf_on_conflict: Option<TreeEntry>,
    new_git_present: bool,
    new_git_has_representable: bool,
    has_updated_target: bool,
    need_updated_target: bool,
    pending: std::vec::IntoIter<PendingMoveEntry>,
    out_entries: Vec<TreeEntry>,
}

struct ChildMoveStep {
    name: Vec<u8>,
    path: Vec<u8>,
    depth: usize,
    old_git: Option<GitId>,
    new_git: Option<GitId>,
    old_wc: Option<ObjectId>,
    old_wc_leaf_on_conflict: Option<TreeEntry>,
    need_updated_target: bool,
}

struct MoveCheckout<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    reader: &'a mut CatFile,
    budget_cache: &'a mut TreeBudgetCache,
    empty_tree: &'a ObjectId,
    new_commit: &'a GitId,
    scratch: AttributeScratch,
    old_budget: TreeBudget,
    new_budget: TreeBudget,
    wc_budget: TreeBudget,
    warnings: Vec<String>,
}

impl MoveCheckout<'_> {
    fn maybe_warn_foreign(&mut self, path: &[u8]) {
        if let Some(warning) = foreign_warning(path, self.new_commit) {
            self.warnings.push(warning);
        }
    }

    /// Checks whether a foreign (invalid-name) Git directory contains at least
    /// one leaf that differs from `old_dir`. Only called when an ancestor in
    /// `old_working_tree` is a local-only non-directory entry whose conflict
    /// decision depends on whether `new_dir` has any updated target leaf.
    fn foreign_dir_has_updated_leaf(
        &mut self,
        old_dir: Option<GitId>,
        new_dir: GitId,
        depth: usize,
        prefix_len: usize,
    ) -> Result<Option<bool>, CliError> {
        let mut work = vec![(old_dir, new_dir, depth, prefix_len)];
        while let Some((old_id, new_id, d, p_len)) = work.pop() {
            if old_id.as_ref() == Some(&new_id) {
                continue;
            }
            self.new_budget.check_depth(d)?;
            #[cfg(test)]
            record_checkout_move_git_tree_read();
            let new_body = object(self.reader, &new_id, GitObjectType::Tree)?;
            let new_entries = parse_tree(self.cfg.object_format, &new_body)?;
            self.new_budget
                .enter_raw(d, p_len, new_entries.iter().map(|e| e.name.len()))?;

            let old_map: HashMap<Vec<u8>, (u64, GitId)> = if let Some(oid) = old_id {
                self.old_budget.check_depth(d)?;
                #[cfg(test)]
                record_checkout_move_git_tree_read();
                match read_optional_git_tree(self.reader, self.cfg.object_format, &oid)? {
                    OptionalTree::Missing => return Ok(None),
                    OptionalTree::Present(old_entries) => {
                        self.old_budget.enter_raw(
                            d,
                            p_len,
                            old_entries.iter().map(|e| e.name.len()),
                        )?;
                        old_entries
                            .into_iter()
                            .map(|e| (e.name, (e.mode, e.id)))
                            .collect()
                    }
                }
            } else {
                HashMap::new()
            };

            let child_depth = d.saturating_add(1);
            let sep_len = p_len.saturating_add(usize::from(p_len > 0));
            for entry in new_entries {
                let old_entry = old_map.get(&entry.name);
                if entry.mode == 0o040000 {
                    let child_old = old_entry
                        .filter(|(m, _)| *m == 0o040000)
                        .map(|(_, id)| id.clone());
                    if child_old.as_ref() != Some(&entry.id) {
                        work.push((
                            child_old,
                            entry.id,
                            child_depth,
                            sep_len.saturating_add(entry.name.len()),
                        ));
                    }
                } else if old_entry != Some(&(entry.mode, entry.id)) {
                    return Ok(Some(true));
                }
            }
        }
        Ok(Some(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_dir(
        &mut self,
        parent_name: Option<Vec<u8>>,
        prefix: Vec<u8>,
        depth: usize,
        old_git: Option<GitId>,
        new_git: Option<GitId>,
        old_wc: Option<ObjectId>,
        old_wc_leaf_on_conflict: Option<TreeEntry>,
        need_updated_target: bool,
    ) -> Result<Option<MoveFrame>, CliError> {
        let new_git_present = new_git.is_some();
        let new_entries = if let Some(ref new_id) = new_git {
            if old_git.is_none() {
                validate_git_tree_budget(
                    self.reader,
                    self.cfg.object_format,
                    new_id,
                    &prefix,
                    true,
                    self.budget_cache,
                )?;
            }
            self.new_budget.check_depth(depth)?;
            #[cfg(test)]
            record_checkout_move_git_tree_read();
            let body = object(self.reader, new_id, GitObjectType::Tree)?;
            let entries = parse_tree(self.cfg.object_format, &body)?;
            self.new_budget
                .enter_raw(depth, prefix.len(), entries.iter().map(|e| e.name.len()))?;
            entries
        } else {
            Vec::new()
        };

        let new_git_has_representable = new_entries
            .iter()
            .any(|e| check_entry_name(&e.name).is_ok() && is_supported_git_mode(e.mode));

        let old_entries = match (&old_git, &new_git) {
            (Some(old_id), Some(new_id)) if old_id == new_id => new_entries
                .iter()
                .map(|e| super::objects::GitTreeEntry {
                    mode: e.mode,
                    name: e.name.clone(),
                    id: e.id.clone(),
                })
                .collect(),
            (Some(old_id), _) => {
                self.old_budget.check_depth(depth)?;
                #[cfg(test)]
                record_checkout_move_git_tree_read();
                match read_optional_git_tree(self.reader, self.cfg.object_format, old_id)? {
                    OptionalTree::Missing => return Ok(None),
                    OptionalTree::Present(entries) => {
                        self.old_budget.enter_raw(
                            depth,
                            prefix.len(),
                            entries.iter().map(|e| e.name.len()),
                        )?;
                        entries
                    }
                }
            }
            (None, _) => Vec::new(),
        };

        let old_wc_entries = if let Some(ref wc_id) = old_wc {
            #[cfg(test)]
            record_checkout_move_ord_tree_load();
            let wc_tree: Tree = load(self.repo, wc_id)?;
            self.wc_budget.enter(&wc_tree, &prefix)?;
            Some(wc_tree.entries().to_vec())
        } else {
            None
        };

        #[derive(Default)]
        struct MergedMoveEntry {
            old_git: Option<super::objects::GitTreeEntry>,
            new_git: Option<super::objects::GitTreeEntry>,
            old_wc: Option<TreeEntry>,
        }

        let mut merged: BTreeMap<Vec<u8>, MergedMoveEntry> = BTreeMap::new();
        for entry in old_entries {
            let name = entry.name.clone();
            merged.entry(name).or_default().old_git = Some(entry);
        }
        for entry in new_entries {
            let name = entry.name.clone();
            merged.entry(name).or_default().new_git = Some(entry);
        }
        if let Some(ref wc_list) = old_wc_entries {
            for entry in wc_list {
                merged.entry(entry.name.clone()).or_default().old_wc = Some(entry.clone());
            }
        }

        let pending: Vec<PendingMoveEntry> = merged
            .into_iter()
            .map(|(name, slot)| PendingMoveEntry {
                name,
                old_git: slot.old_git,
                new_git: slot.new_git,
                old_wc: slot.old_wc,
            })
            .collect();

        Ok(Some(MoveFrame {
            parent_name,
            prefix,
            depth,
            old_wc_id: old_wc,
            old_wc_entries,
            old_wc_leaf_on_conflict,
            new_git_present,
            new_git_has_representable,
            has_updated_target: false,
            need_updated_target,
            pending: pending.into_iter(),
            out_entries: Vec::new(),
        }))
    }

    fn run(
        &mut self,
        old_git_tree: Option<GitId>,
        new_git_tree: GitId,
        old_working_tree: ObjectId,
    ) -> Result<MoveOutcome, CliError> {
        let Some(root) = self.enter_dir(
            None,
            Vec::new(),
            0,
            old_git_tree,
            Some(new_git_tree),
            Some(old_working_tree),
            None,
            false,
        )?
        else {
            return Ok(MoveOutcome::MissingOldTree);
        };
        let mut stack = vec![root];

        loop {
            let mut next_child: Option<ChildMoveStep> = None;
            let mut missing_old_tree = false;

            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty move checkout stack"));
                };
                for item in frame.pending.by_ref() {
                    let path = join(&frame.prefix, &item.name);
                    let valid_name = check_entry_name(&item.name).is_ok();

                    if !valid_name {
                        if let Some(new_e) = item.new_git {
                            self.maybe_warn_foreign(&path);
                            if frame.need_updated_target && !frame.has_updated_target {
                                let same = item
                                    .old_git
                                    .as_ref()
                                    .is_some_and(|o| o.mode == new_e.mode && o.id == new_e.id);
                                if !same {
                                    if new_e.mode == 0o040000 {
                                        let old_dir = item
                                            .old_git
                                            .filter(|o| o.mode == 0o040000)
                                            .map(|o| o.id);
                                        match self.foreign_dir_has_updated_leaf(
                                            old_dir,
                                            new_e.id,
                                            frame.depth.saturating_add(1),
                                            path.len(),
                                        )? {
                                            None => {
                                                missing_old_tree = true;
                                                break;
                                            }
                                            Some(true) => frame.has_updated_target = true,
                                            Some(false) => {}
                                        }
                                    } else {
                                        frame.has_updated_target = true;
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    let old_is_dir = item.old_git.as_ref().is_some_and(|e| e.mode == 0o040000);
                    let new_is_dir = item.new_git.as_ref().is_some_and(|e| e.mode == 0o040000);

                    match (item.old_git, item.new_git) {
                        // Case 1: local-only entry in old_working_tree.
                        (None, None) => {
                            if let Some(wc_e) = item.old_wc {
                                if wc_e.kind != EntryKind::Directory
                                    || wc_e.target != *self.empty_tree
                                {
                                    frame.out_entries.push(wc_e);
                                }
                            }
                        }

                        // Case 2: new Git leaf added.
                        (None, Some(new_e)) if !new_is_dir => {
                            frame.has_updated_target = true;
                            if is_supported_git_mode(new_e.mode) {
                                let converted = convert_git_leaf(
                                    self.repo,
                                    self.git,
                                    self.cfg,
                                    self.attrs,
                                    self.reader,
                                    &mut self.scratch,
                                    &path,
                                    &new_e,
                                )?;
                                frame.out_entries.push(converted);
                            } else {
                                self.maybe_warn_foreign(&path);
                            }
                        }

                        // Case 3: new Git directory added.
                        (None, Some(new_e)) => {
                            let (wc_dir, wc_leaf) = match item.old_wc {
                                Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                    (Some(wc_e.target), None)
                                }
                                Some(wc_e) => (None, Some(wc_e)),
                                None => (None, None),
                            };
                            let need = frame.need_updated_target || wc_leaf.is_some();
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: None,
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                old_wc_leaf_on_conflict: wc_leaf,
                                need_updated_target: need,
                            });
                            break;
                        }

                        // Case 4: Git leaf deleted.
                        (Some(_), None) if !old_is_dir => {
                            // Keep a local directory that replaced the deleted Git file.
                            if let Some(wc_e) = item.old_wc {
                                if wc_e.kind == EntryKind::Directory
                                    && wc_e.target != *self.empty_tree
                                {
                                    frame.out_entries.push(wc_e);
                                }
                            }
                        }

                        // Case 5: Git leaf -> Git leaf.
                        (Some(old_e), Some(new_e)) if !old_is_dir && !new_is_dir => {
                            if old_e.mode == new_e.mode && old_e.id == new_e.id {
                                // Unchanged leaf: preserve old_working_tree entry as-is.
                                if let Some(wc_e) = item.old_wc {
                                    if wc_e.kind != EntryKind::Directory
                                        || wc_e.target != *self.empty_tree
                                    {
                                        frame.out_entries.push(wc_e);
                                    }
                                }
                            } else {
                                // Changed leaf: replace any old_working_tree entry.
                                frame.has_updated_target = true;
                                if is_supported_git_mode(new_e.mode) {
                                    let converted = convert_git_leaf(
                                        self.repo,
                                        self.git,
                                        self.cfg,
                                        self.attrs,
                                        self.reader,
                                        &mut self.scratch,
                                        &path,
                                        &new_e,
                                    )?;
                                    frame.out_entries.push(converted);
                                } else {
                                    self.maybe_warn_foreign(&path);
                                }
                            }
                        }

                        // Case 6: Git leaf -> Git directory.
                        (Some(_), Some(new_e)) if !old_is_dir && new_is_dir => {
                            // Old Git leaf was removed, so any old_wc leaf at `path` is removed.
                            let wc_dir = item
                                .old_wc
                                .filter(|e| e.kind == EntryKind::Directory)
                                .map(|e| e.target);
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: None,
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                old_wc_leaf_on_conflict: None,
                                need_updated_target: frame.need_updated_target,
                            });
                            break;
                        }

                        // Case 7: Git directory deleted.
                        (Some(old_e), None) => match item.old_wc {
                            Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                next_child = Some(ChildMoveStep {
                                    name: item.name,
                                    path,
                                    depth: frame.depth.saturating_add(1),
                                    old_git: Some(old_e.id),
                                    new_git: None,
                                    old_wc: Some(wc_e.target),
                                    old_wc_leaf_on_conflict: None,
                                    need_updated_target: false,
                                });
                                break;
                            }
                            Some(wc_e) => {
                                // Local-only non-directory at a deleted Git directory path: keep.
                                frame.out_entries.push(wc_e);
                            }
                            None => {}
                        },

                        // Case 8: Git directory -> Git leaf.
                        (Some(_), Some(new_e)) if old_is_dir && !new_is_dir => {
                            frame.has_updated_target = true;
                            if is_supported_git_mode(new_e.mode) {
                                let converted = convert_git_leaf(
                                    self.repo,
                                    self.git,
                                    self.cfg,
                                    self.attrs,
                                    self.reader,
                                    &mut self.scratch,
                                    &path,
                                    &new_e,
                                )?;
                                frame.out_entries.push(converted);
                            } else {
                                self.maybe_warn_foreign(&path);
                            }
                        }

                        // Case 9: Git directory -> Git directory.
                        (Some(old_e), Some(new_e)) => {
                            if old_e.id == new_e.id {
                                if let Some(wc_e) = item.old_wc {
                                    // Unchanged Git subtree with an existing working-copy entry:
                                    // reuse directly with zero Git reads and zero Ord tree loads.
                                    frame.out_entries.push(wc_e);
                                    continue;
                                }
                                // Working copy lacks this directory; descend only to preserve
                                // any empty-directory markers for all-foreign subtrees.
                                next_child = Some(ChildMoveStep {
                                    name: item.name,
                                    path,
                                    depth: frame.depth.saturating_add(1),
                                    old_git: Some(old_e.id),
                                    new_git: Some(new_e.id),
                                    old_wc: None,
                                    old_wc_leaf_on_conflict: None,
                                    need_updated_target: false,
                                });
                                break;
                            }
                            let (wc_dir, wc_leaf) = match item.old_wc {
                                Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                    (Some(wc_e.target), None)
                                }
                                Some(wc_e) => (None, Some(wc_e)),
                                None => (None, None),
                            };
                            let need = frame.need_updated_target || wc_leaf.is_some();
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: Some(old_e.id),
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                old_wc_leaf_on_conflict: wc_leaf,
                                need_updated_target: need,
                            });
                            break;
                        }
                    }
                }
            }

            if missing_old_tree {
                return Ok(MoveOutcome::MissingOldTree);
            }

            if let Some(child) = next_child {
                let Some(child_frame) = self.enter_dir(
                    Some(child.name),
                    child.path,
                    child.depth,
                    child.old_git,
                    child.new_git,
                    child.old_wc,
                    child.old_wc_leaf_on_conflict,
                    child.need_updated_target,
                )?
                else {
                    return Ok(MoveOutcome::MissingOldTree);
                };
                stack.push(child_frame);
                continue;
            }

            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty move checkout stack"));
            };
            frame.out_entries.sort_by(|a, b| a.name.cmp(&b.name));

            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing directory entry name"))?;
                let child_tree = if !frame.out_entries.is_empty() {
                    if let (Some(wc_id), Some(wc_entries)) =
                        (frame.old_wc_id.as_ref(), frame.old_wc_entries.as_ref())
                    {
                        if *wc_entries == frame.out_entries {
                            Some(wc_id.clone())
                        } else {
                            Some(store(self.repo, &Tree::new(frame.out_entries)?)?)
                        }
                    } else {
                        Some(store(self.repo, &Tree::new(frame.out_entries)?)?)
                    }
                } else if frame.new_git_present && !frame.new_git_has_representable {
                    Some(self.empty_tree.clone())
                } else {
                    None
                };

                if let Some(wc_leaf) = frame.old_wc_leaf_on_conflict {
                    if frame.has_updated_target {
                        parent.has_updated_target = true;
                        if let Some(target) = child_tree {
                            parent.out_entries.push(TreeEntry {
                                name,
                                kind: EntryKind::Directory,
                                target,
                            });
                        }
                    } else {
                        parent.out_entries.push(wc_leaf);
                    }
                } else {
                    parent.has_updated_target |= frame.has_updated_target;
                    if let Some(target) = child_tree {
                        parent.out_entries.push(TreeEntry {
                            name,
                            kind: EntryKind::Directory,
                            target,
                        });
                    }
                }
            } else {
                let root_target = if let (Some(wc_id), Some(wc_entries)) =
                    (frame.old_wc_id.as_ref(), frame.old_wc_entries.as_ref())
                {
                    if *wc_entries == frame.out_entries {
                        wc_id.clone()
                    } else {
                        store(self.repo, &Tree::new(frame.out_entries)?)?
                    }
                } else {
                    store(self.repo, &Tree::new(frame.out_entries)?)?
                };
                return Ok(MoveOutcome::Tree(root_target));
            }
        }
    }
}

/// Builds the exact tree a Git checkout from `old_commit` to `new_commit`
/// leaves behind via a structural three-way directory diff over
/// `(old_git_tree, new_git_tree, old_working_tree)`. Unchanged subtrees reuse
/// their existing Ordinality `ObjectId` directly without reading Git or
/// Ordinality child trees; only changed or newly added entries are converted.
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
    #[cfg(test)]
    let _scope = CheckoutMoveScope::enter();

    let old_git_tree = match checkout.old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_root_tree(reader, commit)? else {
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
    let probe = match attribute_probe_tree_inner(
        repo,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        probe_cache,
        true,
    )? {
        ProbeOutcome::Tree(probe) => probe,
        ProbeOutcome::MissingParentTree => return Ok(checkout.fallback_tree.clone()),
    };
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg)?;
    let mut mover = MoveCheckout {
        repo,
        git,
        cfg,
        attrs: &attrs,
        reader,
        budget_cache,
        empty_tree,
        new_commit: checkout.new_commit,
        scratch: AttributeScratch::new(repo, cfg),
        old_budget: TreeBudget::default(),
        new_budget: TreeBudget::default(),
        wc_budget: TreeBudget::default(),
        warnings: Vec::new(),
    };
    match mover.run(old_git_tree, parsed.tree, checkout.old_working_tree.clone())? {
        MoveOutcome::Tree(tree) => {
            for warning in &mover.warnings {
                print_warning(warning);
            }
            Ok(tree)
        }
        MoveOutcome::MissingOldTree => Ok(checkout.fallback_tree.clone()),
    }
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

struct PendingProbeDir {
    name: Vec<u8>,
    tree_id: GitId,
    parent_git: Option<GitId>,
    parent_sor: Option<ObjectId>,
}

struct ProbeFrame {
    tree_id: GitId,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix_len: usize,
    stats: TreeStats,
    pruned: bool,
    converted: Vec<TreeEntry>,
    pending_dirs: Vec<PendingProbeDir>,
}

enum ProbeFrameOutcome {
    Frame(ProbeFrame),
    MissingParentTree,
}

enum ProbeOutcome {
    Tree(Option<ObjectId>),
    MissingParentTree,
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
    prefix_len: usize,
    allow_missing_parent: bool,
) -> Result<ProbeFrameOutcome, CliError> {
    #[cfg(test)]
    {
        record_attribute_probe_tree_read();
        if allow_missing_parent {
            record_checkout_move_git_tree_read();
        }
    }
    let body = object(reader, &tree_id, GitObjectType::Tree)?;
    let entries = parse_tree(format, &body)?;
    budget.enter_raw(
        depth,
        prefix_len,
        entries.iter().map(|entry| entry.name.len()),
    )?;
    let pruning_parent = parent_git.zip(parent_sor);
    let has_subdir = entries
        .iter()
        .any(|entry| entry.mode == 0o040000 && check_entry_name(&entry.name).is_ok());
    let parent_context = match (pruning_parent, has_subdir) {
        (Some((parent_git_id, parent_sor_id)), true) => {
            let parent_git_entries = if parent_git_id == &tree_id {
                None
            } else {
                #[cfg(test)]
                record_attribute_probe_tree_read();
                if allow_missing_parent {
                    #[cfg(test)]
                    record_checkout_move_git_tree_read();
                    match read_optional_git_tree(reader, format, parent_git_id)? {
                        OptionalTree::Present(entries) => Some(entries),
                        OptionalTree::Missing => return Ok(ProbeFrameOutcome::MissingParentTree),
                    }
                } else {
                    let parent_body = object(reader, parent_git_id, GitObjectType::Tree)?;
                    Some(parse_tree(format, &parent_body)?)
                }
            };
            #[cfg(test)]
            if allow_missing_parent {
                record_checkout_move_ord_tree_load();
            }
            let parent_sor_tree: Tree = load(repo, parent_sor_id)?;
            Some((parent_git_entries, parent_sor_tree))
        }
        _ => None,
    };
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
                pending_dirs.push(PendingProbeDir {
                    name: entry.name,
                    tree_id: entry.id,
                    parent_git: child_parent_git,
                    parent_sor: child_parent_sor,
                });
            }
            0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                stats.add_entry(entry.name.len(), None)?;
                let blob = object(reader, &entry.id, GitObjectType::Blob)?;
                let target = store_file(
                    repo.store(),
                    repo.config().hash,
                    &blob,
                    &ChunkerParams::default(),
                )?;
                converted.push(TreeEntry {
                    name: entry.name,
                    kind: if entry.mode == 0o100755 {
                        EntryKind::Executable
                    } else {
                        EntryKind::File
                    },
                    target,
                });
            }
            _ => {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
    }
    pending_dirs.reverse();
    Ok(ProbeFrameOutcome::Frame(ProbeFrame {
        tree_id,
        parent_name,
        depth,
        prefix_len,
        stats,
        pruned,
        converted,
        pending_dirs,
    }))
}

/// Stores the incoming commit's `.gitattributes` files in a Tree of their
/// directories, raw as Git stores them. This is only a probe for attribute
/// rules: ordinary blobs are neither read nor smudged here; the real
/// conversion below converts them under the incoming rules.
///
/// Subtrees unchanged relative to `(parent_git, parent_sor)` are skipped
/// because `Conversion::directory` skips them and `.gitattributes` rules only
/// apply to descendant paths. Full (unpruned) subtree probes are memoized by
/// Git tree ID in `cache`.
fn attribute_probe_tree(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
) -> Result<Option<ObjectId>, CliError> {
    match attribute_probe_tree_inner(
        repo, reader, format, tree_id, parent_git, parent_sor, cache, false,
    )? {
        ProbeOutcome::Tree(tree) => Ok(tree),
        ProbeOutcome::MissingParentTree => {
            Err(CliError::GitData("Git object is missing during import"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attribute_probe_tree_inner(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
    allow_missing_parent: bool,
) -> Result<ProbeOutcome, CliError> {
    let pruning_parent = parent_git.zip(parent_sor);
    if pruning_parent.is_none() {
        if let Some((cached, stats)) = cache.get(tree_id) {
            stats.check_at(0, 0)?;
            return Ok(ProbeOutcome::Tree(cached.clone()));
        }
    } else if let Some((None, stats)) = cache.get(tree_id) {
        stats.check_at(0, 0)?;
        return Ok(ProbeOutcome::Tree(None));
    }

    let mut budget = TreeBudget::default();
    let root = match enter_probe_frame(
        repo,
        reader,
        format,
        &mut budget,
        tree_id.clone(),
        parent_git,
        parent_sor,
        None,
        0,
        0,
        allow_missing_parent,
    )? {
        ProbeFrameOutcome::Frame(frame) => frame,
        ProbeFrameOutcome::MissingParentTree => return Ok(ProbeOutcome::MissingParentTree),
    };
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
                let child_pruning = child.parent_git.as_ref().zip(child.parent_sor.as_ref());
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
                    frame
                        .stats
                        .add_entry(child.name.len(), Some(*child_stats))?;
                    continue;
                }
                let sep_prefix_len = frame
                    .prefix_len
                    .saturating_add(usize::from(frame.prefix_len > 0));
                let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                next_child = Some((child, child_depth, child_prefix_len));
                break;
            }
        }
        if let Some((child, child_depth, child_prefix_len)) = next_child {
            let child_frame = match enter_probe_frame(
                repo,
                reader,
                format,
                &mut budget,
                child.tree_id,
                child.parent_git.as_ref(),
                child.parent_sor.as_ref(),
                Some(child.name),
                child_depth,
                child_prefix_len,
                allow_missing_parent,
            )? {
                ProbeFrameOutcome::Frame(frame) => frame,
                ProbeFrameOutcome::MissingParentTree => {
                    return Ok(ProbeOutcome::MissingParentTree);
                }
            };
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
            return Ok(ProbeOutcome::Tree(result));
        }
    }
}

fn flatten_tree(
    repo: &Repo,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    #[cfg(test)]
    record_flatten_tree_call();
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

fn is_special_path_state(state: &PathState) -> bool {
    matches!(
        state,
        PathState::Unmaterialized { .. }
            | PathState::Pending { .. }
            | PathState::ConflictWritten { .. }
    )
}

fn filter_wc_state(repo: &Repo, tree: &ObjectId) -> Result<(), CliError> {
    let mut state = WcState::load(repo)?;
    if !state
        .records
        .values()
        .any(|record| is_special_path_state(&record.state))
    {
        return Ok(());
    }
    let mut flat = BTreeMap::new();
    flatten_tree(repo, tree, b"", &mut flat)?;
    let before = state.records.len();
    state.records.retain(|path, record| {
        if is_special_path_state(&record.state) {
            flat.get(path) == record.state.entry().as_ref()
        } else {
            true
        }
    });
    if state.records.len() != before {
        state.save(repo)?;
    }
    Ok(())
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
        let attrs_tree = attribute_probe_tree(
            repo,
            &mut reader,
            cfg.object_format,
            &parsed.tree,
            parent_git_tree.as_ref(),
            parent_tree.as_ref(),
            &mut probe_cache,
        )?
        .unwrap_or_else(|| empty_tree.clone());
        let attrs = Attributes::from_tree(repo, &attrs_tree, cfg)?;
        let mut conversion = Conversion {
            repo,
            git,
            cfg,
            attrs: &attrs,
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
