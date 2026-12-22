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
    let mapping = super::mapping::load(repo, idx)?;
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
) -> Result<Option<(GitState, ImportSummary)>, CliError> {
    if !super::colocate::is_colocated(repo) {
        return Ok(None);
    }
    let mapping = super::mapping::load(repo, idx)?;
    let effective_sync = baseline.or_else(|| mapping.sync_point());
    let mut fast_fallback = None;
    if baseline.is_none() {
        if let Some(sync) = effective_sync {
            if let Some(bridge) = super::colocate::read_config(repo)? {
                match fast_files_state_with_mapping(repo, bridge.object_format, Some(&mapping)) {
                    FastFilesRead::State(state) => {
                        if same_state(&state, sync) {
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
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_warning(&format!(
                "Git bridge is off for this command ({}); install or repair Git 2.34 or newer, then run 'ord git sync'",
                unavailable.0
            ));
            return Ok(None);
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_warning(&format!(
                "Git bridge is off for this command: Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                escape(message.trim().as_bytes())
            ));
            return Ok(None);
        }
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
        return Ok(Some((state, ImportSummary::default())));
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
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
    Ok(Some((observed, summary)))
}

/// Imports Git-side changes using the command's signer.
pub fn import(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    import_impl(repo, idx, signer, None, None)?;
    Ok(())
}

/// Imports Git-side changes using the command's signer and returns a summary of
/// imported commits and parked refs.
pub fn import_with_summary(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<ImportSummary, CliError> {
    Ok(import_impl(repo, idx, signer, None, None)?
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
    import_impl(repo, idx, signer, baseline, None)?;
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
    import_impl(repo, idx, signer, baseline, publish)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::process::Command;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
    use pqvcs_kernel::history::{Change, EntryKind, View};

    use super::*;
    use crate::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
    use crate::ops::test_support::{fixture, init};
    use crate::wc::state::{WcRecord, WcState};

    fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
        let out = real_git(root, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut command = Command::new("git");
        crate::env::apply_to_command(&mut command);
        let mut child = command
            .current_dir(root)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn root(f: &crate::ops::test_support::Fixture) -> std::path::PathBuf {
        f._dir.0.clone()
    }

    fn init_git(f: &crate::ops::test_support::Fixture) {
        let root = root(f);
        git(&root, &["init", "-q"]);
        git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    }

    fn commit_empty(f: &crate::ops::test_support::Fixture, message: &str) -> String {
        let root = root(f);
        git(
            &root,
            &[
                "-c",
                "maintenance.auto=false",
                "commit",
                "--allow-empty",
                "-qm",
                message,
            ],
        );
        text(&git(&root, &["rev-parse", "HEAD"]))
    }

    fn text(bytes: &[u8]) -> String {
        std::str::from_utf8(bytes).unwrap().trim().to_string()
    }

    fn import_now(f: &mut crate::ops::test_support::Fixture) {
        import(&f.repo, &mut f.idx, &f.device).unwrap();
    }

    fn latest_sync(f: &crate::ops::test_support::Fixture) -> GitSyncRecord {
        let id = f.idx.git_syncs().last().unwrap();
        GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
    }

    fn object<T: Canonical>(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> T {
        T::decode(&f.repo.store().get(id).unwrap()).unwrap()
    }

    fn current_view(f: &crate::ops::test_support::Fixture) -> View {
        object(f, f.idx.current_view().unwrap())
    }

    fn change(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> Change {
        object(f, id)
    }

    fn flat(f: &crate::ops::test_support::Fixture, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let mut out = BTreeMap::new();
        flatten_tree(&f.repo, tree, b"", &mut out).unwrap();
        out
    }

    fn start_repo(name: &str) -> (crate::ops::test_support::Fixture, EnvGuard) {
        let _ = name;
        let mut f = fixture();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &f._dir.0);
        env.remove("ORD_GIT");
        init(&mut f);
        init_git(&f);
        (f, env)
    }

    fn save_repo_side(f: &mut crate::ops::test_support::Fixture, tag: u8) -> ObjectId {
        let parent = branch_revision(f, b"main");
        let tree = store(&f.repo, &Tree::empty()).unwrap();
        let tip = store(
            &f.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: vec![parent],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: format!("ord side {tag}\n").into_bytes(),
                time: 1,
            },
        )
        .unwrap();
        let wc = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(80); 16]),
                parents: vec![tip.clone()],
                predecessors: Vec::new(),
                tree,
                description: b"working copy\n".to_vec(),
                time: 1,
            },
        )
        .unwrap();
        let view = View::new(wc, vec![(b"main".to_vec(), tip.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), view.working_copy.clone()],
            None,
        )
        .unwrap();
        tip
    }

    fn save_repo_side_preserving_branches(
        f: &mut crate::ops::test_support::Fixture,
        tag: u8,
    ) -> ObjectId {
        let parent = branch_revision(f, b"main");
        let mut branches: Vec<(Vec<u8>, ObjectId)> = current_view(f)
            .branches()
            .iter()
            .map(|(name, revision)| (name.clone(), revision.clone()))
            .collect();
        let tree = store(&f.repo, &Tree::empty()).unwrap();
        let tip = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(40); 16]),
                parents: vec![parent],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: format!(
                    "ord side {tag}
"
                )
                .into_bytes(),
                time: 1,
            },
        )
        .unwrap();
        let wc = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(120); 16]),
                parents: vec![tip.clone()],
                predecessors: Vec::new(),
                tree,
                description: b"working copy
"
                .to_vec(),
                time: 1,
            },
        )
        .unwrap();
        for (name, revision) in &mut branches {
            if name == b"main" {
                *revision = tip.clone();
            }
        }
        let view = View::new(wc, branches).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), view.working_copy.clone()],
            None,
        )
        .unwrap();
        tip
    }

    #[test]
    fn import_limit_stops_at_boundary_commits() {
        let (mut f, mut env) = start_repo("limit");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        for message in ["c1", "c2", "c3", "c4"] {
            commit_empty(&f, message);
        }
        env.set(IMPORT_LIMIT_ENV, "2");
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 2);
        let records: Vec<GitCommitRecord> = sync.commits.iter().map(|id| object(&f, id)).collect();
        assert_eq!(
            hex::encode(records[0].id.bytes()),
            text(&git(&root(&f), &["rev-parse", "HEAD~1"]))
        );
        assert_eq!(
            hex::encode(records[1].id.bytes()),
            text(&git(&root(&f), &["rev-parse", "HEAD"]))
        );
        let older = change(&f, &records[0].revision);
        let newer = change(&f, &records[1].revision);
        assert!(
            older.parents.is_empty(),
            "commit beyond the limit is a boundary"
        );
        assert_eq!(newer.parents, vec![records[0].revision.clone()]);
    }

    fn commit_tree(f: &crate::ops::test_support::Fixture, parent: &str, message: &str) -> String {
        let root = root(f);
        let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
        text(&git(
            &root,
            &["commit-tree", &tree, "-p", parent, "-m", message],
        ))
    }

    fn branch_revision(f: &crate::ops::test_support::Fixture, branch: &[u8]) -> ObjectId {
        current_view(f)
            .branches()
            .iter()
            .find(|(name, _)| name == branch)
            .map(|(_, revision)| revision.clone())
            .unwrap()
    }

    fn mapped_git(f: &crate::ops::test_support::Fixture, revision: &ObjectId) -> String {
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
    }

    #[test]
    fn colocation_imports_a_tip_at_another_tips_parent() {
        let (mut f, _env) = start_repo("tip-at-parent");
        let root = root(&f);
        let parent = commit_empty(&f, "parent");
        // The walk visits roots in sorted order; make the child sort first so
        // it reaches `release`'s tip as an ancestor before `release` itself.
        let child = (0..)
            .map(|n| commit_tree(&f, &parent, &format!("child {n}")))
            .find(|child| *child < parent)
            .unwrap();
        git(&root, &["update-ref", "refs/heads/main", &child]);
        git(&root, &["update-ref", "refs/heads/release", &parent]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let main = branch_revision(&f, b"main");
        let release = branch_revision(&f, b"release");
        assert_eq!(mapped_git(&f, &main), child);
        assert_eq!(mapped_git(&f, &release), parent);
        assert_eq!(change(&f, &main).parents, vec![release]);
    }

    #[test]
    fn changed_tips_are_imported_before_ancestors_use_the_limit() {
        let (mut f, mut env) = start_repo("tips-before-ancestors");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let mut main = base.clone();
        let mut topic = base;
        for n in 0..3 {
            main = commit_tree(&f, &main, &format!("main {n}"));
            topic = commit_tree(&f, &topic, &format!("topic {n}"));
        }
        git(&root, &["update-ref", "refs/heads/main", &main]);
        git(&root, &["update-ref", "refs/heads/topic", &topic]);
        env.set(IMPORT_LIMIT_ENV, "3");
        import_now(&mut f);

        assert_eq!(latest_sync(&f).commits.len(), 3);
        assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), main);
        assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), topic);
    }

    #[test]
    fn shallow_fetch_imports_up_to_the_declared_boundary() {
        let (mut f, _env) = start_repo("shallow");
        let root = root(&f);
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        git(&source, &["init", "-q", "-b", "main"]);
        let commit = |message: &str| {
            git(
                &source,
                &[
                    "-c",
                    "maintenance.auto=false",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    message,
                ],
            );
            text(&git(&source, &["rev-parse", "HEAD"]))
        };
        commit("s1");
        let first = commit("s2");
        let url = format!("file://{}", source.display());
        git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
        git(&root, &["update-ref", "refs/heads/main", &first]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        commit("s3");
        let tip = commit("s4");
        git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
        git(&root, &["update-ref", "refs/heads/main", &tip]);
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(hex::encode(record.id.bytes()), tip);
        let parsed = parse_commit_body(record.id.format(), &record.body).unwrap();
        assert_eq!(parsed.parents.len(), 1, "the raw body keeps its parent");
        assert!(change(&f, &record.revision).parents.is_empty());
    }

    #[test]
    fn missing_parent_outside_a_shallow_boundary_still_fails() {
        let (mut f, _env) = start_repo("missing-parent");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let body = format!(
            "tree {tree}\nparent {}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\n\norphan\n",
            "1".repeat(40)
        );
        let commit = text(&git_stdin(
            &root,
            &[
                "hash-object",
                "-t",
                "commit",
                "-w",
                "--stdin",
                "--literally",
            ],
            body.as_bytes(),
        ));
        git(&root, &["update-ref", "refs/heads/main", &commit]);
        let error = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(error, CliError::GitData("Git commit is missing")),
            "{error:?}"
        );
    }

    #[test]
    fn replacement_refs_do_not_change_imported_commit_bodies() {
        let (mut f, _env) = start_repo("replace");
        let root = root(&f);
        fs::write(root.join(".gitattributes"), b"version.txt ident\n").unwrap();
        fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
        git(&root, &["add", ".gitattributes", "version.txt"]);
        let original = commit_empty(&f, "original");
        let original_blob = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let replacement = text(&git(&root, &["commit-tree", &tree, "-m", "replacement"]));
        assert_ne!(original, replacement);
        git(&root, &["replace", &original, &replacement]);
        let replacement_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"replacement blob\n",
        ));
        git(&root, &["replace", &original_blob, &replacement_blob]);
        let displayed = git(&root, &["cat-file", "commit", &original]);
        assert!(
            String::from_utf8_lossy(&displayed).contains("replacement"),
            "test setup did not make Git display the replacement"
        );

        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(hex::encode(record.id.bytes()), original);
        assert_eq!(
            pqvcs_kernel::git::git_object_id(
                record.id.format(),
                GitObjectType::Commit,
                &record.body,
            ),
            record.id
        );
        let body = String::from_utf8_lossy(&record.body);
        assert!(body.contains("original"), "{body}");
        assert!(!body.contains("replacement"), "{body}");
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        let version =
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"version.txt".as_slice()].target)
                .unwrap();
        assert_eq!(version, format!("$Id: {original_blob} $\n").into_bytes());
    }

    #[test]
    fn removed_required_filter_does_not_block_the_childs_import() {
        let (mut f, _env) = start_repo("obsolete-filter");
        let root = root(&f);
        fs::write(root.join(".gitattributes"), b"secret filter=reject\n").unwrap();
        fs::write(root.join("secret"), b"ciphertext\n").unwrap();
        git(&root, &["config", "filter.reject.clean", "cat"]);
        git(&root, &["config", "filter.reject.smudge", "cat"]);
        git(&root, &["config", "filter.reject.required", "true"]);
        git(&root, &["add", ".gitattributes", "secret"]);
        commit_empty(&f, "parent with required filter");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join(".gitattributes"), b"").unwrap();
        fs::write(root.join("secret"), b"plaintext\n").unwrap();
        git(&root, &["add", ".gitattributes", "secret"]);
        commit_empty(&f, "child removes the filter");
        git(&root, &["config", "filter.reject.smudge", "false"]);

        import_now(&mut f);
        let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        let secret =
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"secret".as_slice()].target)
                .unwrap();
        assert_eq!(secret, b"plaintext\n");
    }

    #[test]
    fn head_move_keeps_foreign_only_directories_in_the_working_copy_tree() {
        let (mut f, _env) = start_repo("head-move-foreign-dir");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"foreign bytes\n",
        ));
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob},docs/sor~1/data"),
            ],
        );
        commit_empty(&f, "foreign-only directory");
        git(&root, &["reset", "-q", "--hard", "HEAD"]);
        import_now(&mut f);

        let view = current_view(&f);
        let working = change(&f, &view.working_copy);
        let working_flat = flat(&f, &working.tree);
        let docs = working_flat
            .get(b"docs".as_slice())
            .expect("foreign-only docs directory");
        assert_eq!(docs.kind, EntryKind::Directory);
        let docs_tree: Tree = object(&f, &docs.target);
        assert!(docs_tree.entries().is_empty());
        let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
        assert!(
            scan.changed.is_none(),
            "foreign-only directory marker must not be shadowed by an empty snapshot"
        );

        fs::write(root.join(".gitignore"), b"/docs\n").unwrap();
        fs::remove_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs"), b"ignored replacement\n").unwrap();
        let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let (_, revision) = scan
            .changed
            .expect("the ignore rule itself is a working-copy change");
        let scanned = change(&f, &revision);
        let scanned_flat = flat(&f, &scanned.tree);
        assert_eq!(
            scanned_flat[b"docs".as_slice()].kind,
            EntryKind::Directory,
            "an ignored file replacing the marker must not become tracked"
        );
    }

    #[test]
    fn pruned_displaced_tip_does_not_block_the_head_move_import() {
        let (mut f, _env) = start_repo("head-move-pruned-tip");
        let root = root(&f);
        fs::write(root.join("note.txt"), b"first\n").unwrap();
        git(&root, &["add", "note.txt"]);
        let first = commit_empty(&f, "first");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        fs::write(root.join("note.txt"), b"second\n").unwrap();
        git(&root, &["add", "note.txt"]);
        let second = commit_empty(&f, "second");
        import_now(&mut f);

        git(&root, &["reset", "-q", "--hard", &first]);
        git(
            &root,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        let missing = real_git(&root, &["cat-file", "-e", &second]);
        assert!(!missing.status.success(), "git gc did not prune {second}");

        import_now(&mut f);
        let main = branch_revision(&f, b"main");
        let target = change(&f, &main);
        let view = current_view(&f);
        let working = change(&f, &view.working_copy);
        assert_eq!(working.tree, target.tree);
    }

    #[test]
    fn conversion_modes_submodules_foreign_entries_and_sor_warning() {
        let (mut f, _env) = start_repo("conversion");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        fs::write(root.join("exec"), b"#!/bin/sh\n").unwrap();
        git(&root, &["add", "exec"]);
        git(&root, &["update-index", "--chmod=+x", "exec"]);
        let blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"content",
        ));
        let link_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"target",
        ));
        let attrs_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"crlf.txt text eol=crlf\n",
        ));
        let lf_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"a\nb\n",
        ));
        for (mode, oid, path) in [
            ("100644", blob.as_str(), "file"),
            ("100644", attrs_blob.as_str(), ".gitattributes"),
            ("100644", lf_blob.as_str(), "crlf.txt"),
            ("100644", blob.as_str(), ".sor/in"),
            ("120000", link_blob.as_str(), "link"),
            ("160000", base.as_str(), "sub"),
        ] {
            git(
                &root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("{mode},{oid},{path}"),
                ],
            );
        }
        commit_empty(&f, "tip");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(record.origin, Origin::Observed);
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        assert_eq!(flat[b"file".as_slice()].kind, EntryKind::File);
        assert_eq!(flat[b"exec".as_slice()].kind, EntryKind::Executable);
        assert_eq!(flat[b"link".as_slice()].kind, EntryKind::Symlink);
        assert_eq!(flat[b"sub".as_slice()].kind, EntryKind::Submodule);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"crlf.txt".as_slice()].target)
                .unwrap(),
            b"a\r\nb\r\n"
        );
        let link: GitLink = object(&f, &flat[b"sub".as_slice()].target);
        assert_eq!(hex::encode(link.id.bytes()), base);
        assert!(!flat.contains_key(b".sor/in".as_slice()));
        assert_eq!(record.foreign_entries().len(), 1);
        assert_eq!(record.foreign_entries()[0].path, b".sor");
        let warning = foreign_warning(b".sor", &record.id).unwrap();
        assert!(warning.contains(".sor"));
        assert!(warning.contains(&hex::encode(record.id.bytes())));
    }

    #[test]
    fn reused_directories_keep_the_parents_foreign_entries() {
        let (mut f, _env) = start_repo("foreign-reuse");
        let root = root(&f);
        let readme = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"readme",
        ));
        let data = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"data",
        ));
        for (oid, path) in [
            (readme.as_str(), "docs/readme"),
            (data.as_str(), "docs/sor~1/data"),
        ] {
            git(
                &root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{oid},{path}"),
                ],
            );
        }
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let base: GitCommitRecord = object(&f, &latest_sync(&f).commits[0]);
        let docs_alias: Vec<Vec<u8>> = base
            .foreign_entries()
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        assert_eq!(docs_alias, vec![b"docs/sor~1".to_vec()]);

        fs::write(root.join("top"), b"top").unwrap();
        git(&root, &["add", "top"]);
        commit_empty(&f, "root file only");
        fs::write(root.join("other"), b"other").unwrap();
        git(&root, &["add", "other"]);
        commit_empty(&f, "another root file");
        import_now(&mut f);
        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 2);
        for id in &sync.commits {
            let record: GitCommitRecord = object(&f, id);
            assert_eq!(record.foreign_entries(), base.foreign_entries());
        }

        git(&root, &["rm", "-q", "--cached", "-r", "docs/sor~1"]);
        commit_empty(&f, "remove the alias");
        import_now(&mut f);
        let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
        assert!(record.foreign_entries().is_empty());
    }

    #[test]
    fn delegated_smudge_uses_the_imported_commits_attributes() {
        let (mut f, _env) = start_repo("smudge-attributes");
        let root = root(&f);
        fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
        git(&root, &["add", "version.txt"]);
        commit_empty(&f, "main");
        let version = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
        let attrs = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"version.txt ident\n",
        ));
        let listing =
            format!("100644 blob {attrs}\t.gitattributes\n100644 blob {version}\tversion.txt\n");
        let tree = text(&git_stdin(&root, &["mktree"], listing.as_bytes()));
        let release = text(&git(&root, &["commit-tree", &tree, "-m", "release"]));
        git(&root, &["update-ref", "refs/heads/release", &release]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let file = |branch: &[u8]| {
            let revision = current_view(&f)
                .branches()
                .iter()
                .find(|(name, _)| name == branch)
                .map(|(_, revision)| revision.clone())
                .unwrap();
            let tree = flat(&f, &change(&f, &revision).tree);
            pqvcs_kernel::chunk::read_file(f.repo.store(), &tree[b"version.txt".as_slice()].target)
                .unwrap()
        };
        assert_eq!(file(b"main"), b"$Id$\n");
        assert_eq!(file(b"release"), format!("$Id: {version} $\n").into_bytes());
        assert!(!f.repo.dir().join("git").join("attributes").exists());
    }

    #[test]
    fn change_id_comes_from_the_working_copy_then_a_valid_header_wins() {
        let (mut f, _env) = start_repo("change-id");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let wc_id = change(&f, &current_view(&f).working_copy).id;

        commit_empty(&f, "child");
        import_now(&mut f);
        let sync = latest_sync(&f);
        let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
        assert_eq!(change(&f, &record.revision).id, wc_id);

        let root = root(&f);
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let parent = text(&git(&root, &["rev-parse", "HEAD"]));
        let body = format!(
            "tree {tree}\nparent {parent}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\nsor-change {}\n\nheader wins\n",
            "z".repeat(32)
        );
        let commit = text(&git_stdin(
            &root,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            body.as_bytes(),
        ));
        git(&root, &["update-ref", "refs/heads/main", &commit]);
        import_now(&mut f);
        let sync = latest_sync(&f);
        let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
        assert_eq!(change(&f, &record.revision).id, ChangeId([0; 16]));
        assert_eq!(change(&f, &record.revision).time, 100_000);
    }

    #[test]
    fn wc_state_special_records_survive_only_entries_the_new_tree_shares() {
        let (mut f, _env) = start_repo("wc-state");
        let root = root(&f);
        fs::write(root.join("same"), b"same").unwrap();
        fs::write(root.join("changed"), b"before").unwrap();
        git(&root, &["add", "same", "changed"]);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let working = change(&f, &current_view(&f).working_copy);
        let parent = change(&f, &working.parents[0]);
        let before = flat(&f, &parent.tree);
        let mut state = WcState::new(1);
        for path in [b"same".as_slice(), b"changed".as_slice()] {
            state.records.insert(
                path.to_vec(),
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: before[path].clone(),
                        reason: b"test".to_vec(),
                    },
                    size: 1,
                    mtime_ns: 1,
                },
            );
        }
        state.save(&f.repo).unwrap();

        fs::write(root.join("changed"), b"after").unwrap();
        git(&root, &["add", "changed"]);
        commit_empty(&f, "move head");
        import_now(&mut f);
        let state = WcState::load(&f.repo).unwrap();
        assert!(state.records.contains_key(b"same".as_slice()));
        assert!(!state.records.contains_key(b"changed".as_slice()));
    }

    #[test]
    fn equal_observed_state_records_nothing_and_does_not_start_git() {
        let (mut f, mut env) = start_repo("no-process");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let operations = f.idx.ops().len();
        let marker = root(&f).join("git-started");
        let unix = format!(
            "#!/bin/sh\necho started >> '{}'\nexit 1\n",
            marker.display()
        );
        let windows = format!(
            "@echo off\r\necho started>>\"{}\"\r\nexit /b 1\r\n",
            marker.display()
        );
        let fake = fake_git(&root(&f), "git-no-start", &unix, &windows);
        env.set("ORD_GIT", &fake);
        import_now(&mut f);
        assert_eq!(f.idx.ops().len(), operations);
        assert!(
            !marker.exists(),
            "import started Git although nothing changed"
        );
    }
    #[test]
    fn drift_parks_the_git_side_and_export_names_it() {
        let (mut f, _env) = start_repo("drift-parks");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let git_side = commit_empty(&f, "git side");
        let sor_side = save_repo_side(&mut f, 41);

        import_now(&mut f);

        let view = current_view(&f);
        assert_eq!(
            view.branches()
                .iter()
                .find(|(name, _)| name == b"main")
                .map(|(_, revision)| revision),
            Some(&sor_side)
        );
        let parked_revision = branch_revision(&f, b"parked:main:1");
        assert_eq!(mapped_git(&f, &parked_revision), git_side);
        assert!(
            view.branches()
                .iter()
                .all(|(name, _)| name != b"parked:HEAD:1"),
            "the parked branch reaches the Git-side HEAD commit"
        );

        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
        assert_eq!(
            text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
            git_side
        );
        assert_eq!(
            mapped_git(&f, &branch_revision(&f, b"main")),
            text(&git(&root, &["rev-parse", "refs/heads/main"]))
        );
    }

    #[test]
    fn deleting_the_only_park_does_not_hide_drift_to_its_commit() {
        let (mut f, _env) = start_repo("deleted-park-drift");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let git_side = commit_empty(&f, "git side");
        save_repo_side(&mut f, 51);
        import_now(&mut f);
        // Use enough equivalent parks that the old unordered iteration is
        // overwhelmingly likely to leave at least one of them after `main`.
        // A single park makes the old failure depend entirely on HashSet's
        // randomized iteration order.
        for n in 2..=64 {
            git(
                &root,
                &[
                    "update-ref",
                    &format!("refs/sor/parked/main/{n}"),
                    &git_side,
                ],
            );
        }
        import_now(&mut f);
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
        assert_eq!(
            text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
            git_side
        );

        save_repo_side_preserving_branches(&mut f, 52);
        git(&root, &["update-ref", "refs/heads/main", &git_side]);
        for n in 1..=64 {
            git(
                &root,
                &["update-ref", "-d", &format!("refs/sor/parked/main/{n}")],
            );
        }
        import_now(&mut f);

        let view = current_view(&f);
        for n in 1..=16 {
            let branch = format!("parked:main:{n}").into_bytes();
            assert!(
                view.branches().iter().all(|(name, _)| name != &branch),
                "the deleted parked ref's branch is still removed"
            );
        }
        let parked_revision = branch_revision(&f, b"parked:main:65");
        assert_eq!(
            mapped_git(&f, &parked_revision),
            git_side,
            "the displaced Git commit gets a fresh park after its only old park is deleted"
        );
    }

    #[test]
    fn deleting_a_parked_ref_removes_only_its_branch() {
        let (mut f, _env) = start_repo("delete-parked");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        commit_empty(&f, "git side");
        save_repo_side(&mut f, 42);
        import_now(&mut f);
        let parked_revision = branch_revision(&f, b"parked:main:1");
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();

        git(&root, &["update-ref", "-d", "refs/sor/parked/main/1"]);
        import_now(&mut f);

        assert!(current_view(&f)
            .branches()
            .iter()
            .all(|(name, _)| name != b"parked:main:1"));
        let _: Change = object(&f, &parked_revision);
    }

    #[test]
    fn detached_head_drift_parks_a_commit_no_branch_reaches() {
        let (mut f, _env) = start_repo("head-drift");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        save_repo_side(&mut f, 43);
        let detached = commit_tree(&f, &base, "detached git side");
        git(&root, &["checkout", "-q", "--detach", &detached]);

        import_now(&mut f);

        let parked_revision = branch_revision(&f, b"parked:HEAD:1");
        assert_eq!(mapped_git(&f, &parked_revision), detached);
    }

    #[test]
    fn revision_reachability_follows_only_first_class_parents() {
        let f = fixture();
        let parent_change = Change {
            id: ChangeId([90; 16]),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: store(&f.repo, &Tree::empty()).unwrap(),
            description: b"parent".to_vec(),
            time: 0,
        };
        let parent = store(&f.repo, &parent_change).unwrap();
        let child = store(
            &f.repo,
            &Change {
                id: ChangeId([91; 16]),
                parents: vec![parent.clone()],
                predecessors: Vec::new(),
                tree: parent_change.tree.clone(),
                description: b"child".to_vec(),
                time: 0,
            },
        )
        .unwrap();
        let unrelated = store(
            &f.repo,
            &Change {
                id: ChangeId([92; 16]),
                parents: Vec::new(),
                predecessors: vec![parent.clone()],
                tree: parent_change.tree,
                description: b"predecessor is not ancestry".to_vec(),
                time: 0,
            },
        )
        .unwrap();
        assert!(revision_reaches(&f.repo, &child, &parent).unwrap());
        assert!(!revision_reaches(&f.repo, &unrelated, &parent).unwrap());
        assert!(revision_reaches(&f.repo, &parent, &parent).unwrap());
    }

    fn parse_git_id(hex_str: &str) -> GitId {
        let bytes = hex::decode(hex_str.trim()).unwrap();
        GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
    }

    fn build_shared_subtree_dag(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
        let blob_hex = text(&git_stdin(
            root,
            &["hash-object", "-w", "--stdin"],
            b"marker\n",
        ));
        let mut tree_hex = text(&git_stdin(
            root,
            &["mktree"],
            format!("100644 blob {blob_hex}\tf.txt\n").as_bytes(),
        ));
        for _ in 0..levels {
            tree_hex = text(&git_stdin(
                root,
                &["mktree"],
                format!("040000 tree {tree_hex}\ta\n040000 tree {tree_hex}\tb\n").as_bytes(),
            ));
        }
        let commit_hex = text(&git(
            root,
            &["commit-tree", &tree_hex, "-m", "shared-subtree DAG"],
        ));
        git(root, &["update-ref", "refs/heads/main", &commit_hex]);
        (parse_git_id(&tree_hex), parse_git_id(&commit_hex))
    }

    fn build_nested_git_tree(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
        let mut stream = String::with_capacity(levels * 2 + 160);
        stream.push_str(
            "commit refs/heads/main\n\
             mark :1\n\
             committer Test <test@example.com> 0 +0000\n\
             data 16\n\
             deep nested tree\n\
             M 100644 inline ",
        );
        for _ in 0..levels {
            stream.push_str("d/");
        }
        stream.push_str(
            "f.txt\n\
             data 5\n\
             deep\n\
             \n\
             get-mark :1\n\
             ls :1 \"\"\n\
             done\n",
        );
        let out = text(&git_stdin(
            root,
            &["fast-import", "--quiet", "--done"],
            stream.as_bytes(),
        ));
        let mut lines = out.lines();
        let commit_hex = lines.next().expect("fast-import commit mark").trim();
        let tree_line = lines.next().expect("fast-import root tree");
        let tree_hex = tree_line
            .strip_prefix("040000 tree ")
            .expect("fast-import tree line prefix")
            .trim();
        (parse_git_id(tree_hex), parse_git_id(commit_hex))
    }

    #[test]
    fn rejects_30_level_shared_subtree_git_dag_within_budget() {
        let (mut f, _env) = start_repo("dag-30");
        let root = root(&f);
        let (tree_id, commit_id) = build_shared_subtree_dag(&root, 30);
        super::super::colocate::colocate(&f.repo).unwrap();

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        assert_eq!(
            available_commit_tree(&mut reader, &commit_id).unwrap(),
            Some(tree_id.clone())
        );
        let mut cache = HashMap::new();
        assert!(matches!(
            attribute_probe_tree(
                &f.repo,
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                None,
                None,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));
        let mut shape = GitTreeShape::default();
        let mut budget_cache = TreeBudgetCache::new();
        assert!(matches!(
            flatten_git_tree(
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                b"",
                true,
                &mut budget_cache,
                &mut shape
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));

        let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                ))
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_300_level_nested_git_and_ord_trees_within_budget() {
        let (mut f, _env) = start_repo("deep-300");
        let root = root(&f);
        let (tree_id, commit_id) = build_nested_git_tree(&root, 300);
        super::super::colocate::colocate(&f.repo).unwrap();

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        assert!(matches!(
            available_commit_tree(&mut reader, &commit_id),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        let mut cache = HashMap::new();
        assert!(matches!(
            attribute_probe_tree(
                &f.repo,
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                None,
                None,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        let mut shape = GitTreeShape::default();
        let mut budget_cache = TreeBudgetCache::new();
        assert!(matches!(
            flatten_git_tree(
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                b"",
                true,
                &mut budget_cache,
                &mut shape
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree depth limit",
                    }
                ))
            ),
            "unexpected error: {err:?}"
        );

        let batch = f.repo.store().batch();
        let mut ord_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
        for _ in 0..300 {
            ord_tree = batch
                .put(
                    &Tree::new(vec![TreeEntry {
                        name: b"d".to_vec(),
                        kind: EntryKind::Directory,
                        target: ord_tree,
                    }])
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
        }
        batch.finish().unwrap();
        let mut flat_out = BTreeMap::new();
        assert!(matches!(
            flatten_tree(&f.repo, &ord_tree, b"", &mut flat_out),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
    }

    #[test]
    fn attribute_probe_prunes_unchanged_sibling_with_gitattributes() {
        let (mut f, _env) = start_repo("probe-unchanged-sibling");
        let root = root(&f);
        fs::create_dir_all(root.join("alpha")).unwrap();
        fs::create_dir_all(root.join("beta")).unwrap();
        fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("alpha/a.txt"), b"one\ntwo\n").unwrap();
        fs::write(root.join("beta/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("beta/b.txt"), b"first\nsecond\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join("beta/b.txt"), b"first\nsecond\nthird\n").unwrap();
        git(&root, &["add", "beta/b.txt"]);
        commit_empty(&f, "modify beta only");

        let _ = take_attribute_probe_tree_reads();
        import_now(&mut f);
        let reads = take_attribute_probe_tree_reads();
        assert!(
            reads <= 6,
            "unchanged sibling directory should be pruned (expected <= 6 tree reads, got {reads})"
        );

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"alpha/a.txt".as_slice()].target
            )
            .unwrap(),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"beta/b.txt".as_slice()].target
            )
            .unwrap(),
            b"first\r\nsecond\r\nthird\r\n"
        );
    }

    #[test]
    fn attribute_probe_applies_unchanged_ancestor_gitattributes_to_modified_descendant() {
        let (mut f, _env) = start_repo("probe-ancestor-attrs");
        let root = root(&f);
        fs::create_dir_all(root.join("pkg/deep/nested")).unwrap();
        fs::write(root.join("pkg/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\nc\n").unwrap();
        git(&root, &["add", "pkg/deep/nested/file.txt"]);
        commit_empty(&f, "modify deep file");
        import_now(&mut f);

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"pkg/deep/nested/file.txt".as_slice()].target,
            )
            .unwrap(),
            b"a\r\nb\r\nc\r\n"
        );
    }

    #[test]
    fn attribute_probe_applies_gitattributes_for_renamed_directory() {
        let (mut f, _env) = start_repo("probe-renamed-dir");
        let root = root(&f);
        fs::create_dir_all(root.join("old_dir")).unwrap();
        fs::write(
            root.join("old_dir/.gitattributes"),
            b"*.txt text eol=crlf\n",
        )
        .unwrap();
        fs::write(root.join("old_dir/doc.txt"), b"line1\nline2\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        git(&root, &["mv", "old_dir", "new_dir"]);
        commit_empty(&f, "rename dir");
        import_now(&mut f);

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert!(!tip_flat.contains_key(b"old_dir/doc.txt".as_slice()));
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"new_dir/doc.txt".as_slice()].target,
            )
            .unwrap(),
            b"line1\r\nline2\r\n"
        );
    }

    #[test]
    fn checkout_tree_for_move_probes_directory_deleted_from_working_copy() {
        let (mut f, _env) = start_repo("probe-wc-delete-move");
        let root = root(&f);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("sub/keep.txt"), b"x\ny\n").unwrap();
        fs::write(root.join("top.txt"), b"v1\n").unwrap();
        git(&root, &["add", "."]);
        let c1 = commit_empty(&f, "c1");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        // Create a second commit where `sub/` is unchanged relative to `c1`,
        // while `top.txt` changes.
        fs::write(root.join("top.txt"), b"v2\n").unwrap();
        git(&root, &["add", "top.txt"]);
        let c2 = commit_empty(&f, "c2");

        // Simulate a working copy that deleted `sub/` before HEAD moved from c1 to c2.
        let git_bin = Git::find(f.repo.root()).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
        let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
        let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
        let c1_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;
        let c2_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;

        // With `old_working_tree` missing `sub/`, `attribute_probe_tree` must NOT
        // prune `sub/` even though its Git tree ID matches `c1_tree`.
        let mut cache = HashMap::new();
        let probe = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            Some(&c1_tree),
            Some(&empty_tree),
            &mut cache,
        )
        .unwrap()
        .expect("probe must include sub/.gitattributes when parent_sor lacks sub/");
        let probe_flat = flat(&f, &probe);
        assert!(probe_flat.contains_key(b"sub/.gitattributes".as_slice()));

        // Also exercise `checkout_tree_for_move` end-to-end when `sub/` was deleted
        // in `old_working_tree` and `c2` adds a new file under `sub/`.
        fs::write(root.join("sub/added.txt"), b"hello\nworld\n").unwrap();
        git(&root, &["add", "sub/added.txt"]);
        let c3 = commit_empty(&f, "c3");
        let c3_id = GitId::new(cfg.object_format, &hex::decode(&c3).unwrap()).unwrap();
        let mut budget_cache = TreeBudgetCache::new();
        let wc_tree = checkout_tree_for_move(
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            &empty_tree,
            CheckoutMove {
                old_commit: Some(&c1_id),
                new_commit: &c3_id,
                old_working_tree: &empty_tree,
                fallback_tree: &empty_tree,
            },
            &mut cache,
            &mut budget_cache,
        )
        .unwrap();
        let wc_flat = flat(&f, &wc_tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &wc_flat[b"sub/added.txt".as_slice()].target,
            )
            .unwrap(),
            b"hello\r\nworld\r\n"
        );
    }

    #[test]
    fn incremental_import_does_not_walk_unchanged_subtrees_in_attribute_probe() {
        let (mut f, _env) = start_repo("probe-incremental-read-count");
        let root = root(&f);
        let dir_count = 64_usize;
        for i in 0..dir_count {
            let dir = root.join(format!("d{i:03}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        }
        git(&root, &["add", "."]);
        commit_empty(&f, "initial 64 dirs");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        // Create 5 incremental commits, each modifying only 1 directory.
        let commit_count = 5_usize;
        for step in 0..commit_count {
            let target = root.join(format!("d{step:03}/file.txt"));
            fs::write(&target, format!("updated {step}\n")).unwrap();
            git(&root, &["add", &format!("d{step:03}/file.txt")]);
            commit_empty(&f, &format!("update {step}"));
        }

        let _ = take_attribute_probe_tree_reads();
        import_now(&mut f);
        let reads = take_attribute_probe_tree_reads();
        // Each commit visits root + parent root + 1 changed leaf dir = 3 reads,
        // plus checkout_tree_for_move at most 2 + commit_count reads.
        // Without pruning, 5 commits + checkout_tree_for_move would read > 300 trees.
        assert!(
            reads < dir_count,
            "expected O(changed_directories) tree reads (< {dir_count}), got {reads}"
        );
    }

    #[test]
    fn attribute_probe_memoizes_full_probes_and_never_caches_pruned_results() {
        let (mut f, _env) = start_repo("probe-memoize-cache");
        let root = root(&f);
        fs::create_dir_all(root.join("alpha")).unwrap();
        fs::create_dir_all(root.join("beta")).unwrap();
        fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("alpha/a.txt"), b"one\n").unwrap();
        fs::write(root.join("beta/b.txt"), b"v1\n").unwrap();
        git(&root, &["add", "."]);
        let c1 = commit_empty(&f, "c1");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let c1_rev = branch_revision(&f, b"main");
        let c1_sor_tree = change(&f, &c1_rev).tree;

        fs::write(root.join("beta/b.txt"), b"v2\n").unwrap();
        git(&root, &["add", "beta/b.txt"]);
        let c2 = commit_empty(&f, "c2");

        let git_bin = Git::find(f.repo.root()).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
        let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
        let c1_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;
        let c2_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;

        // Pruned probe of c2 skips unchanged `alpha/` and must NOT cache `c2_tree`.
        let mut cache = HashMap::new();
        let pruned = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            Some(&c1_tree),
            Some(&c1_sor_tree),
            &mut cache,
        )
        .unwrap();
        assert!(pruned.is_none());
        assert!(
            !cache.contains_key(&c2_tree),
            "pruned probe result must not be stored in cache"
        );

        // Full (unpruned) probe of c2 must still find `alpha/.gitattributes` and cache it.
        let full = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            None,
            None,
            &mut cache,
        )
        .unwrap()
        .expect("unpruned probe must find alpha/.gitattributes");
        let full_flat = flat(&f, &full);
        assert!(full_flat.contains_key(b"alpha/.gitattributes".as_slice()));
        assert!(cache.contains_key(&c2_tree));

        // Second unpruned probe of c2 must hit the cache with zero tree reads.
        let _ = take_attribute_probe_tree_reads();
        let cached = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            None,
            None,
            &mut cache,
        )
        .unwrap();
        assert_eq!(cached, Some(full));
        assert_eq!(
            take_attribute_probe_tree_reads(),
            0,
            "cached full probe should perform zero Git tree reads"
        );
    }

    #[test]
    fn incremental_import_does_not_reread_unchanged_subtrees_in_budget_validation() {
        let (mut f, _env) = start_repo("budget-incremental-read-count");
        let root = root(&f);
        let dir_count = 64_usize;
        for i in 0..dir_count {
            let dir = root.join(format!("d{i:03}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        }
        git(&root, &["add", "."]);
        commit_empty(&f, "initial 64 dirs");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let commit_count = 5_usize;
        for step in 0..commit_count {
            let target = root.join(format!("d{step:03}/file.txt"));
            fs::write(&target, format!("updated {step}\n")).unwrap();
            git(&root, &["add", &format!("d{step:03}/file.txt")]);
            commit_empty(&f, &format!("update {step}"));
        }

        let _ = take_tree_budget_reads();
        import_now(&mut f);
        let reads = take_tree_budget_reads();
        // First imported commit walks all 64 dirs + root (65 reads) for skip_invalid_names=true,
        // each of the remaining 4 commits walks only root + 1 changed dir (8 reads),
        // and checkout_tree_for_move's flatten_git_tree walks old + new roots plus dirs once
        // for skip_invalid_names=false (<= dir_count + commit_count + 2 reads).
        // Without cross-commit caching, 5 commits + 3 checkout walks would read > 500 trees.
        let max_expected = 2 * dir_count + 4 * commit_count + 10;
        assert!(
            reads <= max_expected,
            "unchanged subtrees should not be re-read across commits (expected <= {max_expected}, got {reads})"
        );
    }

    #[test]
    fn cached_tree_budget_still_enforces_depth_and_path_byte_limits() {
        let (f, _env) = start_repo("budget-cached-limits");
        let root = root(&f);
        let (deep_tree, _) = build_nested_git_tree(&root, 200);

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        let mut cache = TreeBudgetCache::new();

        // Depth 200 fits at root (depth 0) and populates the cache.
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &deep_tree,
            b"",
            true,
            &mut cache,
        )
        .unwrap();
        assert!(cache.contains_key(&(deep_tree.clone(), true)));

        // Reusing the cached subtree at a prefix of depth 60 exceeds MAX_DEPTH (256)
        // without performing any additional Git tree reads.
        let deep_prefix = vec!["p"; 60].join("/");
        let _ = take_tree_budget_reads();
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &deep_tree,
                deep_prefix.as_bytes(),
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        assert_eq!(take_tree_budget_reads(), 0);

        // Also verify nesting a cached subtree inside a new parent tree enforces MAX_DEPTH.
        let blob_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"x");
        let writer = super::super::objects::LooseWriter::new(
            root.join(".git").join("objects"),
            ObjectFormat::Sha1,
        );
        let _ = writer.write(GitObjectType::Blob, b"x").unwrap();
        let mut wrapped = deep_tree.clone();
        for _ in 0..60 {
            let body = super::super::objects::tree_body(&[super::super::objects::GitTreeEntry {
                mode: 0o040000,
                name: b"w".to_vec(),
                id: wrapped,
            }])
            .unwrap();
            wrapped = writer.write(GitObjectType::Tree, &body).unwrap();
        }
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &wrapped,
                b"",
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        // Build a wide single-level tree (2000 entries), cache it at root, then verify
        // a large prefix still triggers the path byte limit (128 MiB) on cache hit.
        let wide_entries: Vec<_> = (0..2000)
            .map(|i| super::super::objects::GitTreeEntry {
                mode: 0o100644,
                name: format!("f{i:04}").into_bytes(),
                id: blob_id.clone(),
            })
            .collect();
        let wide_tree = writer
            .write(
                GitObjectType::Tree,
                &super::super::objects::tree_body(&wide_entries).unwrap(),
            )
            .unwrap();
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wide_tree,
            b"",
            true,
            &mut cache,
        )
        .unwrap();
        let huge_prefix = vec![b'a'; 70_000];
        let _ = take_tree_budget_reads();
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &wide_tree,
                &huge_prefix,
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }
            )))
        ));
        assert_eq!(take_tree_budget_reads(), 0);
    }

    #[test]
    fn fast_files_state_and_shallow_commits_reject_oversized_and_non_regular_files() {
        let f = fixture();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &root(&f));
        init_git(&f);
        let git_bin = Git::find(&root(&f)).unwrap();

        // Oversized .git/config -> fast_files_state falls back to None.
        let cfg_path = root(&f).join(".git/config");
        let saved_cfg = fs::read(&cfg_path).unwrap();
        fs::File::create(&cfg_path)
            .unwrap()
            .set_len(MAX_GIT_CONFIG_BYTES + 1)
            .unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::write(&cfg_path, &saved_cfg).unwrap();

        // Oversized .git/shallow -> shallow_commits fails closed.
        let shallow_path = root(&f).join(".git/shallow");
        fs::File::create(&shallow_path)
            .unwrap()
            .set_len(MAX_SHALLOW_FILE_BYTES + 1)
            .unwrap();
        assert!(matches!(
            shallow_commits(&git_bin, ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&shallow_path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO .git/config and symlink to /dev/null -> fall back to None without blocking.
            fs::remove_file(&cfg_path).unwrap();
            mkfifoat(CWD, &cfg_path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
            fs::remove_file(&cfg_path).unwrap();
            symlink("/dev/null", &cfg_path).unwrap();
            assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
            fs::remove_file(&cfg_path).unwrap();
            fs::write(&cfg_path, &saved_cfg).unwrap();

            // FIFO .git/shallow and symlink to /dev/null -> fail closed without blocking.
            mkfifoat(CWD, &shallow_path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                shallow_commits(&git_bin, ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&shallow_path).unwrap();
            symlink("/dev/null", &shallow_path).unwrap();
            assert!(matches!(
                shallow_commits(&git_bin, ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&shallow_path).unwrap();
        }
    }

    #[test]
    fn checkout_tree_for_move_skips_unchanged_subtrees_on_single_file_head_move() {
        let (mut f, _env) = start_repo("move-read-count");
        let root = root(&f);
        let dir_count = 64_usize;
        for i in 0..dir_count {
            let dir = root.join(format!("d{i:03}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("v1 {i}\n")).unwrap();
        }
        git(&root, &["add", "."]);
        let c1 = commit_empty(&f, "c1");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join("d000/file.txt"), b"v2 0\n").unwrap();
        git(&root, &["add", "d000/file.txt"]);
        let _c2 = commit_empty(&f, "c2");
        import_now(&mut f);

        let before_wc = change(&f, &current_view(&f).working_copy);
        let before_root: Tree = object(&f, &before_wc.tree);

        // Switch HEAD back to already-mapped c1: only d000 changed.
        git(&root, &["checkout", "-q", &c1]);
        let _ = take_checkout_move_git_tree_reads();
        let _ = take_checkout_move_ord_tree_loads();
        let _ = take_flatten_tree_calls();
        import_now(&mut f);
        let git_tree_reads = take_checkout_move_git_tree_reads();
        let ord_tree_loads = take_checkout_move_ord_tree_loads();
        let flatten_calls = take_flatten_tree_calls();

        assert!(
            git_tree_reads <= 12,
            "expected O(changed directories) Git tree reads (<= 12 for {dir_count} dirs), got {git_tree_reads}"
        );
        assert!(
            ord_tree_loads <= 6,
            "expected O(changed directories) Ordinality tree loads (<= 6 for {dir_count} dirs), got {ord_tree_loads}"
        );
        assert_eq!(
            flatten_calls, 0,
            "clean working copy should perform zero flatten_tree walks in filter_wc_state"
        );

        let after_wc = change(&f, &current_view(&f).working_copy);
        let after_root: Tree = object(&f, &after_wc.tree);
        for i in 1..dir_count {
            let name = format!("d{i:03}");
            assert_eq!(
                after_root.get(name.as_bytes()).unwrap().target,
                before_root.get(name.as_bytes()).unwrap().target,
                "unchanged directory {name} should reuse its exact Ordinality ObjectId"
            );
        }
        let after_flat = flat(&f, &after_wc.tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &after_flat[b"d000/file.txt".as_slice()].target,
            )
            .unwrap(),
            b"v1 0\n"
        );
    }

    /// Reference implementation of the flat-merge checkout semantics for parity tests.
    #[allow(clippy::too_many_arguments)]
    fn reference_checkout_tree_for_move(
        repo: &Repo,
        git_bin: &Git,
        cfg: &GitConfig,
        reader: &mut CatFile,
        empty_tree: &ObjectId,
        old_commit: Option<&GitId>,
        new_commit: &GitId,
        old_working_tree: &ObjectId,
        fallback_tree: &ObjectId,
    ) -> ObjectId {
        let old_git_tree = match old_commit {
            None => None,
            Some(commit) => {
                let Some(tree) = available_commit_tree(reader, commit).unwrap() else {
                    return fallback_tree.clone();
                };
                Some(tree)
            }
        };
        let body = super::object(reader, new_commit, GitObjectType::Commit).unwrap();
        let parsed = parse_commit_body(new_commit.format(), &body).unwrap();
        let mut probe_cache = HashMap::new();
        let mut budget_cache = TreeBudgetCache::new();
        let probe = attribute_probe_tree(
            repo,
            reader,
            cfg.object_format,
            &parsed.tree,
            old_git_tree.as_ref(),
            Some(old_working_tree),
            &mut probe_cache,
        )
        .unwrap();
        let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
        let attrs = Attributes::from_tree(repo, &attr_tree, cfg).unwrap();
        let mut conversion = Conversion {
            repo,
            git: git_bin,
            cfg,
            attrs: &attrs,
            reader,
            budget_cache: &mut budget_cache,
            inherited: &[],
            scratch: AttributeScratch::new(repo, cfg),
            foreign: Vec::new(),
            warnings: Vec::new(),
        };
        let converted = conversion
            .directory(
                &parsed.tree,
                b"",
                old_git_tree.as_ref(),
                Some(old_working_tree),
                new_commit,
            )
            .unwrap();

        let flatten_keep = |tree_id: &ObjectId| -> BTreeMap<Vec<u8>, Entry> {
            let root: Tree = load(repo, tree_id).unwrap();
            let mut out = BTreeMap::new();
            crate::wc::tree::flatten(
                repo.store(),
                &root,
                &mut out,
                None,
                crate::wc::tree::EmptyDirs::Keep,
            )
            .unwrap();
            out
        };
        let converted_flat = flatten_keep(&converted);
        let old_working_flat = flatten_keep(old_working_tree);
        let mut hybrid = old_working_flat.clone();
        let mut old_shape = GitTreeShape::default();
        if let Some(tree) = old_git_tree.as_ref() {
            flatten_git_tree(
                reader,
                cfg.object_format,
                tree,
                b"",
                true,
                &mut budget_cache,
                &mut old_shape,
            )
            .unwrap();
        }
        let mut new_shape = GitTreeShape::default();
        flatten_git_tree(
            reader,
            cfg.object_format,
            &parsed.tree,
            b"",
            true,
            &mut budget_cache,
            &mut new_shape,
        )
        .unwrap();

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
            .filter(|p| !old_shape.leaves.contains_key(p) && !new_shape.leaves.contains_key(p))
            .collect();
        for path in local_only {
            let mut prefix = path.clone();
            prefix.push(b'/');
            let has_desc = updated_target_paths
                .range(prefix.clone()..)
                .next()
                .is_some_and(|cand| cand.starts_with(&prefix));
            let has_anc = path.iter().enumerate().any(|(i, b)| {
                *b == b'/'
                    && path
                        .get(..i)
                        .is_some_and(|anc| updated_target_paths.contains(anc))
            });
            if has_desc || has_anc {
                hybrid.remove(&path);
            }
        }
        hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
        for path in &new_shape.empty_dirs {
            let mut prefix = path.clone();
            prefix.push(b'/');
            let blocked = hybrid.contains_key(path)
                || hybrid
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(cand, _)| cand.starts_with(&prefix))
                || path.iter().enumerate().any(|(i, b)| {
                    *b == b'/' && path.get(..i).is_some_and(|anc| hybrid.contains_key(anc))
                });
            if !blocked {
                hybrid.insert(
                    path.clone(),
                    Entry {
                        kind: EntryKind::Directory,
                        target: empty_tree.clone(),
                    },
                );
            }
        }
        crate::wc::tree::build_tree(repo.store(), &hybrid).unwrap()
    }

    #[test]
    fn checkout_tree_for_move_structural_diff_matches_reference_across_edge_cases() {
        let (f, _env) = start_repo("move-parity");
        let root = root(&f);
        let blob = |content: &[u8]| -> String {
            text(&git_stdin(
                &root,
                &["hash-object", "-w", "--stdin"],
                content,
            ))
        };
        let write_commit = |entries: &[(&str, &str, &str)], msg: &str| -> GitId {
            git(&root, &["read-tree", "--empty"]);
            for (mode, oid, path) in entries {
                git(
                    &root,
                    &[
                        "update-index",
                        "--add",
                        "--cacheinfo",
                        &format!("{mode},{oid},{path}"),
                    ],
                );
            }
            let tree = text(&git(&root, &["write-tree"]));
            let commit = text(&git(&root, &["commit-tree", &tree, "-m", msg]));
            parse_git_id(&commit)
        };

        let b_same = blob(b"same\n");
        let b_v1 = blob(b"line1\nline2\n");
        let b_v2 = blob(b"line1\nline2\nline3\n");
        let b_attrs = blob(b"*.txt text eol=crlf\n");
        let b_foreign = blob(b"foreign\n");

        // c1:
        // - unchanged/a.txt (stays unchanged)
        // - deleted_in_wc/keep.txt (stays unchanged, deleted in old_working_tree)
        // - deleted_dir/old.txt (deleted in c2)
        // - del_only_dir/keep.txt + del_only_dir/gone.txt (gone.txt deleted in c2)
        // - file_to_dir (file in c1 -> directory in c2)
        // - dir_to_file/inside.txt (directory in c1 -> file in c2)
        // - del_file (file in c1 -> deleted in c2)
        // - smudge/.gitattributes + smudge/doc.txt
        let c1 = write_commit(
            &[
                ("100644", &b_same, "unchanged/a.txt"),
                ("100644", &b_same, "deleted_in_wc/keep.txt"),
                ("100644", &b_same, "deleted_dir/old.txt"),
                ("100644", &b_same, "del_only_dir/keep.txt"),
                ("100644", &b_v1, "del_only_dir/gone.txt"),
                ("100644", &b_v1, "file_to_dir"),
                ("100644", &b_v1, "dir_to_file/inside.txt"),
                ("100644", &b_v1, "del_file"),
                ("100644", &b_attrs, "smudge/.gitattributes"),
                ("100644", &b_v1, "smudge/doc.txt"),
            ],
            "c1",
        );

        // c2:
        // - unchanged/a.txt (unchanged)
        // - deleted_in_wc/keep.txt (unchanged)
        // - del_only_dir/keep.txt (only deletion happened inside del_only_dir)
        // - file_to_dir/child.txt (file -> dir)
        // - dir_to_file (dir -> file)
        // - new_conflict_dir/added.txt (added dir colliding with local file)
        // - foreign_empty/sor~1/data (all-foreign empty dir)
        // - foreign_with_local/sor~1/data (all-foreign dir with local file below it)
        // - foreign_beats_local_file/sor~1/data (new foreign dir colliding with local file)
        // - smudge/.gitattributes + smudge/doc.txt (changed -> smudged to CRLF)
        let c2 = write_commit(
            &[
                ("100644", &b_same, "unchanged/a.txt"),
                ("100644", &b_same, "deleted_in_wc/keep.txt"),
                ("100644", &b_same, "del_only_dir/keep.txt"),
                ("100644", &b_v2, "file_to_dir/child.txt"),
                ("100644", &b_v2, "dir_to_file"),
                ("100644", &b_v2, "new_conflict_dir/added.txt"),
                ("100644", &b_foreign, "foreign_empty/sor~1/data"),
                ("100644", &b_foreign, "foreign_with_local/sor~1/data"),
                ("100644", &b_foreign, "foreign_beats_local_file/sor~1/data"),
                ("100644", &b_attrs, "smudge/.gitattributes"),
                ("100644", &b_v2, "smudge/doc.txt"),
            ],
            "c2",
        );

        // Build an adversarial old_working_tree with local edits, local-only files,
        // local file vs directory conflicts, and deleted working-copy directories.
        let local_blob = store_file(
            f.repo.store(),
            f.repo.config().hash,
            b"local edit\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let wc_file = |content: &[u8]| Entry {
            kind: EntryKind::File,
            target: store_file(
                f.repo.store(),
                f.repo.config().hash,
                content,
                &ChunkerParams::default(),
            )
            .unwrap(),
        };
        let mut wc_entries = BTreeMap::new();
        // Local edit inside unchanged subtree -> preserved.
        wc_entries.insert(b"unchanged/a.txt".to_vec(), wc_file(b"local-modified\n"));
        wc_entries.insert(b"unchanged/local.txt".to_vec(), wc_file(b"local-sibling\n"));
        // deleted_in_wc/ is absent from old_working_tree.
        // deleted_dir has both tracked old.txt and local-only survivor.txt.
        wc_entries.insert(b"deleted_dir/old.txt".to_vec(), wc_file(b"same\n"));
        wc_entries.insert(b"deleted_dir/survivor.txt".to_vec(), wc_file(b"keep me\n"));
        // Local file at del_only_dir: c2 only deletes del_only_dir/gone.txt, so no updated target -> kept!
        wc_entries.insert(b"del_only_dir".to_vec(), wc_file(b"local file wins\n"));
        // file_to_dir is a file in old_working_tree -> replaced by file_to_dir/child.txt.
        wc_entries.insert(b"file_to_dir".to_vec(), wc_file(b"old file\n"));
        // dir_to_file has tracked + local file -> both replaced by dir_to_file file.
        wc_entries.insert(b"dir_to_file/inside.txt".to_vec(), wc_file(b"inside\n"));
        wc_entries.insert(b"dir_to_file/local.txt".to_vec(), wc_file(b"dropped\n"));
        // del_file was replaced locally by a directory -> kept when Git deletes del_file!
        wc_entries.insert(b"del_file/local.txt".to_vec(), wc_file(b"kept dir\n"));
        // Local file colliding with new_conflict_dir/added.txt -> dropped!
        wc_entries.insert(
            b"new_conflict_dir".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: local_blob.clone(),
            },
        );
        // Local file below foreign_with_local -> directory must NOT become empty marker!
        wc_entries.insert(
            b"foreign_with_local/local.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: local_blob.clone(),
            },
        );
        // Local file at foreign_beats_local_file -> conflicts with updated foreign leaf!
        wc_entries.insert(
            b"foreign_beats_local_file".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: local_blob,
            },
        );
        wc_entries.insert(
            b"smudge/.gitattributes".to_vec(),
            wc_file(b"*.txt text eol=crlf\n"),
        );
        wc_entries.insert(b"smudge/doc.txt".to_vec(), wc_file(b"line1\r\nline2\r\n"));

        let old_working_tree = crate::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();
        let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
        let git_bin = Git::find(&root).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let mut probe_cache = HashMap::new();
        let mut budget_cache = TreeBudgetCache::new();

        let actual = checkout_tree_for_move(
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            &empty_tree,
            CheckoutMove {
                old_commit: Some(&c1),
                new_commit: &c2,
                old_working_tree: &old_working_tree,
                fallback_tree: &empty_tree,
            },
            &mut probe_cache,
            &mut budget_cache,
        )
        .unwrap();
        let expected = reference_checkout_tree_for_move(
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            &empty_tree,
            Some(&c1),
            &c2,
            &old_working_tree,
            &empty_tree,
        );
        assert_eq!(
            actual, expected,
            "structural diff tree must match reference flat-merge tree identically"
        );

        let actual_flat = flat(&f, &actual);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &actual_flat[b"smudge/doc.txt".as_slice()].target,
            )
            .unwrap(),
            b"line1\r\nline2\r\nline3\r\n"
        );
        assert_eq!(
            actual_flat[b"del_only_dir".as_slice()].kind,
            EntryKind::File
        );
        assert!(actual_flat.contains_key(b"del_file/local.txt".as_slice()));
        assert!(actual_flat.contains_key(b"deleted_dir/survivor.txt".as_slice()));
        assert!(!actual_flat.contains_key(b"deleted_dir/old.txt".as_slice()));
        assert!(!actual_flat.contains_key(b"deleted_in_wc/keep.txt".as_slice()));
        assert_eq!(
            actual_flat[b"foreign_empty".as_slice()],
            Entry {
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            }
        );
        assert!(actual_flat.contains_key(b"foreign_with_local/local.txt".as_slice()));
        assert_eq!(
            actual_flat[b"foreign_beats_local_file".as_slice()],
            Entry {
                kind: EntryKind::Directory,
                target: empty_tree,
            }
        );
    }

    #[test]
    fn checkout_tree_for_move_falls_back_when_needed_old_subtree_is_pruned() {
        let (f, _env) = start_repo("pruned-old-subtree");
        let root = root(&f);
        fs::create_dir_all(root.join("changed")).unwrap();
        fs::create_dir_all(root.join("unchanged")).unwrap();
        fs::write(root.join("changed/a.txt"), b"v1\n").unwrap();
        fs::write(root.join("unchanged/b.txt"), b"same\n").unwrap();
        git(&root, &["add", "."]);
        let c1_hex = commit_empty(&f, "c1");
        let old_changed_tree_hex = text(&git(&root, &["rev-parse", "HEAD:changed"]));

        fs::write(root.join("changed/a.txt"), b"v2\n").unwrap();
        git(&root, &["add", "changed/a.txt"]);
        let c2_hex = commit_empty(&f, "c2");

        // Remove only the loose Git tree object for c1's `changed/` subtree,
        // leaving c1's commit and root tree intact.
        let shard = &old_changed_tree_hex[..2];
        let rest = &old_changed_tree_hex[2..];
        let loose_path = root.join(".git/objects").join(shard).join(rest);
        assert!(
            loose_path.exists(),
            "expected loose tree object at {loose_path:?}"
        );
        fs::remove_file(&loose_path).unwrap();

        let git_bin = Git::find(&root).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
        let fallback_blob = store_file(
            f.repo.store(),
            f.repo.config().hash,
            b"fallback\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let fallback_tree = store(
            &f.repo,
            &Tree::new(vec![TreeEntry {
                name: b"fallback.txt".to_vec(),
                kind: EntryKind::File,
                target: fallback_blob,
            }])
            .unwrap(),
        )
        .unwrap();
        let c1_id = parse_git_id(&c1_hex);
        let c2_id = parse_git_id(&c2_hex);
        let mut probe_cache = HashMap::new();
        let mut budget_cache = TreeBudgetCache::new();

        // Build a non-empty working tree containing `changed/` so the diff needs c1:changed.
        let mut wc_entries = BTreeMap::new();
        wc_entries.insert(
            b"changed/a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: store_file(
                    f.repo.store(),
                    f.repo.config().hash,
                    b"v1\n",
                    &ChunkerParams::default(),
                )
                .unwrap(),
            },
        );
        let old_working_tree = crate::wc::tree::build_tree(f.repo.store(), &wc_entries).unwrap();

        let result = checkout_tree_for_move(
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            &empty_tree,
            CheckoutMove {
                old_commit: Some(&c1_id),
                new_commit: &c2_id,
                old_working_tree: &old_working_tree,
                fallback_tree: &fallback_tree,
            },
            &mut probe_cache,
            &mut budget_cache,
        )
        .unwrap();
        assert_eq!(result, fallback_tree);
    }

    #[test]
    fn filter_wc_state_skips_tree_walk_and_save_without_special_records() {
        let f = fixture();
        let target_a = store_file(
            f.repo.store(),
            f.repo.config().hash,
            b"alpha\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let target_b = store_file(
            f.repo.store(),
            f.repo.config().hash,
            b"beta\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let link_target = store_blob(f.repo.store(), b"dest").unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: target_a.clone(),
            },
        );
        let tree = crate::wc::tree::build_tree(f.repo.store(), &entries).unwrap();
        let wc_state_path = crate::wc::state::path(&f.repo);

        // 1. Missing wc-state file: zero flatten_tree calls and file is not created.
        let _ = take_flatten_tree_calls();
        filter_wc_state(&f.repo, &tree).unwrap();
        assert_eq!(take_flatten_tree_calls(), 0);
        assert!(!wc_state_path.exists());

        // 2. Only Normal + SymlinkAsFile records: zero flatten_tree calls and no save.
        let mut state = WcState::new(10);
        state.records.insert(
            b"a.txt".to_vec(),
            WcRecord {
                state: PathState::Normal(Entry {
                    kind: EntryKind::File,
                    target: target_a.clone(),
                }),
                size: 6,
                mtime_ns: 1,
            },
        );
        state.records.insert(
            b"link".to_vec(),
            WcRecord {
                state: PathState::SymlinkAsFile {
                    target: link_target,
                },
                size: 4,
                mtime_ns: 1,
            },
        );
        state.save(&f.repo).unwrap();
        let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        fs::OpenOptions::new()
            .write(true)
            .open(&wc_state_path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let _ = take_flatten_tree_calls();
        filter_wc_state(&f.repo, &tree).unwrap();
        assert_eq!(take_flatten_tree_calls(), 0);
        assert_eq!(
            fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
            old_time,
            "wc-state must not be rewritten when no special records exist"
        );

        // 3. Matching special record: walks tree once, keeps record, does NOT rewrite wc-state.
        state.records.insert(
            b"a.txt".to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: Entry {
                        kind: EntryKind::File,
                        target: target_a.clone(),
                    },
                    reason: b"keep".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
            },
        );
        state.save(&f.repo).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&wc_state_path)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let _ = take_flatten_tree_calls();
        filter_wc_state(&f.repo, &tree).unwrap();
        assert_eq!(take_flatten_tree_calls(), 1);
        assert_eq!(
            fs::metadata(&wc_state_path).unwrap().modified().unwrap(),
            old_time,
            "wc-state must not be rewritten when no special records are removed"
        );

        // 4. Stale Unmaterialized, Pending, and ConflictWritten records are pruned and saved.
        state.records.insert(
            b"stale_unmat".to_vec(),
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: Entry {
                        kind: EntryKind::File,
                        target: target_b.clone(),
                    },
                    reason: b"stale".to_vec(),
                },
                size: 0,
                mtime_ns: 0,
            },
        );
        state.records.insert(
            b"stale_pending".to_vec(),
            WcRecord {
                state: PathState::Pending {
                    wanted: Some(Entry {
                        kind: EntryKind::File,
                        target: target_b.clone(),
                    }),
                    disk: target_a,
                    reason: b"pending".to_vec(),
                },
                size: 1,
                mtime_ns: 1,
            },
        );
        state.records.insert(
            b"stale_conflict".to_vec(),
            WcRecord {
                state: PathState::ConflictWritten {
                    conflict: target_b,
                    written: None,
                },
                size: 0,
                mtime_ns: 0,
            },
        );
        state.save(&f.repo).unwrap();

        let _ = take_flatten_tree_calls();
        filter_wc_state(&f.repo, &tree).unwrap();
        assert_eq!(take_flatten_tree_calls(), 1);
        let reloaded = WcState::load(&f.repo).unwrap();
        assert!(reloaded.records.contains_key(b"a.txt".as_slice()));
        assert!(reloaded.records.contains_key(b"link".as_slice()));
        assert!(!reloaded.records.contains_key(b"stale_unmat".as_slice()));
        assert!(!reloaded.records.contains_key(b"stale_pending".as_slice()));
        assert!(!reloaded.records.contains_key(b"stale_conflict".as_slice()));
    }

    #[test]
    fn fallback_on_loose_annotated_tag_scans_loose_refs_only_once() {
        let mut f = fixture();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &root(&f));
        init_git(&f);
        let repo_root = root(&f);
        fs::write(repo_root.join("hello.txt"), "hello\n").unwrap();
        git(&repo_root, &["add", "hello.txt"]);
        git(&repo_root, &["commit", "-qm", "initial"]);

        init(&mut f);
        super::super::colocate::colocate(&f.repo).unwrap();
        import(&f.repo, &mut f.idx, &f.device).unwrap();

        // Create a loose annotated tag so the fast ref reader returns FastRead::Fallback.
        git(
            &repo_root,
            &["tag", "-a", "v1.0", "-m", "annotated release"],
        );

        refs::reset_files_state_scan_count();
        let pending = has_pending_import(&f.repo, &f.idx).unwrap();
        assert!(
            pending,
            "annotated tag should be detected as pending import"
        );
        assert_eq!(
            refs::files_state_scan_count(),
            1,
            "has_pending_import must not scan loose refs twice on fallback"
        );

        refs::reset_files_state_scan_count();
        import(&f.repo, &mut f.idx, &f.device).unwrap();
        assert_eq!(
            refs::files_state_scan_count(),
            1,
            "import_impl must not scan loose refs twice on fallback"
        );

        // Once synced, has_pending_import still falls back on the loose annotated tag
        // and must still scan loose refs only once.
        refs::reset_files_state_scan_count();
        let pending_after = has_pending_import(&f.repo, &f.idx).unwrap();
        assert!(!pending_after);
        assert_eq!(
            refs::files_state_scan_count(),
            1,
            "synced has_pending_import must not scan loose refs twice on fallback"
        );
    }
}
