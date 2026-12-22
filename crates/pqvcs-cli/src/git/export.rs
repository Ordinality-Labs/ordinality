//! Planning Git exports and constructing their objects.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    HeadState, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::{Attributes, AttributesLoader};
use super::binary::Git;
use super::config::{self, GitConfig};
use super::convert::{self, AttributeScratch, Cleaned};
use super::drift::{branch_for_ref, ref_for_tag, tag_for_ref};
use super::mapping::Mapping;
use super::objects::{
    commit_body, parse_tree, read_blob_source, tree_body, CatFile, CatFileCheck, GitTreeEntry,
    LooseWriter, NewCommit,
};
use super::refs::{self, GitState, RefUpdate};
use crate::display::escape;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::conflict;
use crate::wc::tree::TreeBudget;
use crate::CliError;

/// A Git commit and its stored record, ready to be named by the sync step.
#[derive(Debug)]
pub struct ExportedCommit {
    /// The commit's Git object ID.
    pub git: GitId,
    /// The Object_ID of the Git_Commit_Record.
    pub record: ObjectId,
    /// The exported Revision.
    pub revision: ObjectId,
}

/// The outcome of an export to Git.
#[derive(Debug)]
pub struct ExportReport {
    /// Git state at the start of planning, for compare-and-swap ref updates.
    pub observed: GitState,
    /// Changed branch and parked refs, before Git-side drift filtering.
    pub updates: Vec<RefUpdate>,
    /// The target HEAD, or `None` to leave HEAD alone.
    pub head: Option<HeadState>,
    /// The commit `HEAD` is intended to resolve to, or `None` when unborn or
    /// unexportable. Used to verify that a post-filter attached branch holds
    /// the intended commit before attaching `HEAD`.
    pub head_commit: Option<GitId>,
    /// Commits written or rebuilt, parents first, with their stored records.
    pub commits: Vec<ExportedCommit>,
    /// Targets that could not be exported, with the missing dependency.
    pub warnings: Vec<String>,
}

/// Plans ref targets and writes saved Revisions and their records (steps 1 and 2).
/// Steps 3 to 6 are in `sync.rs`; this function changes no refs, index or Operations.
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
    git: &Git,
) -> Result<ExportReport, CliError> {
    let cfg = config::read(git, repo)?;
    export_with_config(repo, idx, signer, mapping, git, &cfg)
}

/// Plans an export with the configuration already read by the sync boundary.
/// Keeping the read there ensures a refused ownership check turns the bridge
/// off before any export object is written, never after the command's own
/// Operation was recorded.
pub(crate) fn export_with_config(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
) -> Result<ExportReport, CliError> {
    let observed = refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?;
    let mut report = ExportReport {
        observed,
        updates: Vec::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
    };
    let Some(view_id) = idx.current_view() else {
        return Ok(report);
    };
    let view: View = load(repo, view_id)?;
    let wc: Change = load(repo, &view.working_copy)?;
    let mut exporter = Exporter {
        objects: Objects {
            repo,
            git,
            cfg,
            writer: LooseWriter::new(git.git_dir().join("objects"), cfg.object_format),
            reader: None,
            checker: None,
        },
        attrs_loader: AttributesLoader::new(repo, cfg),
        idx,
        signer,
        mapping,
        resolved: HashMap::new(),
        written: HashMap::new(),
        commits: Vec::new(),
    };
    for revision in wc
        .parents
        .iter()
        .chain(view.branches().iter().map(|(_, id)| id))
        .chain(view.tags().iter().map(|(_, id)| id))
    {
        exporter.resolve(revision, &view.working_copy)?;
    }
    plan_refs(
        repo,
        idx,
        mapping,
        &view,
        wc.parents.first(),
        &exporter.resolved,
        &mut report,
    )?;
    for revision in wc.parents.iter().skip(1) {
        if let Err(reason) = planned(&exporter.resolved, revision)? {
            report.warnings.push(format!(
                "could not export working-copy parent {}: {reason}; restore the missing objects, then run 'ord git sync'",
                hex::encode(revision.digest())
            ));
        }
    }
    exporter.objects.writer.flush()?;
    report.commits = exporter.commits;
    Ok(report)
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store(repo: &Repo, object: &impl Canonical) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

#[derive(Debug)]
enum BuildError {
    Cli(CliError),
    Missing(String),
}

impl From<CliError> for BuildError {
    fn from(error: CliError) -> Self {
        match error {
            CliError::Kernel(KernelError::NotFound(id)) => Self::Missing(format!(
                "ord object {} is missing",
                hex::encode(id.digest())
            )),
            other => Self::Cli(other),
        }
    }
}

type BuildResult<T> = Result<T, BuildError>;
type Resolved = HashMap<ObjectId, Result<GitId, String>>;

enum Visit {
    Enter(ObjectId),
    Finish(ObjectId, Change),
}

struct Exporter<'a> {
    objects: Objects<'a>,
    attrs_loader: AttributesLoader,
    idx: &'a OpIndex,
    signer: &'a Signer,
    mapping: &'a Mapping,
    resolved: Resolved,
    written: HashMap<GitId, usize>,
    commits: Vec<ExportedCommit>,
}

impl Exporter<'_> {
    fn resolve(&mut self, root: &ObjectId, wc: &ObjectId) -> Result<(), CliError> {
        let mut work = vec![Visit::Enter(root.clone())];
        let mut active = HashSet::new();
        while let Some(visit) = work.pop() {
            match visit {
                Visit::Enter(id) => {
                    if self.resolved.contains_key(&id) {
                        continue;
                    }
                    if &id == wc {
                        self.resolved
                            .insert(id, Err("it names the working-copy change".to_owned()));
                        continue;
                    }
                    if let Some(git) = self.mapping.git_for_revision(&id) {
                        if loose_object_exists(self.objects.git, git)
                            || self.objects.read(git, GitObjectType::Commit)?.is_some()
                        {
                            self.resolved.insert(id, Ok(git.clone()));
                            continue;
                        }
                    }
                    let change = load::<Change>(self.objects.repo, &id).map_err(BuildError::from);
                    let Some(change) = self.remember_missing(&id, change)? else {
                        continue;
                    };
                    if !active.insert(id.clone()) {
                        return Err(CliError::GitData("cycle in Revision parents"));
                    }
                    let parents: Vec<_> = change
                        .parents
                        .iter()
                        .rev()
                        .cloned()
                        .map(Visit::Enter)
                        .collect();
                    work.push(Visit::Finish(id, change));
                    work.extend(parents);
                }
                Visit::Finish(id, change) => {
                    active.remove(&id);
                    let built = self.write_revision(&id, change);
                    if let Some(git) = self.remember_missing(&id, built)? {
                        self.resolved.insert(id, Ok(git));
                    }
                }
            }
        }
        Ok(())
    }

    fn remember_missing<T>(
        &mut self,
        revision: &ObjectId,
        result: BuildResult<T>,
    ) -> Result<Option<T>, CliError> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(BuildError::Missing(reason)) => {
                self.resolved.insert(revision.clone(), Err(reason));
                Ok(None)
            }
            Err(BuildError::Cli(error)) => Err(error),
        }
    }

    fn written_commit(&self, git: &GitId) -> Option<&ExportedCommit> {
        self.written
            .get(git)
            .and_then(|index| self.commits.get(*index))
    }

    fn record_for(&self, git: &GitId) -> Result<GitCommitRecord, CliError> {
        let record = self
            .written_commit(git)
            .map(|written| &written.record)
            .or_else(|| self.mapping.commit_record(git))
            .ok_or(CliError::GitData("mapped commit has no Git_Commit_Record"))?;
        load(self.objects.repo, record)
    }

    fn write_revision(&mut self, revision: &ObjectId, change: Change) -> BuildResult<GitId> {
        let parents = change
            .parents
            .iter()
            .map(|id| {
                planned(&self.resolved, id)?
                    .as_ref()
                    .map_err(|reason| BuildError::Missing(reason.clone()))
                    .cloned()
            })
            .collect::<BuildResult<Vec<_>>>()?;
        let old = self
            .mapping
            .git_for_revision(revision)
            .map(|git| self.record_for(git))
            .transpose()?;
        let first = parents
            .first()
            .map(|git| self.record_for(git))
            .transpose()?;
        let parent = change
            .parents
            .first()
            .zip(first.as_ref())
            .map(|(id, record)| {
                let change: Change = load(self.objects.repo, id)?;
                let parsed = parse_commit_body(record.id.format(), &record.body)
                    .map_err(KernelError::from)?;
                Ok::<_, CliError>(ParentDir {
                    sor: Some(change.tree),
                    git: parsed.tree,
                })
            })
            .transpose()?;
        let inherited: &[ForeignEntry] =
            first.as_ref().map_or(&[], GitCommitRecord::foreign_entries);
        let foreign = old
            .as_ref()
            .map_or(inherited, GitCommitRecord::foreign_entries);
        let attrs = self.attrs_loader.load(self.objects.repo, &change.tree)?;
        let parent_attrs = parent
            .as_ref()
            .and_then(|parent| parent.sor.as_ref())
            .map(|tree| self.attrs_loader.load(self.objects.repo, tree))
            .transpose()?;
        let mut scratch = AttributeScratch::new(self.objects.repo, self.objects.cfg);
        let mut trees = TreeBuilder::new(
            &mut self.objects,
            &mut self.attrs_loader,
            &attrs,
            parent_attrs.as_deref(),
            &mut scratch,
            inherited,
        );
        let tree = trees.directory(b"", Some(&change.tree), parent, foreign)?;
        let kept = trees.kept;
        let (body, boundary_parents) = if let Some(old) = old {
            self.rebuild_body(old, &tree, &change.parents, &parents)?
        } else {
            let key = self
                .idx
                .creator(revision)
                .map_or_else(|| self.signer.key().key_id(), |op| op.signer);
            let (name, email) = identity(self.objects.cfg, key);
            let body = commit_body(&NewCommit {
                tree,
                parents,
                name,
                email,
                time_ms: change.time,
                change_id: change.id,
                message: change.description,
            })?;
            (body, Vec::new())
        };
        let git = git_object_id(self.objects.cfg.object_format, GitObjectType::Commit, &body);
        let existing = self
            .written_commit(&git)
            .map(|written| &written.revision)
            .or_else(|| self.mapping.revision_for_git(&git));
        if existing.is_some_and(|id| id != revision) {
            return Err(CliError::GitData("exported commit would map to two Revisions").into());
        }
        self.objects.writer.write(GitObjectType::Commit, &body)?;
        let record = GitCommitRecord::with_boundary_parents(
            git.clone(),
            body,
            revision.clone(),
            Origin::Exported,
            kept,
            boundary_parents,
        )
        .map_err(CliError::from)?;
        let record = store(self.objects.repo, &record)?;
        self.written.insert(git.clone(), self.commits.len());
        self.commits.push(ExportedCommit {
            git: git.clone(),
            record,
            revision: revision.clone(),
        });
        Ok(git)
    }

    fn rebuild_body(
        &mut self,
        old: GitCommitRecord,
        tree: &GitId,
        revisions: &[ObjectId],
        parents: &[GitId],
    ) -> BuildResult<(Vec<u8>, Vec<GitId>)> {
        let parsed = parse_commit_body(old.id.format(), &old.body)
            .map_err(KernelError::from)
            .map_err(CliError::from)?;
        let mut keep_exact = &parsed.tree == tree;
        for parent in &parsed.parents {
            let is_boundary = old.boundary_parents().contains(parent);
            let mapped = !is_boundary
                && self
                    .mapping
                    .revision_for_git(parent)
                    .is_some_and(|id| revisions.contains(id));
            if (keep_exact || !mapped)
                && self.objects.read(parent, GitObjectType::Commit)?.is_none()
            {
                if !mapped {
                    return Err(BuildError::Missing(format!(
                        "boundary commit {} is missing from Git",
                        git_hex(parent)
                    )));
                }
                keep_exact = false;
            }
        }
        if keep_exact {
            let boundary_parents = old.boundary_parents().to_vec();
            return Ok((old.body, boundary_parents));
        }
        Ok((
            replace_tree_and_parents(&old.body, tree, parents),
            Vec::new(),
        ))
    }
}

fn replace_tree_and_parents(body: &[u8], tree: &GitId, parents: &[GitId]) -> Vec<u8> {
    let lines = body.split_inclusive(|&byte| byte == b'\n').skip(1);
    let mut out = format!("tree {}\n", git_hex(tree)).into_bytes();
    for parent in parents {
        out.extend_from_slice(format!("parent {}\n", git_hex(parent)).as_bytes());
    }
    for line in lines.skip_while(|line| line.starts_with(b"parent ")) {
        out.extend_from_slice(line);
    }
    out
}

fn git_hex(id: &GitId) -> String {
    hex::encode(id.bytes())
}

/// Whether the object is present as a loose object file, without starting
/// `git cat-file`. Packed objects return false here and are read through Git.
fn loose_object_exists(git: &Git, id: &GitId) -> bool {
    let hex = git_hex(id);
    let Some((shard, name)) = hex.split_at_checked(2) else {
        return false;
    };
    fs::metadata(git.git_dir().join("objects").join(shard).join(name)).is_ok()
}

fn identity(cfg: &GitConfig, key: KeyId) -> (Vec<u8>, Vec<u8>) {
    let prefix: String = hex::encode(key.as_bytes()).chars().take(12).collect();
    let name = cfg
        .name
        .clone()
        .unwrap_or_else(|| format!("ord {prefix}").into_bytes());
    let email = cfg
        .email
        .clone()
        .unwrap_or_else(|| format!("{prefix}@ord.invalid").into_bytes());
    (name, email)
}

#[cfg(test)]
std::thread_local! {
    static EXPORT_GIT_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_export_git_tree_read() {
    EXPORT_GIT_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_export_git_tree_reads() -> usize {
    EXPORT_GIT_TREE_READS.with(|count| count.replace(0))
}

struct Objects<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    writer: LooseWriter,
    reader: Option<CatFile>,
    checker: Option<CatFileCheck>,
}

impl Objects<'_> {
    fn exists(&mut self, id: &GitId, expected: GitObjectType) -> Result<bool, CliError> {
        if id.format() != self.cfg.object_format {
            return Err(CliError::GitData(
                "object ID does not match Git's object format",
            ));
        }
        if loose_object_exists(self.git, id) {
            return Ok(true);
        }
        let checker = match &mut self.checker {
            Some(checker) => checker,
            slot => slot.insert(CatFileCheck::start(self.git)?),
        };
        match checker.check(id)? {
            Some(kind) if kind == expected => Ok(true),
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during export",
            )),
            None => Ok(false),
        }
    }

    fn read(&mut self, id: &GitId, expected: GitObjectType) -> Result<Option<Vec<u8>>, CliError> {
        if id.format() != self.cfg.object_format {
            return Err(CliError::GitData(
                "object ID does not match Git's object format",
            ));
        }
        #[cfg(test)]
        if expected == GitObjectType::Tree {
            record_export_git_tree_read();
        }
        let reader = match &mut self.reader {
            Some(reader) => reader,
            slot => slot.insert(CatFile::start(self.git)?),
        };
        match reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(Some(body)),
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during export",
            )),
            None => Ok(None),
        }
    }

    fn require_foreign(&mut self, entry: &ForeignEntry) -> BuildResult<()> {
        let mut budget = TreeBudget::default();
        let initial_depth = if entry.path.is_empty() {
            0
        } else {
            entry.path.split(|&b| b == b'/').count()
        };
        let mut work = vec![(
            initial_depth,
            entry.path.len(),
            u64::from(entry.mode),
            entry.id.clone(),
        )];
        let mut visited = HashSet::new();
        while let Some((depth, prefix_len, mode, id)) = work.pop() {
            let kind = match mode & 0o170000 {
                0o160000 => continue,
                0o040000 => GitObjectType::Tree,
                _ => GitObjectType::Blob,
            };
            if kind == GitObjectType::Tree {
                budget.check_depth(depth)?;
            }
            if !visited.insert((kind, id.clone())) {
                continue;
            }
            let Some(body) = self.read(&id, kind)? else {
                return Err(BuildError::Missing(format!(
                    "Git object {} for foreign entry {} is missing",
                    git_hex(&id),
                    escape(&entry.path)
                )));
            };
            if kind == GitObjectType::Tree {
                let entries = parse_tree(self.cfg.object_format, &body)?;
                budget.enter_raw(
                    depth,
                    prefix_len,
                    entries.iter().map(|entry| entry.name.len()),
                )?;
                let child_depth = depth.saturating_add(1);
                let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
                for child in entries.into_iter().rev() {
                    let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                    work.push((child_depth, child_prefix_len, child.mode, child.id));
                }
            }
        }
        Ok(())
    }
}

struct ParentDir {
    sor: Option<ObjectId>,
    git: GitId,
}

struct TreeBuilder<'a, 'repo> {
    objects: &'a mut Objects<'repo>,
    attrs_loader: &'a mut AttributesLoader,
    attrs: &'a Attributes,
    parent_attrs: Option<&'a Attributes>,
    same_tree_attrs: bool,
    scratch: &'a mut AttributeScratch,
    inherited: &'a [ForeignEntry],
    kept: Vec<ForeignEntry>,
}

impl<'a, 'repo> TreeBuilder<'a, 'repo> {
    fn new(
        objects: &'a mut Objects<'repo>,
        attrs_loader: &'a mut AttributesLoader,
        attrs: &'a Attributes,
        parent_attrs: Option<&'a Attributes>,
        scratch: &'a mut AttributeScratch,
        inherited: &'a [ForeignEntry],
    ) -> Self {
        let same_tree_attrs = parent_attrs.is_some_and(|parent| {
            std::ptr::eq(parent, attrs) || parent.tree_files() == attrs.tree_files()
        });
        Self {
            objects,
            attrs_loader,
            attrs,
            parent_attrs,
            same_tree_attrs,
            scratch,
            inherited,
            kept: Vec::new(),
        }
    }
}

enum EnterDir<'f> {
    Reused(GitId),
    Frame(DirFrame<'f>),
}

struct DirFrame<'f> {
    parent_name: Option<Vec<u8>>,
    path: Vec<u8>,
    prefix: Vec<u8>,
    depth: usize,
    tree: Tree,
    tree_index: usize,
    parent_sor: Tree,
    parent_git: BTreeMap<Vec<u8>, GitTreeEntry>,
    foreign: &'f [ForeignEntry],
    foreign_rest: &'f [ForeignEntry],
    entries: Vec<GitTreeEntry>,
}

impl TreeBuilder<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    fn enter_directory<'f>(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        path: Vec<u8>,
        depth: usize,
        sor: Option<&ObjectId>,
        parent: Option<ParentDir>,
        foreign: &'f [ForeignEntry],
    ) -> BuildResult<EnterDir<'f>> {
        budget.check_depth(depth)?;
        let prefix = join(&path, b"");
        let parent_git = if let Some(parent) = &parent {
            if sor == parent.sor.as_ref() && foreign == below(self.inherited, &prefix) {
                if self.objects.exists(&parent.git, GitObjectType::Tree)? {
                    for entry in foreign {
                        self.objects.require_foreign(entry)?;
                    }
                    self.kept.extend_from_slice(foreign);
                    return Ok(EnterDir::Reused(parent.git.clone()));
                }
                Vec::new()
            } else if let Some(body) = self.objects.read(&parent.git, GitObjectType::Tree)? {
                parse_tree(self.objects.cfg.object_format, &body)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let parent_git: BTreeMap<Vec<u8>, GitTreeEntry> = parent_git
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect();
        let parent_sor = parent
            .and_then(|parent| parent.sor)
            .map(|id| load::<Tree>(self.objects.repo, &id))
            .transpose()?
            .unwrap_or_default();
        let tree = sor
            .map(|id| load::<Tree>(self.objects.repo, id))
            .transpose()?
            .unwrap_or_default();
        budget.enter(&tree, &path)?;
        Ok(EnterDir::Frame(DirFrame {
            parent_name,
            path,
            prefix,
            depth,
            tree,
            tree_index: 0,
            parent_sor,
            parent_git,
            foreign,
            foreign_rest: foreign,
            entries: Vec::new(),
        }))
    }

    fn directory(
        &mut self,
        path: &[u8],
        sor: Option<&ObjectId>,
        parent: Option<ParentDir>,
        foreign: &[ForeignEntry],
    ) -> BuildResult<GitId> {
        let mut budget = TreeBudget::default();
        let initial_depth = if path.is_empty() {
            0
        } else {
            path.split(|&b| b == b'/').count()
        };
        let root = match self.enter_directory(
            &mut budget,
            None,
            path.to_vec(),
            initial_depth,
            sor,
            parent,
            foreign,
        )? {
            EnterDir::Reused(id) => return Ok(id),
            EnterDir::Frame(frame) => frame,
        };
        if let Some(sor_id) = sor {
            self.attrs_loader
                .validate_tree_budget(self.objects.repo.store(), sor_id, path)?;
        }
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty export tree stack").into());
                };
                while let Some(entry) = frame.tree.entries().get(frame.tree_index) {
                    frame.tree_index = frame.tree_index.saturating_add(1);
                    let child_path = join(&frame.path, &entry.name);
                    let had = frame.parent_git.get(entry.name.as_slice());
                    if entry.kind == EntryKind::Directory {
                        let child_prefix = join(&child_path, b"");
                        let child_parent = parent_dir(frame.parent_sor.get(&entry.name), had);
                        let child_foreign = below(frame.foreign, &child_prefix);
                        next_child = Some((
                            entry.name.clone(),
                            child_path,
                            frame.depth.saturating_add(1),
                            Some(entry.target.clone()),
                            child_parent,
                            child_foreign,
                        ));
                        break;
                    }
                    if let Some(id) =
                        self.leaf(&child_path, entry, frame.parent_sor.get(&entry.name), had)?
                    {
                        frame.entries.push(GitTreeEntry {
                            mode: mode(entry.kind),
                            name: entry.name.clone(),
                            id,
                        });
                    }
                }
                if next_child.is_none() {
                    while let Some(entry) = frame.foreign_rest.first() {
                        let relative = entry
                            .path
                            .strip_prefix(frame.prefix.as_slice())
                            .ok_or(CliError::GitData("foreign entry path"))?;
                        let mut parts = relative.splitn(2, |&byte| byte == b'/');
                        let name = parts
                            .next()
                            .filter(|name| !name.is_empty())
                            .ok_or(CliError::GitData("empty foreign entry path component"))?;
                        let child_path = join(&frame.path, name);
                        if parts.next().is_none() {
                            frame.foreign_rest = frame
                                .foreign_rest
                                .get(1..)
                                .ok_or(CliError::GitData("foreign entry range"))?;
                            if frame.tree.get(name).is_none() {
                                budget.enter_raw(
                                    frame.depth,
                                    frame.path.len(),
                                    std::iter::once(name.len()),
                                )?;
                                self.objects.require_foreign(entry)?;
                                self.kept.push(entry.clone());
                                frame.entries.push(GitTreeEntry {
                                    mode: u64::from(entry.mode),
                                    name: name.to_vec(),
                                    id: entry.id.clone(),
                                });
                            }
                        } else {
                            let child_prefix = join(&child_path, b"");
                            let group = below(frame.foreign_rest, &child_prefix);
                            frame.foreign_rest = frame
                                .foreign_rest
                                .get(group.len()..)
                                .ok_or(CliError::GitData("foreign entry range"))?;
                            if frame.tree.get(name).is_none() {
                                budget.enter_raw(
                                    frame.depth,
                                    frame.path.len(),
                                    std::iter::once(name.len()),
                                )?;
                                let had = frame.parent_git.get(name);
                                let child_parent = parent_dir(frame.parent_sor.get(name), had);
                                next_child = Some((
                                    name.to_vec(),
                                    child_path,
                                    frame.depth.saturating_add(1),
                                    None,
                                    child_parent,
                                    group,
                                ));
                                break;
                            }
                        }
                    }
                }
            }
            if let Some((name, child_path, child_depth, child_sor, child_parent, child_foreign)) =
                next_child
            {
                match self.enter_directory(
                    &mut budget,
                    Some(name.clone()),
                    child_path,
                    child_depth,
                    child_sor.as_ref(),
                    child_parent,
                    child_foreign,
                )? {
                    EnterDir::Reused(id) => {
                        if let Some(parent) = stack.last_mut() {
                            parent.entries.push(GitTreeEntry {
                                mode: mode(EntryKind::Directory),
                                name,
                                id,
                            });
                        }
                    }
                    EnterDir::Frame(child) => stack.push(child),
                }
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Err(CliError::GitData("empty export tree stack").into());
            };
            let id = self
                .objects
                .writer
                .write(GitObjectType::Tree, &tree_body(&frame.entries)?)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing directory entry name"))?;
                parent.entries.push(GitTreeEntry {
                    mode: mode(EntryKind::Directory),
                    name,
                    id,
                });
            } else {
                return Ok(id);
            }
        }
    }

    fn reuse_parent_blob(
        &mut self,
        entry: &TreeEntry,
        parent_sor: Option<&TreeEntry>,
        parent: Option<&GitTreeEntry>,
    ) -> Result<Option<GitId>, CliError> {
        let (Some(prev), Some(had)) = (parent_sor, parent) else {
            return Ok(None);
        };
        if (prev.kind, &prev.target) != (entry.kind, &entry.target) || had.mode != mode(entry.kind)
        {
            return Ok(None);
        }
        if self.objects.exists(&had.id, GitObjectType::Blob)? {
            Ok(Some(had.id.clone()))
        } else {
            Ok(None)
        }
    }

    fn leaf(
        &mut self,
        path: &[u8],
        entry: &TreeEntry,
        parent_sor: Option<&TreeEntry>,
        parent: Option<&GitTreeEntry>,
    ) -> BuildResult<Option<GitId>> {
        let store = self.objects.repo.store();
        let body = match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let attrs = self.attrs.for_path(path)?;
                if let (Some(prev), Some(had), Some(parent_attrs)) =
                    (parent_sor, parent, self.parent_attrs)
                {
                    if (prev.kind, &prev.target) == (entry.kind, &entry.target)
                        && had.mode == mode(entry.kind)
                        && !attrs.filter
                        && !attrs.ident
                        && !attrs.encoding
                        && (self.same_tree_attrs || parent_attrs.for_path(path)? == attrs)
                        && self.objects.exists(&had.id, GitObjectType::Blob)?
                    {
                        return Ok(Some(had.id.clone()));
                    }
                }
                let bytes = read_blob_source(store, &entry.target)?;
                let parent_blob = match parent {
                    Some(had)
                        if convert::needs_parent(&attrs, self.objects.cfg, &bytes)
                            && matches!(had.mode & 0o170000, 0o100000 | 0o120000) =>
                    {
                        self.objects.read(&had.id, GitObjectType::Blob)?
                    }
                    _ => None,
                };
                match convert::clean(&attrs, self.objects.cfg, &bytes, parent_blob.as_deref())? {
                    Cleaned::Bytes(bytes) => bytes,
                    Cleaned::AskGit => {
                        let id = convert::clean_with_git(
                            self.objects.git,
                            self.scratch,
                            self.attrs,
                            self.objects.cfg.object_format,
                            path,
                            &bytes,
                        )?;
                        return Ok(Some(id));
                    }
                }
            }
            EntryKind::Symlink => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_sor, parent)? {
                    return Ok(Some(id));
                }
                read_blob_source(store, &entry.target)?
            }
            EntryKind::Conflict => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_sor, parent)? {
                    return Ok(Some(id));
                }
                let conflict = load::<Conflict>(self.objects.repo, &entry.target)?;
                let Some(bytes) = conflict::render(store, &conflict)? else {
                    return Ok(None);
                };
                bytes
            }
            EntryKind::Submodule => {
                let link = load::<GitLink>(self.objects.repo, &entry.target)?;
                if link.id.format() != self.objects.cfg.object_format {
                    return Err(
                        CliError::GitData("submodule object format does not match Git").into(),
                    );
                }
                return Ok(Some(link.id));
            }
            EntryKind::Directory => return Err(CliError::GitData("expected a tree leaf").into()),
        };
        Ok(Some(self.objects.writer.write(GitObjectType::Blob, &body)?))
    }
}

fn parent_dir(sor: Option<&TreeEntry>, git: Option<&GitTreeEntry>) -> Option<ParentDir> {
    let git = git.filter(|entry| entry.mode & 0o170000 == mode(EntryKind::Directory))?;
    Some(ParentDir {
        sor: sor
            .filter(|entry| entry.kind == EntryKind::Directory)
            .map(|entry| entry.target.clone()),
        git: git.id.clone(),
    })
}

fn below<'a>(foreign: &'a [ForeignEntry], prefix: &[u8]) -> &'a [ForeignEntry] {
    let start = foreign.partition_point(|entry| entry.path.as_slice() < prefix);
    let tail = foreign.get(start..).unwrap_or_default();
    let len = tail.partition_point(|entry| entry.path.starts_with(prefix));
    tail.get(..len).unwrap_or_default()
}

fn join(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn mode(kind: EntryKind) -> u64 {
    match kind {
        EntryKind::File | EntryKind::Conflict => 0o100644,
        EntryKind::Executable => 0o100755,
        EntryKind::Symlink => 0o120000,
        EntryKind::Directory => 0o040000,
        EntryKind::Submodule => 0o160000,
    }
}

const MAIN_REF: &[u8] = b"refs/heads/main";

fn ref_name(branch: &[u8]) -> Vec<u8> {
    if let Some(parked) = branch.strip_prefix(b"parked:") {
        let mut parts = parked.rsplitn(2, |&byte| byte == b':');
        if let (Some(number), Some(name)) = (parts.next(), parts.next()) {
            if !name.is_empty() && !number.is_empty() && number.iter().all(u8::is_ascii_digit) {
                return [b"refs/sor/parked/", name, b"/", number].concat();
            }
        }
    }
    [b"refs/heads/", branch].concat()
}

fn planned<'a>(
    resolved: &'a Resolved,
    id: &ObjectId,
) -> Result<&'a Result<GitId, String>, CliError> {
    resolved
        .get(id)
        .ok_or(CliError::GitData("Revision was not planned for export"))
}

fn view_has_ref_branch(view: &View, name: &[u8]) -> bool {
    if let Some(branch) = branch_for_ref(name) {
        view.branch(&branch).is_some()
    } else if let Some(tag) = tag_for_ref(name) {
        view.tag(&tag).is_some()
    } else {
        false
    }
}

/// Finds observed refs whose absence from the View is a Repository-side
/// deletion. A sync boundary normally ends the search, but a ref still present
/// in the Sync_Point was never physically deleted; for those refs the search
/// crosses git sync Operations until it finds either the Repository operation
/// that removed the branch or the operation that created this incarnation.
fn repository_deletion_intent(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    candidates: &BTreeSet<Vec<u8>>,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    let sync_refs: BTreeSet<Vec<u8>> = mapping
        .sync_point()
        .map(|sync| sync.refs().iter().map(|(name, _)| name.clone()).collect())
        .unwrap_or_default();
    let mut undecided = candidates.clone();
    let mut deletions = BTreeSet::new();
    for op in idx.ops().iter().rev() {
        if undecided.is_empty() {
            break;
        }
        if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
            undecided.retain(|name| sync_refs.contains(name));
            if undecided.is_empty() {
                break;
            }
        }
        let before_has = if let Some(input) = &op.input_view {
            let before: View = load(repo, input)?;
            undecided
                .iter()
                .map(|name| (name.clone(), view_has_ref_branch(&before, name)))
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };
        let after: View = load(repo, &op.output_view)?;
        let remaining = undecided.iter().cloned().collect::<Vec<_>>();
        for name in remaining {
            let before = before_has.get(&name).copied().unwrap_or(false);
            let after = view_has_ref_branch(&after, &name);
            if before && !after {
                if op.op_type == op_type::GIT_IMPORT {
                    // A Git-side deletion is not Repository-side deletion
                    // intent. Keep looking through it: if Git later recreated
                    // the ref, that creation will end the search instead.
                } else {
                    deletions.insert(name.clone());
                    undecided.remove(&name);
                }
            } else if !before && after {
                undecided.remove(&name);
            }
        }
    }
    Ok(deletions)
}

fn plan_refs(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    view: &View,
    head_parent: Option<&ObjectId>,
    resolved: &Resolved,
    report: &mut ExportReport,
) -> Result<(), CliError> {
    let mut branches = BTreeMap::new();
    for (branch, revision) in view.branches() {
        let name = ref_name(branch);
        let target = match planned(resolved, revision)? {
            Ok(git) => Some(git.clone()),
            Err(reason) => {
                warn_unchanged(report, &name, reason);
                None
            }
        };
        branches.insert(name, target);
    }
    let mut desired_refs = branches.clone();
    for (tag, revision) in view.tags() {
        let name = ref_for_tag(tag);
        if revision == &view.working_copy {
            warn_unchanged(report, &name, "it names the working-copy change");
            desired_refs.insert(name, None);
            continue;
        }
        let target = match planned(resolved, revision)? {
            Ok(git) => Some(git.clone()),
            Err(reason) => {
                warn_unchanged(report, &name, reason);
                None
            }
        };
        desired_refs.insert(name, target);
    }
    let mut candidates: BTreeSet<_> = report
        .observed
        .refs
        .keys()
        .filter(|name| !desired_refs.contains_key(*name))
        .cloned()
        .collect();
    let mut updates = Vec::new();
    for (name, target) in &desired_refs {
        if let Some(git) = target {
            let observed_commit = report.observed.refs.get(name);
            if observed_commit != Some(git) {
                let old = report.observed.raw_ref_oid(name).cloned();
                updates.push(RefUpdate {
                    name: name.clone(),
                    old,
                    new: Some(git.clone()),
                });
            }
        }
    }
    for name in repository_deletion_intent(repo, idx, mapping, &candidates)? {
        if candidates.remove(&name) {
            let old = report.observed.raw_ref_oid(&name).cloned();
            updates.push(RefUpdate {
                name,
                old,
                new: None,
            });
        }
    }
    updates.sort_by(|left, right| left.name.cmp(&right.name));
    report.updates = updates;
    let (target, head_commit) = match head_parent {
        None => (Some(HeadState::Unborn(MAIN_REF.to_vec())), None),
        Some(revision) => match planned(resolved, revision)? {
            Ok(git) => (
                Some(target_head(mapping, &branches, git)),
                Some(git.clone()),
            ),
            Err(reason) => {
                warn_unchanged(report, b"HEAD", reason);
                (None, None)
            }
        },
    };
    report.head_commit = head_commit;
    report.head = target.filter(|head| *head != report.observed.head);
    Ok(())
}

/// Rehydrates missing Git commits named in `commit_records` (parents first)
/// from their stored `GitCommitRecord`s and Sor `Change`s, verifying each
/// rebuilt tree and commit ID against the record. Returns warnings for any
/// commit that could not be rebuilt because an external dependency is missing.
pub(crate) fn rehydrate_commits(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    mapping: &Mapping,
    commit_records: &[ObjectId],
) -> Result<Vec<String>, CliError> {
    let mut warnings = Vec::new();
    if commit_records.is_empty() {
        return Ok(warnings);
    }
    let mut objects = Objects {
        repo,
        git,
        cfg,
        writer: LooseWriter::new(git.git_dir().join("objects"), cfg.object_format),
        reader: None,
        checker: None,
    };
    let mut attrs_loader = AttributesLoader::new(repo, cfg);
    let mut known_records: HashMap<GitId, GitCommitRecord> = HashMap::new();
    for record_id in commit_records {
        let record: GitCommitRecord = load(repo, record_id)?;
        if objects.exists(&record.id, GitObjectType::Commit)? {
            known_records.insert(record.id.clone(), record);
            continue;
        }
        let parsed =
            parse_commit_body(record.id.format(), &record.body).map_err(KernelError::from)?;
        let expected_id = git_object_id(cfg.object_format, GitObjectType::Commit, &record.body);
        if expected_id != record.id {
            return Err(CliError::GitData(
                "planned Git commit record ID does not match its body",
            ));
        }
        let mut missing_parent = None;
        for parent in &parsed.parents {
            if !objects.exists(parent, GitObjectType::Commit)? {
                missing_parent = Some(parent.clone());
                break;
            }
        }
        if let Some(parent) = missing_parent {
            warnings.push(format!(
                "could not rebuild pruned Git commit {}: parent commit {} is missing from Git",
                git_hex(&record.id),
                git_hex(&parent)
            ));
            continue;
        }
        let change: Change = match load(repo, &record.revision) {
            Ok(change) => change,
            Err(CliError::Kernel(KernelError::NotFound(id))) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: ord object {} is missing",
                    git_hex(&record.id),
                    hex::encode(id.digest())
                ));
                continue;
            }
            Err(err) => return Err(err),
        };
        let first_parent_record = match parsed.parents.first() {
            Some(parent_git) => {
                if let Some(parent_rec) = known_records.get(parent_git) {
                    Some(parent_rec.clone())
                } else if let Some(parent_rec_id) = mapping.commit_record(parent_git) {
                    match load::<GitCommitRecord>(repo, parent_rec_id) {
                        Ok(parent_rec) => {
                            known_records.insert(parent_git.clone(), parent_rec.clone());
                            Some(parent_rec)
                        }
                        Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                        Err(err) => return Err(err),
                    }
                } else {
                    None
                }
            }
            None => None,
        };
        let parent_dir = match first_parent_record.as_ref() {
            Some(parent_rec) => {
                let parent_parsed = parse_commit_body(parent_rec.id.format(), &parent_rec.body)
                    .map_err(KernelError::from)?;
                let sor = match load::<Change>(repo, &parent_rec.revision) {
                    Ok(parent_change) => Some(parent_change.tree),
                    Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                    Err(err) => return Err(err),
                };
                Some(ParentDir {
                    sor,
                    git: parent_parsed.tree,
                })
            }
            None => match parsed.parents.first() {
                Some(parent_git) => {
                    let first_parent_git_tree = objects
                        .read(parent_git, GitObjectType::Commit)?
                        .map(|body| {
                            parse_commit_body(parent_git.format(), &body)
                                .map(|parsed_parent| parsed_parent.tree)
                                .map_err(KernelError::from)
                        })
                        .transpose()?;
                    let parent_sor = match change.parents.first() {
                        Some(id) => match load::<Change>(repo, id) {
                            Ok(parent_change) => Some(parent_change.tree),
                            Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                            Err(err) => return Err(err),
                        },
                        None => None,
                    };
                    first_parent_git_tree.map(|git| ParentDir {
                        sor: parent_sor,
                        git,
                    })
                }
                None => None,
            },
        };
        let inherited: &[ForeignEntry] = first_parent_record
            .as_ref()
            .filter(|_| parent_dir.is_some())
            .map_or(&[], GitCommitRecord::foreign_entries);
        let attrs = attrs_loader.load(repo, &change.tree)?;
        let parent_attrs = match parent_dir.as_ref().and_then(|parent| parent.sor.as_ref()) {
            Some(tree) => match attrs_loader.load(repo, tree) {
                Ok(parent_attrs) => Some(parent_attrs),
                Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let mut scratch = AttributeScratch::new(repo, cfg);
        let built = {
            let mut trees = TreeBuilder::new(
                &mut objects,
                &mut attrs_loader,
                &attrs,
                parent_attrs.as_deref(),
                &mut scratch,
                inherited,
            );
            trees.directory(
                b"",
                Some(&change.tree),
                parent_dir,
                record.foreign_entries(),
            )
        };
        match built {
            Ok(rebuilt_tree) => {
                if rebuilt_tree != parsed.tree {
                    warnings.push(format!(
                        "could not rebuild pruned Git commit {}: rebuilt tree {} did not match planned tree {}",
                        git_hex(&record.id),
                        git_hex(&rebuilt_tree),
                        git_hex(&parsed.tree)
                    ));
                    continue;
                }
                objects.writer.write(GitObjectType::Commit, &record.body)?;
                known_records.insert(record.id.clone(), record);
                // Reset cat-file so subsequent parent/target checks see the
                // newly written loose commit immediately.
                objects.reader = None;
                objects.checker = None;
            }
            Err(BuildError::Missing(reason)) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: {reason}",
                    git_hex(&record.id)
                ));
            }
            Err(BuildError::Cli(err)) => return Err(err),
        }
    }
    objects.writer.flush()?;
    Ok(warnings)
}

fn target_head(
    mapping: &Mapping,
    branches: &BTreeMap<Vec<u8>, Option<GitId>>,
    git: &GitId,
) -> HeadState {
    let points_to_head = |name: &[u8]| branches.get(name).and_then(Option::as_ref) == Some(git);
    if let Some(HeadState::Attached(name)) = mapping.sync_point().map(|sync| &sync.head) {
        if points_to_head(name) {
            return HeadState::Attached(name.clone());
        }
    }
    if points_to_head(MAIN_REF) {
        HeadState::Attached(MAIN_REF.to_vec())
    } else {
        HeadState::Detached(git.clone())
    }
}

fn warn_unchanged(report: &mut ExportReport, name: &[u8], reason: &str) {
    report.warnings.push(format!(
        "left {} unchanged: {reason}; restore the missing objects, then run 'ord git sync'",
        escape(name)
    ));
}

#[cfg(test)]
mod tests {
    mod export {
        use std::fs;

        use pqvcs_kernel::chunk::{store_file, ChunkerParams};
        use pqvcs_kernel::git::{GitSyncRecord, ObjectFormat};
        use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide};

        use super::super::*;
        use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
        use crate::git::mapping;
        use crate::ops::record;
        use crate::ops::test_support::{fixture, init, Fixture};

        const FORMAT: ObjectFormat = ObjectFormat::Sha1;

        struct Scratch {
            fixture: Fixture,
            git: Git,
            _env: EnvGuard,
        }

        impl Scratch {
            fn new() -> Self {
                let mut env = EnvGuard::new();
                let mut fixture = fixture();
                let home = fixture.repo.dir().join("test-home");
                fs::create_dir(&home).unwrap();
                isolate_git_env(&mut env, &home);
                env.remove("ORD_GIT");
                init(&mut fixture);
                let root = fixture.repo.root();
                let out = real_git(root, &["init", "--template=", "-qb", "main"]);
                assert!(out.status.success(), "git init: {out:?}");
                let git = Git::find(root).unwrap();
                let scratch = Self {
                    fixture,
                    git,
                    _env: env,
                };
                scratch.git(&["config", "user.name", "Export Test"]);
                scratch.git(&["config", "user.email", "export@ord.invalid"]);
                scratch.git(&["config", "core.autocrlf", "false"]);
                scratch.git(&["config", "core.filemode", "false"]);
                scratch
            }

            fn git(&self, args: &[&str]) -> Vec<u8> {
                let out = real_git(self.fixture.repo.root(), args);
                assert!(out.status.success(), "git {args:?}: {out:?}");
                out.stdout
            }

            fn writer(&self) -> LooseWriter {
                LooseWriter::new(self.git.git_dir().join("objects"), FORMAT)
            }

            fn remove_object(&self, git: &GitId) {
                let hex = git_hex(git);
                let (dir, name) = hex.split_at(2);
                fs::remove_file(self.git.git_dir().join("objects").join(dir).join(name)).unwrap();
            }

            fn plan(&mut self) -> ExportReport {
                let f = &mut self.fixture;
                let mapping = mapping::load(&f.repo, &f.idx).unwrap();
                let len = f.idx.ops().len();
                let report = export(&f.repo, &mut f.idx, &f.device, &mapping, &self.git).unwrap();
                assert_eq!(
                    f.idx.ops().len(),
                    len,
                    "object export recorded an Operation"
                );
                report
            }

            fn record_sync(&mut self, kind: u64, view: &View, sync: &GitSyncRecord) {
                let f = &mut self.fixture;
                let sync = store(&f.repo, sync).unwrap();
                record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap();
            }

            fn revision(&self, tag: u8, tree: &ObjectId, parents: &[ObjectId]) -> ObjectId {
                store(
                    &self.fixture.repo,
                    &Change {
                        id: ChangeId([tag; 16]),
                        parents: parents.to_vec(),
                        predecessors: vec![],
                        tree: tree.clone(),
                        description: format!("revision {tag}\n").into_bytes(),
                        time: 1_700_000_000_987,
                    },
                )
                .unwrap()
            }

            fn save(&mut self, tip: &ObjectId, branches: &[(&[u8], &ObjectId)]) -> View {
                let empty = store(&self.fixture.repo, &Tree::empty()).unwrap();
                let wc = self.revision(99, &empty, std::slice::from_ref(tip));
                let branches = branches
                    .iter()
                    .map(|(name, id)| (name.to_vec(), (*id).clone()))
                    .collect();
                let view = View::new(wc.clone(), branches).unwrap();
                let f = &mut self.fixture;
                record(
                    &f.repo,
                    &mut f.idx,
                    &f.device,
                    op_type::SAVE,
                    &view,
                    &[tip.clone(), wc],
                    None,
                )
                .unwrap();
                view
            }

            fn remember_export(&mut self, view: &View, report: &ExportReport) {
                let mut refs = Vec::new();
                for update in &report.updates {
                    let git = update.new.as_ref().unwrap();
                    let name = std::str::from_utf8(&update.name).unwrap();
                    self.git(&["update-ref", name, &git_hex(git)]);
                    refs.push((update.name.clone(), git.clone()));
                }
                let sync = GitSyncRecord::new(
                    FORMAT,
                    report.head.clone().unwrap(),
                    refs,
                    report
                        .commits
                        .iter()
                        .map(|item| item.record.clone())
                        .collect(),
                    vec![],
                )
                .unwrap();
                self.record_sync(op_type::GIT_EXPORT, view, &sync);
            }

            fn record_of(&self, commit: &ExportedCommit) -> GitCommitRecord {
                load(&self.fixture.repo, &commit.record).unwrap()
            }

            fn tree_of(&self, id: &GitId) -> Vec<GitTreeEntry> {
                let mut reader = CatFile::start(&self.git).unwrap();
                let (kind, body) = reader.read(id).unwrap().unwrap();
                assert_eq!(kind, GitObjectType::Tree);
                parse_tree(FORMAT, &body).unwrap()
            }

            fn raw(&self, kind: &str, id: &GitId) -> Vec<u8> {
                self.git(&["cat-file", kind, &git_hex(id)])
            }
        }

        fn entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
            TreeEntry {
                name: name.to_vec(),
                kind,
                target,
            }
        }

        fn blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
            store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap()
        }

        fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
            store(repo, &Tree::new(entries).unwrap()).unwrap()
        }

        fn get<'a>(entries: &'a [GitTreeEntry], name: &[u8]) -> &'a GitTreeEntry {
            entries.iter().find(|entry| entry.name == name).unwrap()
        }

        #[test]
        fn writes_parent_first_with_git_modes_and_reuses_unchanged_directory() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let raw = blob(repo, b"raw\r\n");
            let subdir = tree(repo, vec![entry(b"raw", EntryKind::File, raw)]);
            let parent_tree = tree(
                repo,
                vec![entry(b"dir", EntryKind::Directory, subdir.clone())],
            );
            let parent = scratch.revision(1, &parent_tree, &[]);
            let second_parent = scratch.revision(2, &parent_tree, &[]);
            let conflict = store(
                repo,
                &Conflict {
                    origin: ConflictOrigin::UndoRun,
                    current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\r\n")),
                    base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
                    other: ConflictSide::absent(),
                },
            )
            .unwrap();
            let link = GitId::new(FORMAT, &[7; 20]).unwrap();
            let module = store(repo, &GitLink { id: link.clone() }).unwrap();
            let tip_tree = tree(
                repo,
                vec![
                    entry(b"dir", EntryKind::Directory, subdir),
                    entry(b".gitattributes", EntryKind::File, blob(repo, b"* text\n")),
                    entry(b"regular", EntryKind::File, blob(repo, b"one\r\ntwo\r\n")),
                    entry(
                        b"executable",
                        EntryKind::Executable,
                        blob(repo, b"#!script\r\n"),
                    ),
                    entry(b"link", EntryKind::Symlink, blob(repo, b"regular")),
                    entry(b"conflicted", EntryKind::Conflict, conflict),
                    entry(b"module", EntryKind::Submodule, module),
                ],
            );
            let tip = scratch.revision(3, &tip_tree, &[parent.clone(), second_parent.clone()]);
            scratch.save(&tip, &[(b"main", &tip)]);
            let report = scratch.plan();
            assert!(report.warnings.is_empty());
            assert!(report.observed.refs.is_empty());
            assert_eq!(report.observed.head, HeadState::Unborn(MAIN_REF.to_vec()));
            assert_eq!(report.head, Some(HeadState::Attached(MAIN_REF.to_vec())));
            assert!(!scratch.git.git_dir().join("index").exists());
            assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
            assert!(scratch.git(&["for-each-ref"]).is_empty());
            assert_eq!(
                report
                    .commits
                    .iter()
                    .map(|item| &item.revision)
                    .collect::<Vec<_>>(),
                vec![&parent, &second_parent, &tip]
            );
            let parent_record = scratch.record_of(&report.commits[0]);
            let parent_body = parse_commit_body(FORMAT, &parent_record.body).unwrap();
            let tip_record = scratch.record_of(&report.commits[2]);
            let body = parse_commit_body(FORMAT, &tip_record.body).unwrap();
            assert_eq!(tip_record.origin, Origin::Exported);
            assert_eq!(
                body.parents,
                vec![report.commits[0].git.clone(), report.commits[1].git.clone()]
            );
            assert_eq!(
                body.author,
                b"Export Test <export@ord.invalid> 1700000000 +0000"
            );
            assert_eq!(body.committer, body.author);
            assert_eq!(body.sor_change, Some(ChangeId([3; 16])));
            assert_eq!(body.message, b"revision 3\n");
            let expected = [
                (b"regular".as_slice(), 0o100644, b"one\ntwo\n".as_slice()),
                (b"executable", 0o100755, b"#!script\n"),
                (b"link", 0o120000, b"regular"),
                (b"conflicted", 0o100644, b"<<<<<<< current\nmine\r\n||||||| after agent run\nbase\n=======\n>>>>>>> before agent run\n"),
            ];
            let entries = scratch.tree_of(&body.tree);
            for (name, mode, bytes) in expected {
                let entry = get(&entries, name);
                assert_eq!(entry.mode, mode);
                assert_eq!(scratch.raw("blob", &entry.id), bytes);
            }
            let directory = get(&entries, b"dir");
            assert_eq!(directory.mode, 0o040000);
            assert_eq!(
                directory.id,
                get(&scratch.tree_of(&parent_body.tree), b"dir").id
            );
            let nested = scratch.tree_of(&directory.id);
            assert_eq!(scratch.raw("blob", &get(&nested, b"raw").id), b"raw\r\n");
            let module = get(&entries, b"module");
            assert_eq!((module.mode, &module.id), (0o160000, &link));
            assert_eq!(scratch.raw("commit", &tip_record.id), tip_record.body);
            let all = scratch.git(&[
                "cat-file",
                "--batch-all-objects",
                "--batch-check=%(objectname)",
            ]);
            for id in std::str::from_utf8(&all).unwrap().lines() {
                scratch.git(&["cat-file", "-p", id]);
            }
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(&tip_record.id)]);
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());
        }

        #[test]
        fn restores_a_pruned_commit_then_rewrites_it_when_clean_changes_the_tree() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let root = tree(
                repo,
                vec![entry(b"file", EntryKind::File, blob(repo, b"raw\r\n"))],
            );
            let tip = scratch.revision(1, &root, &[]);
            let view = scratch.save(&tip, &[(b"main", &tip)]);
            let first = scratch.plan();
            scratch.remember_export(&view, &first);
            let old = scratch.record_of(&first.commits[0]);
            let parsed = parse_commit_body(FORMAT, &old.body).unwrap();
            let empty = scratch.plan();
            assert!(
                empty.commits.is_empty() && empty.updates.is_empty() && empty.warnings.is_empty()
            );
            assert!(empty.head.is_none());

            scratch.remove_object(&old.id);
            scratch.remove_object(&get(&scratch.tree_of(&parsed.tree), b"file").id);
            scratch.remove_object(&parsed.tree);
            let restored = scratch.plan();
            assert_eq!(restored.commits.len(), 1);
            assert_eq!(restored.commits[0].revision, tip);
            assert_eq!(scratch.record_of(&restored.commits[0]), old);
            assert_eq!(scratch.raw("commit", &old.id), old.body);
            assert!(restored.updates.is_empty() && restored.head.is_none());
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());

            scratch.remove_object(&old.id);
            scratch.git(&["config", "core.autocrlf", "true"]);
            scratch.git(&["config", "user.name", "Not the original author"]);
            let rebuilt = scratch.plan();
            assert_eq!(rebuilt.commits.len(), 1);
            let new = scratch.record_of(&rebuilt.commits[0]);
            assert_ne!(new.id, old.id);
            let new_body = parse_commit_body(FORMAT, &new.body).unwrap();
            assert_eq!(new_body.author, parsed.author);
            assert_eq!(new_body.committer, parsed.committer);
            assert_eq!(new_body.sor_change, parsed.sor_change);
            assert_eq!(new_body.message, parsed.message);
            assert_eq!(
                scratch.raw("blob", &get(&scratch.tree_of(&new_body.tree), b"file").id),
                b"raw\n"
            );
            assert_eq!(rebuilt.updates[0].old.as_ref(), Some(&old.id));
            assert_eq!(rebuilt.updates[0].new.as_ref(), Some(&new.id));
        }

        #[test]
        fn foreign_entries_survive_until_shadowed_and_missing_ones_block_dependent_refs() {
            let mut scratch = Scratch::new();
            let old_wc = init_view(&scratch);
            let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
            let parent = scratch.revision(1, &empty, &[]);
            let writer = scratch.writer();
            let payload = writer
                .write(GitObjectType::Blob, b"hidden content\n")
                .unwrap();
            let dir = writer
                .write(
                    GitObjectType::Tree,
                    &tree_body(&[GitTreeEntry {
                        mode: 0o100644,
                        name: b"keep".to_vec(),
                        id: payload.clone(),
                    }])
                    .unwrap(),
                )
                .unwrap();
            let root = writer
                .write(
                    GitObjectType::Tree,
                    &tree_body(&[GitTreeEntry {
                        mode: 0o040000,
                        name: b"foreign".to_vec(),
                        id: dir.clone(),
                    }])
                    .unwrap(),
                )
                .unwrap();
            let foreign = ForeignEntry {
                path: b"foreign/keep".to_vec(),
                mode: 0o100644,
                id: payload.clone(),
            };
            observe(
                &mut scratch,
                &old_wc,
                &parent,
                root,
                vec![],
                vec![foreign.clone()],
            );
            let tip = scratch.revision(2, &empty, std::slice::from_ref(&parent));
            let repo = &scratch.fixture.repo;
            let replacement = tree(
                repo,
                vec![entry(
                    b"foreign",
                    EntryKind::File,
                    blob(repo, b"replacement"),
                )],
            );
            let child = scratch.revision(3, &replacement, std::slice::from_ref(&tip));
            let independent = scratch.revision(4, &empty, &[]);
            scratch.save(
                &child,
                &[(b"main", &child), (b"parked:other/topic:2", &independent)],
            );
            let report = scratch.plan();
            assert_eq!(report.commits.len(), 3);
            let inherited = scratch.record_of(&report.commits[0]);
            assert_eq!(inherited.foreign_entries(), std::slice::from_ref(&foreign));
            let body = parse_commit_body(FORMAT, &inherited.body).unwrap();
            assert_eq!(get(&scratch.tree_of(&body.tree), b"foreign").id, dir);
            assert!(scratch
                .record_of(&report.commits[1])
                .foreign_entries()
                .is_empty());

            scratch.remove_object(&payload);
            let blocked = scratch.plan();
            assert_eq!(blocked.commits.len(), 1);
            assert_eq!(blocked.commits[0].revision, independent);
            assert!(blocked.head.is_none());
            assert_eq!(blocked.updates.len(), 1);
            assert_eq!(blocked.updates[0].name, b"refs/sor/parked/other/topic/2");
            assert!(blocked
                .warnings
                .iter()
                .any(|msg| msg.contains("refs/heads/main") && msg.contains("foreign/keep")));
        }

        fn init_view(scratch: &Scratch) -> View {
            let f = &scratch.fixture;
            load(&f.repo, f.idx.current_view().unwrap()).unwrap()
        }

        fn observe(
            scratch: &mut Scratch,
            view: &View,
            revision: &ObjectId,
            tree: GitId,
            parents: Vec<GitId>,
            foreign: Vec<ForeignEntry>,
        ) -> GitId {
            let change: Change = load(&scratch.fixture.repo, revision).unwrap();
            let body = commit_body(&NewCommit {
                tree,
                parents,
                name: b"Original".to_vec(),
                email: b"original@ord.invalid".to_vec(),
                time_ms: 1000,
                change_id: change.id,
                message: b"observed\n".to_vec(),
            })
            .unwrap();
            let git = scratch
                .writer()
                .write(GitObjectType::Commit, &body)
                .unwrap();
            let record = GitCommitRecord::new(
                git.clone(),
                body,
                revision.clone(),
                Origin::Observed,
                foreign,
            )
            .unwrap();
            let record = store(&scratch.fixture.repo, &record).unwrap();
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Unborn(MAIN_REF.to_vec()),
                vec![],
                vec![record],
                vec![revision.clone()],
            )
            .unwrap();
            scratch.record_sync(op_type::GIT_IMPORT, view, &sync);
            git
        }

        #[test]
        fn missing_boundary_commit_leaves_ref_at_observed_value() {
            let mut scratch = Scratch::new();
            let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
            let revision = scratch.revision(1, &empty, &[]);
            let root = scratch.writer().write(GitObjectType::Tree, b"").unwrap();
            let boundary = GitId::new(FORMAT, &[9; 20]).unwrap();
            let view = init_view(&scratch);
            let old = observe(
                &mut scratch,
                &view,
                &revision,
                root,
                vec![boundary.clone()],
                vec![],
            );
            scratch.save(&revision, &[(b"main", &revision)]);
            fs::write(
                scratch.git.git_dir().join("refs/heads/main"),
                format!("{}\n", git_hex(&old)),
            )
            .unwrap();
            scratch.remove_object(&old);
            let report = scratch.plan();
            assert!(
                report.commits.is_empty() && report.updates.is_empty() && report.head.is_none()
            );
            assert_eq!(report.observed.refs.get(MAIN_REF), Some(&old));
            assert!(report
                .warnings
                .iter()
                .any(|msg| msg.contains("boundary commit") && msg.contains(&git_hex(&boundary))));
        }

        #[test]
        fn plans_only_explicit_ref_deletions_and_prefers_the_sync_head() {
            let mut scratch = Scratch::new();
            let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
            let tip = scratch.revision(1, &empty, &[]);
            let view = scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip), (b"gone", &tip)]);
            let mut first = scratch.plan();
            first.head = Some(HeadState::Attached(b"refs/heads/topic".to_vec()));
            scratch.remember_export(&view, &first);
            let git = &first.commits[0].git;
            scratch.git(&["update-ref", "refs/heads/git-only", &git_hex(git)]);
            scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip)]);
            let planned = scratch.plan();
            assert!(planned.commits.is_empty());
            assert_eq!(
                planned.head,
                Some(HeadState::Attached(b"refs/heads/topic".to_vec()))
            );
            assert_eq!(planned.updates.len(), 1);
            assert_eq!(planned.updates[0].name, b"refs/heads/gone");
            assert_eq!(planned.updates[0].old.as_ref(), Some(git));
            assert_eq!(planned.updates[0].new, None);
        }

        #[test]
        fn catch_up_export_converts_each_revision_under_its_own_attributes() {
            let mut scratch = Scratch::new();
            let root = scratch.fixture.repo.root().to_owned();
            let sor_dir = scratch.fixture.repo.dir().to_owned();
            let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
            // The checkout holds the later save's rules, plus a deeper file that
            // turns the encoding off, in the work tree and the index.
            fs::write(root.join(".gitattributes"), b"").unwrap();
            fs::create_dir(root.join("sub")).unwrap();
            fs::write(
                root.join("sub/.gitattributes"),
                b"*.txt -working-tree-encoding\n",
            )
            .unwrap();
            scratch.git(&["add", ".gitattributes", "sub/.gitattributes"]);
            fs::create_dir(scratch.git.git_dir().join("info")).unwrap();
            fs::write(
                scratch.git.git_dir().join("info/attributes"),
                b"*.dat working-tree-encoding=UTF-16LE\n",
            )
            .unwrap();
            fs::write(
                sor_dir.join("global-attributes"),
                b"*.glob working-tree-encoding=UTF-16LE\n",
            )
            .unwrap();
            let relative = sor_dir
                .strip_prefix(&root)
                .unwrap()
                .join("global-attributes");
            scratch.git(&["config", "core.attributesFile", relative.to_str().unwrap()]);

            let repo = &scratch.fixture.repo;
            let encoded = blob(repo, &utf16);
            let sub = tree(
                repo,
                vec![entry(b"b.txt", EntryKind::File, encoded.clone())],
            );
            let rules = b"*.txt working-tree-encoding=UTF-16LE\n";
            let first_tree = tree(
                repo,
                vec![
                    entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
                    entry(b"a.dat", EntryKind::File, encoded.clone()),
                    entry(b"a.glob", EntryKind::File, encoded.clone()),
                    entry(b"notes.txt", EntryKind::File, encoded.clone()),
                    entry(b"sub", EntryKind::Directory, sub),
                ],
            );
            let second_tree = tree(
                repo,
                vec![
                    entry(b".gitattributes", EntryKind::File, blob(repo, b"")),
                    entry(b"notes.txt", EntryKind::File, encoded),
                ],
            );
            let first = scratch.revision(1, &first_tree, &[]);
            let second = scratch.revision(2, &second_tree, std::slice::from_ref(&first));
            scratch.save(&second, &[(b"main", &second)]);
            let report = scratch.plan();
            assert!(report.warnings.is_empty());
            assert_eq!(report.commits.len(), 2);
            assert_eq!(report.commits[0].revision, first);

            let tree_of = |commit: &ExportedCommit| {
                let record = scratch.record_of(commit);
                let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
                scratch.tree_of(&tree)
            };
            let entries = tree_of(&report.commits[0]);
            for name in [b"notes.txt".as_slice(), b"a.dat", b"a.glob"] {
                assert_eq!(scratch.raw("blob", &get(&entries, name).id), b"hi\n");
            }
            let nested = scratch.tree_of(&get(&entries, b"sub").id);
            assert_eq!(scratch.raw("blob", &get(&nested, b"b.txt").id), b"hi\n");
            let entries = tree_of(&report.commits[1]);
            assert_eq!(scratch.raw("blob", &get(&entries, b"notes.txt").id), utf16);
            assert!(!sor_dir.join("git/attributes").exists());
            assert_eq!(
                scratch.git(&["ls-files"]),
                b".gitattributes\nsub/.gitattributes\n"
            );
        }

        #[test]
        fn delegated_clean_filters_run_from_the_checkout() {
            let mut scratch = Scratch::new();
            let root = scratch.fixture.repo.root().to_owned();
            fs::create_dir(root.join("tools")).unwrap();
            fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
            scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
            scratch.git(&["config", "filter.upper.required", "true"]);
            scratch.git(&["config", "--add", "filter.off.clean", "sh tools/upper.sh"]);
            scratch.git(&["config", "--add", "filter.off.clean", ""]);
            let repo = &scratch.fixture.repo;
            let rules = blob(repo, b"*.up filter=upper\n*.off filter=off\n");
            let text = blob(repo, b"hi\n");
            let root_tree = tree(
                repo,
                vec![
                    entry(b".gitattributes", EntryKind::File, rules),
                    entry(b"a.off", EntryKind::File, text.clone()),
                    entry(b"a.up", EntryKind::File, text),
                ],
            );
            let revision = scratch.revision(1, &root_tree, &[]);
            scratch.save(&revision, &[(b"main", &revision)]);
            let report = scratch.plan();
            assert!(report.warnings.is_empty());
            let record = scratch.record_of(&report.commits[0]);
            let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
            let entries = scratch.tree_of(&tree);
            assert_eq!(scratch.raw("blob", &get(&entries, b"a.up").id), b"HI\n");
            assert_eq!(scratch.raw("blob", &get(&entries, b"a.off").id), b"hi\n");
        }

        #[test]
        fn rejects_30_level_shared_subtree_dag_during_export() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let file = blob(repo, b"marker\n");
            let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
            for _ in 0..30 {
                subtree = tree(
                    repo,
                    vec![
                        entry(b"a", EntryKind::Directory, subtree.clone()),
                        entry(b"b", EntryKind::Directory, subtree),
                    ],
                );
            }

            let cfg = config::read(&scratch.git, repo).unwrap();
            let empty = tree(repo, vec![]);
            let mut attrs_loader = AttributesLoader::new(repo, &cfg);
            let attrs = attrs_loader.load(repo, &empty).unwrap();
            let mut scratch_attr = AttributeScratch::new(repo, &cfg);
            let mut objects = Objects {
                repo,
                git: &scratch.git,
                cfg: &cfg,
                writer: scratch.writer(),
                reader: None,
                checker: None,
            };
            let mut builder = TreeBuilder::new(
                &mut objects,
                &mut attrs_loader,
                &attrs,
                None,
                &mut scratch_attr,
                &[],
            );
            let direct_err = builder
                .directory(b"", Some(&subtree), None, &[])
                .unwrap_err();
            assert!(
                matches!(
                    direct_err,
                    BuildError::Cli(CliError::Kernel(KernelError::Decode(
                        pqvcs_kernel::DecodeError::InvalidValue {
                            field: "working-copy tree entry limit",
                        }
                    )))
                ),
                "unexpected error: {direct_err:?}"
            );

            let revision = scratch.revision(1, &subtree, &[]);
            scratch.save(&revision, &[(b"main", &revision)]);
            let f = &mut scratch.fixture;
            let mapping = mapping::load(&f.repo, &f.idx).unwrap();
            let export_err =
                export(&f.repo, &mut f.idx, &f.device, &mapping, &scratch.git).unwrap_err();
            assert!(
                matches!(
                    export_err,
                    CliError::Kernel(KernelError::Decode(
                        pqvcs_kernel::DecodeError::InvalidValue {
                            field: "working-copy tree entry limit",
                        }
                    ))
                ),
                "unexpected error: {export_err:?}"
            );
        }

        #[test]
        fn rejects_300_level_nested_ord_and_foreign_trees_during_export() {
            let scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let file = blob(repo, b"deep\n");
            let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
            for _ in 0..300 {
                subtree = tree(repo, vec![entry(b"d", EntryKind::Directory, subtree)]);
            }

            let cfg = config::read(&scratch.git, repo).unwrap();
            let empty = tree(repo, vec![]);
            let mut attrs_loader = AttributesLoader::new(repo, &cfg);
            let attrs = attrs_loader.load(repo, &empty).unwrap();
            let mut scratch_attr = AttributeScratch::new(repo, &cfg);
            let mut objects = Objects {
                repo,
                git: &scratch.git,
                cfg: &cfg,
                writer: scratch.writer(),
                reader: None,
                checker: None,
            };
            let mut builder = TreeBuilder::new(
                &mut objects,
                &mut attrs_loader,
                &attrs,
                None,
                &mut scratch_attr,
                &[],
            );
            let direct_err = builder
                .directory(b"", Some(&subtree), None, &[])
                .unwrap_err();
            assert!(
                matches!(
                    direct_err,
                    BuildError::Cli(CliError::Kernel(KernelError::Decode(
                        pqvcs_kernel::DecodeError::InvalidValue {
                            field: "working-copy tree depth limit",
                        }
                    )))
                ),
                "unexpected error: {direct_err:?}"
            );

            let foreign_blob = builder
                .objects
                .writer
                .write(GitObjectType::Blob, b"foreign\n")
                .unwrap();
            let mut deep_path = Vec::new();
            for _ in 0..300 {
                deep_path.extend_from_slice(b"d/");
            }
            deep_path.extend_from_slice(b".sor");
            let foreign = [ForeignEntry {
                path: deep_path,
                mode: 0o100644,
                id: foreign_blob,
            }];
            let foreign_err = builder
                .directory(b"", Some(&empty), None, &foreign)
                .unwrap_err();
            assert!(
                matches!(
                    foreign_err,
                    BuildError::Cli(CliError::Kernel(KernelError::Decode(
                        pqvcs_kernel::DecodeError::InvalidValue {
                            field: "working-copy tree depth limit",
                        }
                    )))
                ),
                "unexpected error: {foreign_err:?}"
            );
        }

        fn loose_object_count(git: &Git) -> usize {
            let objects = git.git_dir().join("objects");
            let mut count = 0;
            for entry in fs::read_dir(&objects).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    count += fs::read_dir(entry.path()).unwrap().count();
                }
            }
            count
        }

        #[test]
        fn reuses_unchanged_packed_sibling_blobs_after_git_gc() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let keep_a = blob(repo, b"sibling a\n");
            let keep_b = blob(repo, b"sibling b\n");
            let exec_blob = blob(repo, b"#!/bin/sh\necho hi\n");
            let link_blob = blob(repo, b"keep_a");
            let conflict = store(
                repo,
                &Conflict {
                    origin: ConflictOrigin::UndoRun,
                    current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\n")),
                    base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
                    other: ConflictSide::absent(),
                },
            )
            .unwrap();
            let edit_v1 = blob(repo, b"v1\n");
            let edit_v2 = blob(repo, b"v2\n");

            let tree_v1 = tree(
                repo,
                vec![
                    entry(b"keep_a", EntryKind::File, keep_a.clone()),
                    entry(b"keep_b", EntryKind::File, keep_b.clone()),
                    entry(b"exec", EntryKind::Executable, exec_blob.clone()),
                    entry(b"link", EntryKind::Symlink, link_blob.clone()),
                    entry(b"conflicted", EntryKind::Conflict, conflict.clone()),
                    entry(b"edit", EntryKind::File, edit_v1),
                ],
            );
            let rev1 = scratch.revision(1, &tree_v1, &[]);
            let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
            let report1 = scratch.plan();
            scratch.remember_export(&view1, &report1);
            let rec1 = scratch.record_of(&report1.commits[0]);
            let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
            let entries1 = scratch.tree_of(&parsed1.tree);

            scratch.git(&["gc", "--prune=now", "--quiet"]);
            assert_eq!(loose_object_count(&scratch.git), 0);

            let tree_v2 = tree(
                &scratch.fixture.repo,
                vec![
                    entry(b"keep_a", EntryKind::File, keep_a),
                    entry(b"keep_b", EntryKind::File, keep_b),
                    entry(b"exec", EntryKind::Executable, exec_blob),
                    entry(b"link", EntryKind::Symlink, link_blob),
                    entry(b"conflicted", EntryKind::Conflict, conflict),
                    entry(b"edit", EntryKind::File, edit_v2),
                ],
            );
            let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
            scratch.save(&rev2, &[(b"main", &rev2)]);
            let report2 = scratch.plan();
            assert!(report2.warnings.is_empty());
            assert_eq!(report2.commits.len(), 1);

            let rec2 = scratch.record_of(&report2.commits[0]);
            let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
            let entries2 = scratch.tree_of(&parsed2.tree);
            for name in [
                b"keep_a".as_slice(),
                b"keep_b",
                b"exec",
                b"link",
                b"conflicted",
            ] {
                let before = get(&entries1, name);
                let after = get(&entries2, name);
                assert_eq!(after.id, before.id);
                assert_eq!(after.mode, before.mode);
                assert!(
                    !loose_object_exists(&scratch.git, &after.id),
                    "unchanged sibling {:?} should not be rewritten as loose",
                    std::str::from_utf8(name)
                );
            }
            assert_eq!(scratch.raw("blob", &get(&entries2, b"edit").id), b"v2\n");
            // Only the modified blob, the new root tree, and the new commit should be loose.
            assert_eq!(loose_object_count(&scratch.git), 3);

            scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());
        }

        #[test]
        fn missing_parent_blob_reexports_and_non_blob_parent_fails() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let keep = blob(repo, b"keep\n");
            let edit_v1 = blob(repo, b"v1\n");
            let edit_v2 = blob(repo, b"v2\n");

            let tree_v1 = tree(
                repo,
                vec![
                    entry(b"keep", EntryKind::File, keep.clone()),
                    entry(b"edit", EntryKind::File, edit_v1),
                ],
            );
            let rev1 = scratch.revision(1, &tree_v1, &[]);
            let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
            let report1 = scratch.plan();
            scratch.remember_export(&view1, &report1);
            let rec1 = scratch.record_of(&report1.commits[0]);
            let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
            let keep_git_id = get(&scratch.tree_of(&parsed1.tree), b"keep").id.clone();

            // Remove the parent blob from Git so reuse must fall back to re-exporting it.
            scratch.remove_object(&keep_git_id);
            assert!(!loose_object_exists(&scratch.git, &keep_git_id));

            let tree_v2 = tree(
                &scratch.fixture.repo,
                vec![
                    entry(b"keep", EntryKind::File, keep.clone()),
                    entry(b"edit", EntryKind::File, edit_v2),
                ],
            );
            let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
            scratch.save(&rev2, &[(b"main", &rev2)]);
            let report2 = scratch.plan();
            assert!(report2.warnings.is_empty());
            let rec2 = scratch.record_of(&report2.commits[0]);
            let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
            assert_eq!(
                get(&scratch.tree_of(&parsed2.tree), b"keep").id,
                keep_git_id
            );
            assert!(loose_object_exists(&scratch.git, &keep_git_id));
            assert_eq!(scratch.raw("blob", &keep_git_id), b"keep\n");
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());

            // Now test a corrupt packed parent tree entry whose ID points to a Git tree object
            // rather than a blob: Objects::exists must reject the type mismatch with GitData.
            let mut corrupt = Scratch::new();
            let old_wc = init_view(&corrupt);
            let keep = blob(&corrupt.fixture.repo, b"keep\n");
            let edit_a = blob(&corrupt.fixture.repo, b"a\n");
            let edit_b = blob(&corrupt.fixture.repo, b"b\n");
            let parent_tree_sor = tree(
                &corrupt.fixture.repo,
                vec![
                    entry(b"keep", EntryKind::File, keep.clone()),
                    entry(b"edit", EntryKind::File, edit_a),
                ],
            );
            let parent_rev = corrupt.revision(10, &parent_tree_sor, &[]);
            let writer = corrupt.writer();
            let wrong_type_id = writer.write(GitObjectType::Tree, b"").unwrap();
            let edit_git_id = writer.write(GitObjectType::Blob, b"a\n").unwrap();
            let bad_root = writer
                .write(
                    GitObjectType::Tree,
                    &tree_body(&[
                        GitTreeEntry {
                            mode: 0o100644,
                            name: b"keep".to_vec(),
                            id: wrong_type_id,
                        },
                        GitTreeEntry {
                            mode: 0o100644,
                            name: b"edit".to_vec(),
                            id: edit_git_id,
                        },
                    ])
                    .unwrap(),
                )
                .unwrap();
            let bad_commit = observe(&mut corrupt, &old_wc, &parent_rev, bad_root, vec![], vec![]);
            corrupt.git(&["update-ref", "refs/heads/main", &git_hex(&bad_commit)]);
            corrupt.git(&["gc", "--prune=now", "--quiet"]);

            let child_tree_sor = tree(
                &corrupt.fixture.repo,
                vec![
                    entry(b"keep", EntryKind::File, keep),
                    entry(b"edit", EntryKind::File, edit_b),
                ],
            );
            let child_rev =
                corrupt.revision(11, &child_tree_sor, std::slice::from_ref(&parent_rev));
            corrupt.save(&child_rev, &[(b"main", &child_rev)]);
            let f = &mut corrupt.fixture;
            let mapping = mapping::load(&f.repo, &f.idx).unwrap();
            let err = export(&f.repo, &mut f.idx, &f.device, &mapping, &corrupt.git).unwrap_err();
            assert!(
                matches!(
                    err,
                    CliError::GitData("unexpected Git object type during export")
                ),
                "expected GitData type mismatch, got {err:?}"
            );
        }

        #[test]
        fn gitattributes_changes_force_reexport_of_unchanged_siblings() {
            let mut scratch = Scratch::new();
            let root = scratch.fixture.repo.root().to_owned();
            fs::create_dir(root.join("tools")).unwrap();
            fs::write(root.join("tools/filter.sh"), b"tr a-z A-Z\n").unwrap();
            scratch.git(&["config", "filter.custom.clean", "sh tools/filter.sh"]);
            scratch.git(&["config", "filter.custom.required", "true"]);

            let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
            let repo = &scratch.fixture.repo;
            let crlf_blob = blob(repo, b"one\r\ntwo\r\n");
            let enc_blob = blob(repo, &utf16);
            let filt_blob = blob(repo, b"hello\n");
            let plain_blob = blob(repo, b"plain\n");

            let tree1 = tree(
                repo,
                vec![
                    entry(
                        b".gitattributes",
                        EntryKind::File,
                        blob(repo, b"*.filt filter=custom\n"),
                    ),
                    entry(b"a.txt", EntryKind::File, crlf_blob.clone()),
                    entry(b"b.enc", EntryKind::File, enc_blob.clone()),
                    entry(b"c.filt", EntryKind::File, filt_blob.clone()),
                    entry(b"d.bin", EntryKind::File, plain_blob.clone()),
                ],
            );
            let rev1 = scratch.revision(1, &tree1, &[]);
            let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
            let report1 = scratch.plan();
            scratch.remember_export(&view1, &report1);
            let rec1 = scratch.record_of(&report1.commits[0]);
            let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
            assert_eq!(
                scratch.raw("blob", &get(&entries1, b"a.txt").id),
                b"one\r\ntwo\r\n"
            );
            assert_eq!(scratch.raw("blob", &get(&entries1, b"b.enc").id), utf16);
            assert_eq!(
                scratch.raw("blob", &get(&entries1, b"c.filt").id),
                b"HELLO\n"
            );

            scratch.git(&["gc", "--prune=now", "--quiet"]);
            // Change the filter script so re-running the clean filter produces distinct output.
            fs::write(root.join("tools/filter.sh"), b"printf 'FILTERED\\n'\n").unwrap();

            let tree2 = tree(
                &scratch.fixture.repo,
                vec![
                    entry(
                        b".gitattributes",
                        EntryKind::File,
                        blob(
                            &scratch.fixture.repo,
                            b"*.txt text\n*.enc working-tree-encoding=UTF-16LE\n*.filt filter=custom\n",
                        ),
                    ),
                    entry(b"a.txt", EntryKind::File, crlf_blob),
                    entry(b"b.enc", EntryKind::File, enc_blob),
                    entry(b"c.filt", EntryKind::File, filt_blob),
                    entry(b"d.bin", EntryKind::File, plain_blob),
                ],
            );
            let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
            scratch.save(&rev2, &[(b"main", &rev2)]);
            let report2 = scratch.plan();
            assert!(report2.warnings.is_empty());
            let rec2 = scratch.record_of(&report2.commits[0]);
            let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
            assert_eq!(
                scratch.raw("blob", &get(&entries2, b"a.txt").id),
                b"one\ntwo\n"
            );
            assert_eq!(scratch.raw("blob", &get(&entries2, b"b.enc").id), b"hi\n");
            assert_eq!(
                scratch.raw("blob", &get(&entries2, b"c.filt").id),
                b"FILTERED\n"
            );
            // Unaffected sibling `d.bin` still reuses its packed parent blob.
            assert_eq!(get(&entries2, b"d.bin").id, get(&entries1, b"d.bin").id);
            assert!(!loose_object_exists(
                &scratch.git,
                &get(&entries2, b"d.bin").id
            ));
        }

        #[test]
        fn sequential_export_skips_parent_tree_reads_and_reloads_disk_attributes_once() {
            let mut scratch = Scratch::new();
            let dir_count = 32_usize;
            let mut subdirs: Vec<TreeEntry> = (0..dir_count)
                .map(|i| {
                    let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
                    let sub = tree(
                        &scratch.fixture.repo,
                        vec![entry(b"file.txt", EntryKind::File, file_blob)],
                    );
                    entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
                })
                .collect();

            let root0 = tree(&scratch.fixture.repo, subdirs.clone());
            let mut prev_rev = scratch.revision(1, &root0, &[]);
            let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
            let report0 = scratch.plan();
            scratch.remember_export(&view0, &report0);

            // Record 5 sequential Ordinality revisions without exporting yet.
            let commit_count = 5_usize;
            for step in 0..commit_count {
                let updated = blob(
                    &scratch.fixture.repo,
                    format!("updated {step}\n").as_bytes(),
                );
                let sub = tree(
                    &scratch.fixture.repo,
                    vec![entry(b"file.txt", EntryKind::File, updated)],
                );
                subdirs[step].target = sub;
                let root = tree(&scratch.fixture.repo, subdirs.clone());
                let rev = scratch.revision(
                    u8::try_from(step + 2).unwrap(),
                    &root,
                    std::slice::from_ref(&prev_rev),
                );
                scratch.save(&rev, &[(b"main", &rev)]);
                prev_rev = rev;
            }

            let _ = take_export_git_tree_reads();
            let _ = super::super::super::attributes::take_disk_attribute_reads();
            let _ = super::super::super::attributes::take_ord_attr_tree_decodes();

            let report = scratch.plan();
            assert!(report.warnings.is_empty());
            assert_eq!(report.commits.len(), commit_count);

            let git_tree_reads = take_export_git_tree_reads();
            let disk_attr_reads = super::super::super::attributes::take_disk_attribute_reads();
            let ord_tree_decodes = super::super::super::attributes::take_ord_attr_tree_decodes();

            // Each commit reads only its parent root + 1 changed parent directory
            // (2 reads per commit = 10 total). Unchanged sibling directories must
            // reuse via Objects::exists without calling Objects::read.
            assert_eq!(
                git_tree_reads,
                commit_count * 2,
                "unchanged directories must not read parent Git tree bodies (got {git_tree_reads})"
            );
            // Disk attributes (global + .git/info/attributes) are read once for the entire export session.
            assert!(
                disk_attr_reads <= 2,
                "disk attributes must be read once per export session (got {disk_attr_reads})"
            );
            // Base parent tree (1 + 32 = 33) + 5 commits * (root + 1 changed dir = 2) = 43 decodes.
            assert_eq!(
                ord_tree_decodes,
                (1 + dir_count) + commit_count * 2,
                "unchanged Ordinality subtrees must not be re-decoded across commits (got {ord_tree_decodes})"
            );

            let tip = &report.commits[commit_count - 1].git;
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());
        }

        #[test]
        fn rehydrate_commits_reuses_unchanged_parent_subtrees_and_matches_tree_ids() {
            let mut scratch = Scratch::new();
            let dir_count = 32_usize;
            let mut subdirs: Vec<TreeEntry> = (0..dir_count)
                .map(|i| {
                    let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
                    let sub = tree(
                        &scratch.fixture.repo,
                        vec![entry(b"file.txt", EntryKind::File, file_blob)],
                    );
                    entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
                })
                .collect();

            let root0 = tree(&scratch.fixture.repo, subdirs.clone());
            let mut prev_rev = scratch.revision(1, &root0, &[]);
            let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
            let report0 = scratch.plan();
            scratch.remember_export(&view0, &report0);
            let base_git = report0.commits[0].git.clone();
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(&base_git)]);

            // Export a chain of 4 commits, each modifying 1 directory.
            let commit_count = 4_usize;
            for step in 0..commit_count {
                let updated = blob(
                    &scratch.fixture.repo,
                    format!("rehydrate {step}\n").as_bytes(),
                );
                let sub = tree(
                    &scratch.fixture.repo,
                    vec![entry(b"file.txt", EntryKind::File, updated)],
                );
                subdirs[step].target = sub;
                let root = tree(&scratch.fixture.repo, subdirs.clone());
                let rev = scratch.revision(
                    u8::try_from(step + 2).unwrap(),
                    &root,
                    std::slice::from_ref(&prev_rev),
                );
                scratch.save(&rev, &[(b"main", &rev)]);
                prev_rev = rev;
            }
            let report = scratch.plan();
            assert!(report.warnings.is_empty());
            assert_eq!(report.commits.len(), commit_count);

            // Prune the 4 newly exported commits and their root/changed trees from Git
            // while keeping base_git and its 32 untouched subtree objects intact.
            let mut record_ids = Vec::new();
            let mut expected_trees = Vec::new();
            for exported in &report.commits {
                let rec = scratch.record_of(exported);
                let parsed = parse_commit_body(FORMAT, &rec.body).unwrap();
                expected_trees.push(parsed.tree.clone());
                scratch.remove_object(&exported.git);
                scratch.remove_object(&parsed.tree);
                record_ids.push(exported.record.clone());
            }

            let f = &scratch.fixture;
            let cfg = config::read(&scratch.git, &f.repo).unwrap();
            let mapping = mapping::load(&f.repo, &f.idx).unwrap();

            let _ = take_export_git_tree_reads();
            let _ = super::super::super::attributes::take_disk_attribute_reads();
            let _ = super::super::super::attributes::take_ord_attr_tree_decodes();

            let warnings =
                rehydrate_commits(&f.repo, &scratch.git, &cfg, &mapping, &record_ids).unwrap();
            assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

            let git_tree_reads = take_export_git_tree_reads();
            let disk_attr_reads = super::super::super::attributes::take_disk_attribute_reads();
            let ord_tree_decodes = super::super::super::attributes::take_ord_attr_tree_decodes();

            // Each rehydrated commit reads only its parent root + 1 changed subdir (2 reads).
            assert_eq!(
                git_tree_reads,
                commit_count * 2,
                "rehydrate_commits must reuse unchanged parent subtrees (got {git_tree_reads} reads)"
            );
            assert!(
                disk_attr_reads <= 2,
                "rehydrate_commits must load disk attributes once (got {disk_attr_reads})"
            );
            assert_eq!(
                ord_tree_decodes,
                (1 + dir_count) + commit_count * 2,
                "rehydrate_commits must cache Ordinality subtree scans (got {ord_tree_decodes})"
            );

            // Verify bit-identical commit and tree IDs and full Git integrity.
            for (exported, expected_tree) in report.commits.iter().zip(&expected_trees) {
                let body = scratch.raw("commit", &exported.git);
                let parsed = parse_commit_body(FORMAT, &body).unwrap();
                assert_eq!(&parsed.tree, expected_tree);
            }
            let tip = &report.commits[commit_count - 1].git;
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
            assert!(scratch.git(&["fsck", "--strict"]).is_empty());
        }

        #[test]
        fn rehydrate_commits_preserves_crlf_text_auto_parent_context() {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;

            // Parent commit stores `a.txt` with CRLF in Git (no `text=auto` yet).
            let tree1 = tree(
                repo,
                vec![entry(
                    b"a.txt",
                    EntryKind::File,
                    blob(repo, b"one\r\ntwo\r\n"),
                )],
            );
            let rev1 = scratch.revision(1, &tree1, &[]);
            let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
            let report1 = scratch.plan();
            assert!(report1.warnings.is_empty());
            let rec1 = scratch.record_of(&report1.commits[0]);
            scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec1.id)]);
            scratch.remember_export(&view1, &report1);

            // Child commit enables `*.txt text=auto` and edits `a.txt` with CRLF.
            // Because the parent Git blob has CRLF, Git's `text=auto` preserves CRLF.
            let repo = &scratch.fixture.repo;
            let tree2 = tree(
                repo,
                vec![
                    entry(
                        b".gitattributes",
                        EntryKind::File,
                        blob(repo, b"*.txt text=auto\n"),
                    ),
                    entry(
                        b"a.txt",
                        EntryKind::File,
                        blob(repo, b"one\r\ntwo\r\nthree\r\n"),
                    ),
                ],
            );
            let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
            scratch.save(&rev2, &[(b"main", &rev2)]);
            let report2 = scratch.plan();
            assert!(report2.warnings.is_empty());
            let rec2 = scratch.record_of(&report2.commits[0]);
            let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
            let entries2 = scratch.tree_of(&parsed2.tree);
            assert_eq!(
                scratch.raw("blob", &get(&entries2, b"a.txt").id),
                b"one\r\ntwo\r\nthree\r\n",
                "planned export must preserve CRLF via parent context"
            );

            // Prune the unreferenced child commit while keeping refs/heads/main at parent.
            scratch.git(&["gc", "--prune=now", "--quiet"]);
            let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
            let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
            let commit_records: Vec<ObjectId> = report2
                .commits
                .iter()
                .map(|exported| exported.record.clone())
                .collect();
            let warnings = rehydrate_commits(
                &scratch.fixture.repo,
                &scratch.git,
                &cfg,
                &mapping,
                &commit_records,
            )
            .unwrap();
            assert!(
                warnings.is_empty(),
                "rehydrate_commits should rebuild CRLF text=auto commit without warnings: {warnings:?}"
            );
            let rebuilt_tree_hex = String::from_utf8(
                scratch.git(&["rev-parse", &format!("{}^{{tree}}", git_hex(&rec2.id))]),
            )
            .unwrap()
            .trim()
            .to_owned();
            assert_eq!(rebuilt_tree_hex, git_hex(&parsed2.tree));
        }
    }
}
