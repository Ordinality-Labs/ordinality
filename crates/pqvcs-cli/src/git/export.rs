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

use super::attributes::Attributes;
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
use crate::wc::tree::{validate_ord_tree_budget, TreeBudget};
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
        scratch: AttributeScratch::new(repo, cfg),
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
    scratch: AttributeScratch,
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
        let attrs = Attributes::from_tree(self.objects.repo, &change.tree, self.objects.cfg)?;
        let parent_attrs = parent
            .as_ref()
            .and_then(|parent| parent.sor.as_ref())
            .map(|tree| Attributes::from_tree(self.objects.repo, tree, self.objects.cfg))
            .transpose()?;
        let mut trees = TreeBuilder {
            objects: &mut self.objects,
            attrs: &attrs,
            parent_attrs: parent_attrs.as_ref(),
            scratch: &mut self.scratch,
            inherited,
            kept: Vec::new(),
            pending_clean: Vec::new(),
            pending_trees: Vec::new(),
        };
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

struct PendingClean {
    path: Vec<u8>,
    bytes: Vec<u8>,
}

enum DeferredEntry {
    Ready(GitTreeEntry),
    PendingClean {
        mode: u64,
        name: Vec<u8>,
        clean_index: usize,
    },
    PendingDir {
        name: Vec<u8>,
        tree_index: usize,
    },
}

enum LeafOutcome {
    Omit,
    Ready(GitId),
    PendingClean(usize),
}

struct TreeBuilder<'a, 'repo> {
    objects: &'a mut Objects<'repo>,
    attrs: &'a Attributes,
    parent_attrs: Option<&'a Attributes>,
    scratch: &'a mut AttributeScratch,
    inherited: &'a [ForeignEntry],
    kept: Vec<ForeignEntry>,
    pending_clean: Vec<PendingClean>,
    pending_trees: Vec<Vec<DeferredEntry>>,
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
    entries: Vec<DeferredEntry>,
    has_pending: bool,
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
            if let Some(body) = self.objects.read(&parent.git, GitObjectType::Tree)? {
                if sor == parent.sor.as_ref() && foreign == below(self.inherited, &prefix) {
                    for entry in foreign {
                        self.objects.require_foreign(entry)?;
                    }
                    self.kept.extend_from_slice(foreign);
                    return Ok(EnterDir::Reused(parent.git.clone()));
                }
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
            has_pending: false,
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
            validate_ord_tree_budget(self.objects.repo.store(), sor_id, path)?;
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
                    match self.leaf(&child_path, entry, frame.parent_sor.get(&entry.name), had)? {
                        LeafOutcome::Omit => {}
                        LeafOutcome::Ready(id) => {
                            frame.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                mode: mode(entry.kind),
                                name: entry.name.clone(),
                                id,
                            }));
                        }
                        LeafOutcome::PendingClean(clean_index) => {
                            frame.has_pending = true;
                            frame.entries.push(DeferredEntry::PendingClean {
                                mode: mode(entry.kind),
                                name: entry.name.clone(),
                                clean_index,
                            });
                        }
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
                                frame.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                    mode: u64::from(entry.mode),
                                    name: name.to_vec(),
                                    id: entry.id.clone(),
                                }));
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
                            parent.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                mode: mode(EntryKind::Directory),
                                name,
                                id,
                            }));
                        }
                    }
                    EnterDir::Frame(child) => stack.push(child),
                }
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Err(CliError::GitData("empty export tree stack").into());
            };
            if frame.has_pending {
                let tree_index = self.pending_trees.len();
                self.pending_trees.push(frame.entries);
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.has_pending = true;
                    parent
                        .entries
                        .push(DeferredEntry::PendingDir { name, tree_index });
                } else {
                    return self.finish_pending_trees();
                }
            } else {
                let entries: Vec<GitTreeEntry> = frame
                    .entries
                    .into_iter()
                    .map(|entry| match entry {
                        DeferredEntry::Ready(entry) => Ok(entry),
                        DeferredEntry::PendingClean { .. } | DeferredEntry::PendingDir { .. } => {
                            Err(CliError::GitData("unexpected pending entry in ready tree"))
                        }
                    })
                    .collect::<Result<_, _>>()?;
                let id = self
                    .objects
                    .writer
                    .write(GitObjectType::Tree, &tree_body(&entries)?)?;
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.entries.push(DeferredEntry::Ready(GitTreeEntry {
                        mode: mode(EntryKind::Directory),
                        name,
                        id,
                    }));
                } else {
                    return Ok(id);
                }
            }
        }
    }

    fn finish_pending_trees(&mut self) -> BuildResult<GitId> {
        let items: Vec<(&[u8], &[u8])> = self
            .pending_clean
            .iter()
            .map(|item| (item.path.as_slice(), item.bytes.as_slice()))
            .collect();
        let cleaned_ids = convert::clean_batch_with_git(
            self.objects.git,
            self.scratch,
            self.attrs,
            self.objects.cfg.object_format,
            &items,
        )?;
        self.pending_clean.clear();
        let pending_trees = std::mem::take(&mut self.pending_trees);
        let mut resolved_trees: Vec<GitId> = Vec::with_capacity(pending_trees.len());
        for deferred_entries in pending_trees {
            let mut entries = Vec::with_capacity(deferred_entries.len());
            for entry in deferred_entries {
                match entry {
                    DeferredEntry::Ready(entry) => entries.push(entry),
                    DeferredEntry::PendingClean {
                        mode,
                        name,
                        clean_index,
                    } => {
                        let id = cleaned_ids
                            .get(clean_index)
                            .ok_or(CliError::GitData("missing cleaned blob ID"))?
                            .clone();
                        entries.push(GitTreeEntry { mode, name, id });
                    }
                    DeferredEntry::PendingDir { name, tree_index } => {
                        let id = resolved_trees
                            .get(tree_index)
                            .ok_or(CliError::GitData("missing resolved child tree ID"))?
                            .clone();
                        entries.push(GitTreeEntry {
                            mode: mode(EntryKind::Directory),
                            name,
                            id,
                        });
                    }
                }
            }
            let id = self
                .objects
                .writer
                .write(GitObjectType::Tree, &tree_body(&entries)?)?;
            resolved_trees.push(id);
        }
        resolved_trees
            .pop()
            .ok_or_else(|| CliError::GitData("missing root resolved tree ID").into())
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
    ) -> BuildResult<LeafOutcome> {
        let store = self.objects.repo.store();
        let body = match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let attrs = self.attrs.for_path(path)?;
                if let (Some(prev), Some(had), Some(parent_attrs)) =
                    (parent_sor, parent, self.parent_attrs)
                {
                    let attrs_match = if attrs.filter.is_some() {
                        parent_attrs.tree_files() == self.attrs.tree_files()
                    } else {
                        parent_attrs.tree_files() == self.attrs.tree_files()
                            || parent_attrs.for_path(path)? == attrs
                    };
                    if (prev.kind, &prev.target) == (entry.kind, &entry.target)
                        && had.mode == mode(entry.kind)
                        && attrs_match
                        && self.objects.exists(&had.id, GitObjectType::Blob)?
                    {
                        return Ok(LeafOutcome::Ready(had.id.clone()));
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
                        let clean_index = self.pending_clean.len();
                        self.pending_clean.push(PendingClean {
                            path: path.to_vec(),
                            bytes,
                        });
                        return Ok(LeafOutcome::PendingClean(clean_index));
                    }
                }
            }
            EntryKind::Symlink => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_sor, parent)? {
                    return Ok(LeafOutcome::Ready(id));
                }
                read_blob_source(store, &entry.target)?
            }
            EntryKind::Conflict => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_sor, parent)? {
                    return Ok(LeafOutcome::Ready(id));
                }
                let conflict = load::<Conflict>(self.objects.repo, &entry.target)?;
                let Some(bytes) = conflict::render(store, &conflict)? else {
                    return Ok(LeafOutcome::Omit);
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
                return Ok(LeafOutcome::Ready(link.id));
            }
            EntryKind::Directory => return Err(CliError::GitData("expected a tree leaf").into()),
        };
        Ok(LeafOutcome::Ready(
            self.objects.writer.write(GitObjectType::Blob, &body)?,
        ))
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
    let mut scratch = AttributeScratch::new(repo, cfg);
    for record_id in commit_records {
        let record: GitCommitRecord = load(repo, record_id)?;
        if objects.read(&record.id, GitObjectType::Commit)?.is_some() {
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
        let mut first_parent_body = None;
        for (index, parent) in parsed.parents.iter().enumerate() {
            match objects.read(parent, GitObjectType::Commit)? {
                Some(body) => {
                    if index == 0 {
                        first_parent_body = Some(body);
                    }
                }
                None => {
                    missing_parent = Some(parent.clone());
                    break;
                }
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
        let first_parent_git_tree = parsed
            .parents
            .first()
            .zip(first_parent_body.as_deref())
            .map(|(parent, body)| {
                parse_commit_body(parent.format(), body)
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
        let parent = first_parent_git_tree.map(|git| ParentDir {
            sor: parent_sor.clone(),
            git,
        });
        let attrs = Attributes::from_tree(repo, &change.tree, cfg)?;
        let parent_attrs = match parent.as_ref().and_then(|parent| parent.sor.as_ref()) {
            Some(tree) => match Attributes::from_tree(repo, tree, cfg) {
                Ok(parent_attrs) => Some(parent_attrs),
                Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let built = {
            let mut trees = TreeBuilder {
                objects: &mut objects,
                attrs: &attrs,
                parent_attrs: parent_attrs.as_ref(),
                scratch: &mut scratch,
                inherited: &[],
                kept: Vec::new(),
                pending_clean: Vec::new(),
                pending_trees: Vec::new(),
            };
            trees.directory(b"", Some(&change.tree), parent, record.foreign_entries())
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
mod tests;
