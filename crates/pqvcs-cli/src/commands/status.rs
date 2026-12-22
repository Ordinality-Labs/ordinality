//! `ord status` (Requirements 8.11, 10.8, 11.4).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Conflict, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::integrate::load_change;
use super::{BridgeContext, RunContext};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::{self, GitConfig};
use crate::git::convert::{self, Cleaned};
use crate::git::refs::{self, GitState};
use crate::git::{colocate, index, MAX_EXPORT_MARKER_BYTES};
use crate::helpers::{load_view, write_warning};
use crate::keys::{current_signer, ensure_key_store_outside_repo};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::conflict;
use crate::wc::portable::portability_warnings;
use crate::wc::scan::{self, Warning};
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{EmptyDirs, TreeCache, TreeDiffEntry};

const REVISION_PREFIX_CHARS: usize = 12;
const CHANGE_PREFIX_CHARS: usize = 8;

/// Snapshots the working copy and shows what changed.
pub fn status(ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, open_report) = OpIndex::open(&repo)?;
    if open_report.discarded_tail_bytes != 0 {
        write_warning("discarded an unacknowledged operation log tail into a sidecar file");
    }
    let key_store = KeyStore::device_default()?;
    ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let ops_before = idx.ops().len();
    let snapshot = super::prepare(&repo, &mut idx, &signer, &key_store, &[]);
    let snapshot_op = if idx.ops().len() == ops_before {
        None
    } else {
        idx.ops().last().map(|op| op.op_id.clone())
    };
    let (report, mut bridge) = match snapshot {
        Ok(prepared) => prepared,
        Err(source) => {
            return Err(match snapshot_op {
                Some(op) => CliError::RecordedThenFailed {
                    op: revision_prefix(&op),
                    source: Box::new(source),
                },
                None => source,
            });
        }
    };
    let result = (|| {
        for warning in &report.warnings {
            if !matches!(warning, Warning::Portability { .. }) {
                write_warning(&warning.to_string());
            }
        }
        if bridge.wc_state().is_none() {
            bridge.set_wc_state(WcState::load(&repo)?);
        }
        let text = render_status(&repo, &idx, &report, &mut bridge)?;
        write_stdout(&text)?;
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();
    if let Err(source) = result {
        return Err(match snapshot_op {
            Some(op) => CliError::RecordedThenFailed {
                op: revision_prefix(&op),
                source: Box::new(source),
            },
            None => source,
        });
    }
    Ok(())
}

fn render_status(
    repo: &Repo,
    idx: &OpIndex,
    report: &scan::SnapshotReport,
    bridge: &mut BridgeContext,
) -> Result<String, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "status needs the init operation first",
    ))?;
    let view = load_view(repo.store(), view_id)?;
    let change = load_change(repo, &view.working_copy)?;
    let (parent_revision, parent_tree_id) = match change.parents.first() {
        Some(parent) => {
            let parent_change = load_change(repo, parent)?;
            (Some(parent.clone()), Some(parent_change.tree))
        }
        None => (None, None),
    };
    let mut cache = TreeCache::new(repo.store());
    let mut current_entries = BTreeMap::new();
    cache.flatten(&change.tree, &mut current_entries, None, EmptyDirs::Omit)?;
    let git = observe_git(repo, idx, bridge)?;
    let mut lazy_attrs = match &git {
        Some(GitObservation::Active { config, .. }) => {
            Some(LazyStatusAttributes::new(repo, &change.tree, config))
        }
        _ => None,
    };
    let loaded_state;
    let state = match bridge.wc_state() {
        Some(state) => state,
        None => {
            loaded_state = WcState::load(repo)?;
            &loaded_state
        }
    };
    let changes = match parent_tree_id.as_ref() {
        Some(parent_id) if parent_id == &change.tree => Vec::new(),
        Some(parent_id) => {
            let diff = cache.diff_trees(parent_id, &change.tree)?;
            changed_paths_from_diff(repo, &mut cache, diff, lazy_attrs.as_mut())?
        }
        None => current_entries
            .keys()
            .map(|path| PathChange {
                path: path.clone(),
                kind: PathChangeKind::Added,
            })
            .collect(),
    };
    let conflicts: Vec<(&Vec<u8>, &Entry)> = current_entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .collect();
    let tree_paths: Vec<Vec<u8>> = current_entries.keys().cloned().collect();
    let portable = portability_warnings(repo.root(), &tree_paths);
    let rescues = rescue_lines(repo, idx, &mut cache)?;

    let mut out = String::new();
    line(
        &mut out,
        &format!("working copy: {}", change_prefix(&change.id)),
    );
    line(
        &mut out,
        &match parent_revision {
            Some(parent) => format!("parent: {}", revision_prefix(&parent)),
            None => "parent: none".to_owned(),
        },
    );
    if let Some(observation) = &git {
        render_git_section(&mut out, observation, &view);
    }
    if changes.is_empty() {
        line(&mut out, "changes: none");
    } else {
        line(&mut out, "changes:");
        for change in &changes {
            line(&mut out, &change.render());
        }
    }
    if !conflicts.is_empty() {
        line(&mut out, "conflicts:");
        for (path, entry) in conflicts {
            let conflict =
                Conflict::decode(&repo.store().get(&entry.target)?).map_err(KernelError::from)?;
            let summary = conflict::summarize(repo.store(), &conflict)?;
            let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
            let kind_desc = match conflict::origin_label(summary.origin) {
                Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
                None => summary.kind.as_str().to_owned(),
            };
            line(
                &mut out,
                &format!(
                    "  {} ({kind_desc}; {cur_label}: {}, {base_label}: {}, {oth_label}: {})",
                    escape(path),
                    summary.current.kind_name,
                    summary.after.kind_name,
                    summary.before.kind_name,
                ),
            );
        }
        line(
            &mut out,
            "  hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve",
        );
    }
    let unmaterialized = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Unmaterialized { reason, .. } => Some((path, reason)),
            _ => None,
        });
    let mut unmaterialized = unmaterialized.peekable();
    if unmaterialized.peek().is_some() {
        line(&mut out, "unmaterialized paths:");
        for (path, reason) in unmaterialized {
            line(&mut out, &format!("  {}: {}", escape(path), escape(reason)));
        }
    }
    let pending = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Pending { reason, .. } => Some((path, reason)),
            _ => None,
        });
    let mut pending = pending.peekable();
    if pending.peek().is_some() {
        line(&mut out, "pending paths:");
        for (path, reason) in pending {
            line(&mut out, &format!("  {}: {}", escape(path), escape(reason)));
        }
    }
    if !report.too_large.is_empty() {
        line(&mut out, "too large to add automatically:");
        for (path, size) in &report.too_large {
            line(
                &mut out,
                &format!(
                    "  {} ({} bytes); add with: ord save --include {}",
                    escape(path),
                    size,
                    shell_quote(&escape(path))
                ),
            );
        }
    }
    if !rescues.is_empty() {
        line(&mut out, "rescues:");
        for rescue in rescues {
            line(&mut out, &format!("  {rescue}"));
        }
    }
    if !portable.is_empty() {
        line(&mut out, "portability warnings:");
        for (path, problem) in portable {
            line(
                &mut out,
                &format!("  {}: {}", escape(&path), problem.reason()),
            );
        }
    }
    Ok(out)
}

/// Lazily loads Git attributes for line-ending-only status annotations so
/// clean working copies and non-line-ending edits avoid full tree walks.
struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    tree: &'a ObjectId,
    config: &'a GitConfig,
    loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    fn new(repo: &'a Repo, tree: &'a ObjectId, config: &'a GitConfig) -> Self {
        Self {
            repo,
            tree,
            config,
            loaded: None,
        }
    }

    fn get(
        &mut self,
        cache: &mut TreeCache<'_>,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(status_attributes(self.repo, cache, self.tree, self.config)?);
        }
        Ok(self
            .loaded
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .map(|attrs| (attrs, self.config)))
    }
}

/// Git attributes for the line-ending annotation, or `None` when an attribute
/// file cannot be read (for example `core.attributesFile` naming a
/// directory, which Git itself ignores). Status then keeps the plain
/// line-endings label instead of failing.
fn status_attributes(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    tree: &ObjectId,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_tree_cached(repo, cache, tree, config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

/// What `ord status` learned about the colocated Git repository.
enum GitObservation {
    /// The Bridge can read Git.
    Active {
        /// Git's effective configuration.
        config: Box<GitConfig>,
        /// `HEAD` and the managed refs as Git has them now.
        state: GitState,
        /// The Git operation in progress, if one blocks `HEAD` and the index.
        operation: Option<&'static str>,
        /// Paths skip-worktree because of Git's sparse checkout, not the Bridge.
        sparse: Vec<Vec<u8>>,
        /// Whether an earlier index update is still pending.
        pending_index: bool,
    },
    /// No supported Git binary is available.
    Unavailable(&'static str),
    /// Git's ownership check refused this repository.
    OwnershipRefused(String),
}

/// Reads the live colocated Git state for display, without writing anything,
/// reusing cached Git handles, config, ref state, and bridge marks from
/// `bridge` when already populated during `prepare`.
fn observe_git(
    repo: &Repo,
    idx: &OpIndex,
    bridge: &mut BridgeContext,
) -> Result<Option<GitObservation>, CliError> {
    if !colocate::is_colocated(repo) {
        return Ok(None);
    }
    let git = match bridge.take_git() {
        Some(git) => git,
        None => match Git::find(repo.root()) {
            Ok(git) => git,
            Err(unavailable) => return Ok(Some(GitObservation::Unavailable(unavailable.0))),
        },
    };
    let config = match bridge.take_config() {
        Some(config) => config,
        None => match config::read(&git, repo) {
            Ok(config) => config,
            Err(CliError::GitOwnershipRefused(message)) => {
                bridge.set_git(git);
                return Ok(Some(GitObservation::OwnershipRefused(message)));
            }
            Err(error) => {
                bridge.set_git(git);
                return Err(error);
            }
        },
    };
    let state = match bridge.git_state() {
        Some(state) => state.clone(),
        None => {
            if bridge.mapping(idx).is_none() {
                let loaded = crate::git::mapping::load(repo, idx)?;
                bridge.set_mapping(idx, loaded);
            }
            let mapping = bridge.mapping(idx);
            let state = refs::read_state_with_mapping(git.git_dir(), &config, &git, mapping)?;
            bridge.set_git_state(state.clone());
            state
        }
    };
    let operation = index::in_progress(git.git_dir())?;
    let loaded_marked;
    let bridge_marked = match bridge.bridge_marked() {
        Some(marked) => marked,
        None => {
            loaded_marked = index::bridge_marked(repo)?;
            &loaded_marked
        }
    };
    let mut sparse: Vec<Vec<u8>> = index::sparse_paths(&git, &config)?
        .into_iter()
        .filter(|path| !bridge_marked.contains(path))
        .collect();
    sparse.sort();
    if bridge.bridge_marked().is_none() {
        bridge.set_bridge_marked(bridge_marked.clone());
    }
    let pending_index = pending_index_update(repo)?;
    bridge.set_git(git);
    bridge.set_config(config.clone());
    Ok(Some(GitObservation::Active {
        config: Box::new(config),
        state,
        operation,
        sparse,
        pending_index,
    }))
}

/// Whether `.sor/git/export-pending` records a pending Git index update.
fn pending_index_update(repo: &Repo) -> Result<bool, CliError> {
    let path = repo.dir().join("git").join("export-pending");
    match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"index = pending")),
        Ok(BoundedFile::NotFound) => Ok(false),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(
            ".sor/git/export-pending is not a regular file",
        )),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(
            ".sor/git/export-pending exceeds size limit",
        )),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Writes the `git:` section. Every byte string Git supplied is escaped.
fn render_git_section(out: &mut String, observation: &GitObservation, view: &View) {
    line(out, "git:");
    match observation {
        GitObservation::Unavailable(reason) => line(
            out,
            &format!(
                "  bridge off: {reason}; install or repair Git 2.34 or newer, then run 'ord git sync'"
            ),
        ),
        GitObservation::OwnershipRefused(message) => line(
            out,
            &format!(
                "  bridge off: Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                escape(message.trim().as_bytes())
            ),
        ),
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            render_git_head(out, state);
            render_parked_branches(out, state, view);
            if *pending_index {
                line(
                    out,
                    "  index update: pending; it will retry at the start of the next command",
                );
            }
            if let Some(operation) = operation {
                line(out, &format!("  git {operation} in progress"));
            }
            if !sparse.is_empty() {
                line(out, "  outside Git's sparse checkout:");
                for path in sparse {
                    line(out, &format!("    {}", escape(path)));
                }
            }
        }
    }
}

fn render_git_head(out: &mut String, state: &GitState) {
    match &state.head {
        HeadState::Attached(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            line(out, &format!("  branch: {}", escape(branch)));
            match state.refs.get(name) {
                Some(id) => line(out, &format!("  HEAD: {}", git_prefix(id))),
                None => line(out, "  HEAD: none"),
            }
        }
        HeadState::Detached(id) => {
            line(out, &format!("  detached HEAD: {}", git_prefix(id)));
        }
        HeadState::Unborn(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            line(out, &format!("  branch: {} (unborn)", escape(branch)));
            line(out, "  HEAD: none");
        }
    }
}

fn render_parked_branches(out: &mut String, state: &GitState, view: &View) {
    for (name, revision) in view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:"))
    {
        if let Some(refname) = parked_git_ref(name) {
            if let Some(id) = state.refs.get(&refname) {
                line(
                    out,
                    &format!(
                        "  parked branch {}: {} {}",
                        escape(name),
                        escape(&refname),
                        git_prefix(id)
                    ),
                );
                continue;
            }
        }
        line(
            out,
            &format!(
                "  parked branch {}: revision {} (no Git ref yet)",
                escape(name),
                revision_prefix(revision)
            ),
        );
    }
}

/// The Git ref name for a well-formed Parked_Branch `parked:<branch>:<n>`.
fn parked_git_ref(name: &[u8]) -> Option<Vec<u8>> {
    let rest = name.strip_prefix(b"parked:")?;
    let pos = rest.iter().rposition(|byte| *byte == b':')?;
    let branch = rest.get(..pos)?;
    let number = rest.get(pos.checked_add(1)?..)?;
    if branch.is_empty() || number.is_empty() || !number.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"refs/sor/parked/");
    out.extend_from_slice(branch);
    out.push(b'/');
    out.extend_from_slice(number);
    Some(out)
}

fn git_prefix(id: &GitId) -> String {
    hex::encode(id.bytes())
        .chars()
        .take(REVISION_PREFIX_CHARS)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEndings {
    No,
    Only,
    GitIgnoresOnly,
}

#[derive(Debug)]
enum PathChangeKind {
    Added,
    Modified { line_endings: LineEndings },
    Deleted,
    KindChanged { from: EntryKind, to: EntryKind },
}

#[derive(Debug)]
struct PathChange {
    path: Vec<u8>,
    kind: PathChangeKind,
}

impl PathChange {
    fn render(&self) -> String {
        let path = escape(&self.path);
        match self.kind {
            PathChangeKind::Added => format!("  added {path}"),
            PathChangeKind::Modified { line_endings } => match line_endings {
                LineEndings::No => format!("  modified {path}"),
                LineEndings::Only => format!("  modified {path} (line endings only)"),
                LineEndings::GitIgnoresOnly => {
                    format!("  modified {path} (line endings only (Git sees no change))")
                }
            },
            PathChangeKind::Deleted => format!("  deleted {path}"),
            PathChangeKind::KindChanged { from, to } => format!(
                "  kind changed {path} ({} -> {})",
                kind_name(from),
                kind_name(to)
            ),
        }
    }
}

fn classify_path_change(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Option<PathChangeKind>, CliError> {
    Ok(match (before, after) {
        (None, Some(_)) => Some(PathChangeKind::Added),
        (Some(_), None) => Some(PathChangeKind::Deleted),
        (Some(old), Some(new)) if old.kind != new.kind => Some(PathChangeKind::KindChanged {
            from: old.kind,
            to: new.kind,
        }),
        (Some(old), Some(new)) if old.target != new.target => Some(PathChangeKind::Modified {
            line_endings: line_endings(repo, cache, path, old, new, git)?,
        }),
        _ => None,
    })
}

fn changed_paths_from_diff(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    diff: BTreeMap<Vec<u8>, TreeDiffEntry>,
    mut git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Vec<PathChange>, CliError> {
    let mut out = Vec::new();
    for (path, TreeDiffEntry { old, new }) in diff {
        let before = match old {
            Some(entry) if !cache.is_empty_dir_entry(&entry)? => Some(entry),
            _ => None,
        };
        let after = match new {
            Some(entry) if !cache.is_empty_dir_entry(&entry)? => Some(entry),
            _ => None,
        };
        if let Some(kind) = classify_path_change(
            repo,
            cache,
            &path,
            before.as_ref(),
            after.as_ref(),
            git.as_deref_mut(),
        )? {
            out.push(PathChange { path, kind });
        }
    }
    Ok(out)
}

#[cfg(test)]
fn changed_paths(
    repo: &Repo,
    parent: &BTreeMap<Vec<u8>, Entry>,
    current: &BTreeMap<Vec<u8>, Entry>,
    mut git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Vec<PathChange>, CliError> {
    let paths: BTreeSet<Vec<u8>> = parent.keys().chain(current.keys()).cloned().collect();
    let mut cache = TreeCache::new(repo.store());
    let mut out = Vec::new();
    for path in paths {
        if let Some(kind) = classify_path_change(
            repo,
            &mut cache,
            &path,
            parent.get(&path),
            current.get(&path),
            git.as_deref_mut(),
        )? {
            out.push(PathChange { path, kind });
        }
    }
    Ok(out)
}

fn line_endings(
    repo: &Repo,
    cache: &mut TreeCache<'_>,
    path: &[u8],
    old: &Entry,
    new: &Entry,
    git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<LineEndings, CliError> {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !file_kind(old.kind) || !file_kind(new.kind) {
        return Ok(LineEndings::No);
    }
    let Ok(before) = read_file(repo.store(), &old.target) else {
        return Ok(LineEndings::No);
    };
    let Ok(after) = read_file(repo.store(), &new.target) else {
        return Ok(LineEndings::No);
    };
    if before == after || normalize_crlf(&before) != normalize_crlf(&after) {
        return Ok(LineEndings::No);
    }
    if let Some(lazy) = git {
        if let Some((attrs, config)) = lazy.get(cache)? {
            if clean_removes_difference(attrs, config, path, &before, &after) == Some(true) {
                return Ok(LineEndings::GitIgnoresOnly);
            }
        }
    }
    Ok(LineEndings::Only)
}

/// Whether Git's clean conversion makes the before and after blobs equal.
/// `None` means Git itself would have to run a filter, so no such claim is made.
fn clean_removes_difference(
    attrs: &Attributes,
    config: &GitConfig,
    path: &[u8],
    before: &[u8],
    after: &[u8],
) -> Option<bool> {
    let path_attrs = attrs.for_path(path).ok()?;
    let Cleaned::Bytes(before_clean) =
        convert::clean(&path_attrs, config, before, Some(&[])).ok()?
    else {
        return None;
    };
    let parent = convert::needs_parent(&path_attrs, config, after).then_some(before);
    let Cleaned::Bytes(after_clean) = convert::clean(&path_attrs, config, after, parent).ok()?
    else {
        return None;
    };
    Some(before_clean == after_clean)
}

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut input = bytes.iter().copied().peekable();
    while let Some(byte) = input.next() {
        if byte == b'\r' && input.peek() == Some(&b'\n') {
            input.next();
            out.push(b'\n');
        } else {
            out.push(byte);
        }
    }
    out
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable file",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn rescue_lines(
    repo: &Repo,
    idx: &OpIndex,
    cache: &mut TreeCache<'_>,
) -> Result<Vec<String>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(repo, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(repo.store(), input_view)?;
                    let before_change = load_change(repo, &before_view.working_copy)?;
                    let mut changed = BTreeSet::new();
                    cache.diff_paths_into(&before_change.tree, &change.tree, &mut changed)?;
                    changed.len()
                }
                None => 0,
            };
            out.push(format!(
                "rescued {} files into {}",
                count,
                change_prefix(&change.id)
            ));
        }
    }
    Ok(out)
}

fn change_prefix(id: &pqvcs_kernel::history::ChangeId) -> String {
    id.render().chars().take(CHANGE_PREFIX_CHARS).collect()
}

fn revision_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(REVISION_PREFIX_CHARS).collect();
    format!("{}:{prefix}", id.alg().name())
}

fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::git::{GitId, ObjectFormat};
    use pqvcs_kernel::history::{Change, Tree};
    use pqvcs_kernel::object::Blob;

    use super::*;
    use crate::git::config::{AutoCrlf, Eol, RefStorage};
    use crate::ops::test_support::fixture;

    fn test_config(autocrlf: AutoCrlf) -> GitConfig {
        GitConfig {
            autocrlf,
            eol: Eol::Native,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            excludes_file: None,
            attributes_file: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
        }
    }

    fn file_entry(repo: &Repo, bytes: &[u8]) -> Entry {
        let blob = Blob {
            content: bytes.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: repo.store().put(&blob.encode().unwrap()).unwrap(),
        }
    }

    fn modification_render(repo: &Repo, before: &[u8], after: &[u8], autocrlf: AutoCrlf) -> String {
        let path = b"a.txt".to_vec();
        let mut parent = BTreeMap::new();
        parent.insert(path.clone(), file_entry(repo, before));
        let mut current = BTreeMap::new();
        current.insert(path, file_entry(repo, after));
        let config = test_config(autocrlf);
        let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
        let mut lazy = LazyStatusAttributes::new(repo, &tree, &config);
        let changes = changed_paths(repo, &parent, &current, Some(&mut lazy)).unwrap();
        assert_eq!(changes.len(), 1);
        changes[0].render()
    }

    #[test]
    fn exact_git_clean_conversion_marks_crlf_only_changes_in_both_directions() {
        let f = fixture();
        for (before, after) in [(&b"a\n"[..], &b"a\r\n"[..]), (&b"a\r\n"[..], &b"a\n"[..])] {
            assert_eq!(
                modification_render(&f.repo, before, after, AutoCrlf::True),
                "  modified a.txt (line endings only (Git sees no change))"
            );
        }
        assert_eq!(
            modification_render(&f.repo, b"a\n", b"a\r\n", AutoCrlf::False),
            "  modified a.txt (line endings only)"
        );
        assert_eq!(
            modification_render(&f.repo, b"a\nx", b"a\r\ny", AutoCrlf::True),
            "  modified a.txt"
        );
    }

    #[test]
    fn unreadable_attributes_file_keeps_plain_line_endings_label() {
        let f = fixture();
        std::fs::create_dir(f.repo.root().join("attrs-dir")).unwrap();
        let mut config = test_config(AutoCrlf::True);
        config.attributes_file = Some("attrs-dir".into());
        let tree = f
            .repo
            .store()
            .put(&Tree::empty().encode().unwrap())
            .unwrap();
        let mut cache = TreeCache::new(f.repo.store());
        let attrs = status_attributes(&f.repo, &mut cache, &tree, &config).unwrap();
        assert!(attrs.is_none());
        let path = b"a.txt".to_vec();
        let mut parent = BTreeMap::new();
        parent.insert(path.clone(), file_entry(&f.repo, b"a\n"));
        let mut current = BTreeMap::new();
        current.insert(path, file_entry(&f.repo, b"a\r\n"));
        let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
        let changes = changed_paths(&f.repo, &parent, &current, Some(&mut lazy)).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].render(), "  modified a.txt (line endings only)");
    }

    #[test]
    fn git_section_escapes_refs_paths_and_reports_git_state() {
        let f = fixture();
        let id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
        let branch = b"refs/heads/fe\x1bature".to_vec();
        let mut refs = BTreeMap::new();
        refs.insert(branch.clone(), id.clone());
        let parked_ref = b"refs/sor/parked/main/1".to_vec();
        refs.insert(parked_ref.clone(), id.clone());
        let revision = ObjectId::of_encoded(f.repo.config().hash, b"revision");
        let view = View::new(
            revision.clone(),
            vec![(b"parked:main:1".to_vec(), revision)],
        )
        .unwrap();
        let observation = GitObservation::Active {
            config: Box::new(test_config(AutoCrlf::False)),
            state: GitState {
                head: HeadState::Attached(branch),
                refs,
                raw_tag_oids: BTreeMap::new(),
            },
            operation: Some("rebase"),
            sparse: vec![b"sparse\x1bpath".to_vec()],
            pending_index: true,
        };
        let mut out = String::new();
        render_git_section(&mut out, &observation, &view);
        assert!(out.contains("git:\n"), "{out}");
        assert!(out.contains("  branch: fe\\x1bature\n"), "{out}");
        assert!(out.contains("  HEAD: abababababab\n"), "{out}");
        assert!(
            out.contains("  parked branch parked:main:1: refs/sor/parked/main/1 abababababab\n"),
            "{out}"
        );
        assert!(out.contains("  index update: pending"), "{out}");
        assert!(out.contains("  git rebase in progress\n"), "{out}");
        assert!(out.contains("    sparse\\x1bpath\n"), "{out}");
        assert!(out
            .bytes()
            .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)));
    }

    #[test]
    fn pending_index_update_rejects_oversized_and_non_regular_files() {
        let f = fixture();
        let path = f.repo.dir().join("git").join("export-pending");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        assert!(!pending_index_update(&f.repo).unwrap());

        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_EXPORT_MARKER_BYTES + 1)
            .unwrap();
        assert!(matches!(
            pending_index_update(&f.repo),
            Err(CliError::GitData(_))
        ));
        std::fs::remove_file(&path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                pending_index_update(&f.repo),
                Err(CliError::GitData(_))
            ));
            std::fs::remove_file(&path).unwrap();

            symlink("/dev/null", &path).unwrap();
            assert!(matches!(
                pending_index_update(&f.repo),
                Err(CliError::GitData(_))
            ));
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn render_status_handles_clean_dirty_empty_dirs_conflicts_portability_and_rescues() {
        use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, TreeEntry};
        use pqvcs_kernel::store::ObjectStore;

        use crate::ops::test_support::init;
        use crate::wc::tree::build_tree;

        let mut f = fixture();
        init(&mut f);

        let empty_dir = f
            .repo
            .store()
            .put(&Tree::empty().encode().unwrap())
            .unwrap();
        let file_v1 = file_entry(&f.repo, b"v1\n");
        let file_v2 = file_entry(&f.repo, b"v2\n");
        let conflict_obj = Conflict {
            origin: ConflictOrigin::from_code(1).unwrap(),
            base: ConflictSide::entry(EntryKind::File, file_v1.target.clone()),
            current: ConflictSide::entry(EntryKind::File, file_v1.target.clone()),
            other: ConflictSide::entry(EntryKind::File, file_v2.target.clone()),
        };
        let conflict_id = f.repo.store().put(&conflict_obj.encode().unwrap()).unwrap();

        let mut parent_flat = BTreeMap::new();
        parent_flat.insert(b"kept.txt".to_vec(), file_v1.clone());
        parent_flat.insert(b"removed.txt".to_vec(), file_v1.clone());
        parent_flat.insert(
            b"opaque_empty".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
        );
        let parent_tree = build_tree(f.repo.store(), &parent_flat).unwrap();

        let parent_change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: parent_tree.clone(),
            description: b"parent".to_vec(),
            time: 1,
        };
        let parent_rev = f
            .repo
            .store()
            .put(&parent_change.encode().unwrap())
            .unwrap();

        // Clean working copy: current tree equals parent tree.
        let wc_id = ChangeId::random().unwrap();
        let clean_wc = Change {
            id: wc_id,
            parents: vec![parent_rev.clone()],
            predecessors: Vec::new(),
            tree: parent_tree.clone(),
            description: Vec::new(),
            time: 2,
        };
        let clean_rev = f.repo.store().put(&clean_wc.encode().unwrap()).unwrap();
        let clean_view = View::new(clean_rev.clone(), Vec::new()).unwrap();
        crate::ops::record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &clean_view,
            &[clean_rev],
            None,
        )
        .unwrap();

        let report = scan::SnapshotReport::default();
        let mut bridge = BridgeContext::default();
        bridge.set_wc_state(WcState::new(0));
        let clean_text = render_status(&f.repo, &f.idx, &report, &mut bridge).unwrap();
        assert!(clean_text.contains("changes: none\n"), "{clean_text}");

        // Dirty working copy with modified, added, deleted, conflict, portability warning,
        // and an added opaque empty dir (which must be omitted under EmptyDirs::Omit).
        let mut dirty_flat = BTreeMap::new();
        dirty_flat.insert(b"kept.txt".to_vec(), file_v2.clone());
        dirty_flat.insert(b"CON.txt".to_vec(), file_v1.clone());
        dirty_flat.insert(
            b"conflicted.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: conflict_id,
            },
        );
        dirty_flat.insert(
            b"new_empty".to_vec(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_dir,
            },
        );
        let dirty_tree = build_tree(f.repo.store(), &dirty_flat).unwrap();
        let dirty_wc = Change {
            id: wc_id,
            parents: vec![parent_rev],
            predecessors: Vec::new(),
            tree: dirty_tree,
            description: Vec::new(),
            time: 3,
        };
        let dirty_rev = f.repo.store().put(&dirty_wc.encode().unwrap()).unwrap();
        let dirty_view = View::new(dirty_rev.clone(), Vec::new()).unwrap();
        crate::ops::record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &dirty_view,
            std::slice::from_ref(&dirty_rev),
            None,
        )
        .unwrap();

        // Also record a RESCUE operation relative to dirty_view.
        let rescue_tree = f
            .repo
            .store()
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"rescued.txt".to_vec(),
                    kind: EntryKind::File,
                    target: file_v2.target,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: rescue_tree,
            description: b"rescue".to_vec(),
            time: 4,
        };
        let rescue_rev = f
            .repo
            .store()
            .put(&rescue_change.encode().unwrap())
            .unwrap();
        crate::ops::record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &dirty_view,
            &[rescue_rev],
            None,
        )
        .unwrap();

        let dirty_text = render_status(&f.repo, &f.idx, &report, &mut bridge).unwrap();
        assert!(dirty_text.contains("  added CON.txt\n"), "{dirty_text}");
        assert!(
            dirty_text.contains("  added conflicted.txt\n"),
            "{dirty_text}"
        );
        assert!(dirty_text.contains("  modified kept.txt\n"), "{dirty_text}");
        assert!(
            dirty_text.contains("  deleted removed.txt\n"),
            "{dirty_text}"
        );
        assert!(
            !dirty_text.contains("opaque_empty") && !dirty_text.contains("new_empty"),
            "empty dirs must be omitted under EmptyDirs::Omit:\n{dirty_text}"
        );
        assert!(dirty_text.contains("conflicts:\n"), "{dirty_text}");
        assert!(dirty_text.contains("  conflicted.txt ("), "{dirty_text}");
        assert!(
            dirty_text.contains("portability warnings:\n"),
            "{dirty_text}"
        );
        assert!(dirty_text.contains("  CON.txt:"), "{dirty_text}");
        assert!(dirty_text.contains("rescues:\n"), "{dirty_text}");
        assert!(
            dirty_text.contains("  rescued 5 files into "),
            "{dirty_text}"
        );
    }

    #[test]
    fn lazy_status_attributes_skips_tree_walk_unless_line_ending_only_change() {
        let f = fixture();
        let config = test_config(AutoCrlf::True);
        let tree = f
            .repo
            .store()
            .put(&Tree::empty().encode().unwrap())
            .unwrap();

        // Clean working copy: no changes -> attributes are never loaded.
        let empty = BTreeMap::new();
        let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
        let changes = changed_paths(&f.repo, &empty, &empty, Some(&mut lazy)).unwrap();
        assert!(changes.is_empty());
        assert!(
            lazy.loaded.is_none(),
            "clean status must not load Git attributes"
        );

        // Non-line-ending modification -> attributes are still never loaded.
        let path = b"a.txt".to_vec();
        let mut parent = BTreeMap::new();
        parent.insert(path.clone(), file_entry(&f.repo, b"hello\n"));
        let mut current = BTreeMap::new();
        current.insert(path.clone(), file_entry(&f.repo, b"world\n"));
        let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
        let changes = changed_paths(&f.repo, &parent, &current, Some(&mut lazy)).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].render(), "  modified a.txt");
        assert!(
            lazy.loaded.is_none(),
            "non-line-ending edits must not load Git attributes"
        );

        // Line-ending-only modification -> attributes are loaded lazily.
        let mut crlf_current = BTreeMap::new();
        crlf_current.insert(path, file_entry(&f.repo, b"hello\r\n"));
        let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
        let changes = changed_paths(&f.repo, &parent, &crlf_current, Some(&mut lazy)).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].render(),
            "  modified a.txt (line endings only (Git sees no change))"
        );
        assert!(
            lazy.loaded.is_some(),
            "line-ending-only edit should load Git attributes lazily"
        );
    }
}
