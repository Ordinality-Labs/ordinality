//! `ord status` (Requirements 8.11, 10.8, 11.4).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::{self, GitConfig};
use crate::git::convert::{self, Cleaned};
use crate::git::refs::{self, GitState};
use crate::git::{colocate, index, MAX_EXPORT_MARKER_BYTES};
use crate::json::{self, Json};
use crate::keys::{current_signer, ensure_key_store_outside_repo};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::conflict;
use crate::wc::portable::portability_warnings;
use crate::wc::scan::{self, Warning};
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{flatten, EmptyDirs};

const REVISION_PREFIX_CHARS: usize = 12;
const CHANGE_PREFIX_CHARS: usize = 8;

/// Arguments of `ord status`.
#[derive(Debug, Default, Args)]
pub struct StatusArgs {
    /// Write the JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Snapshots the working copy and shows what changed.
pub fn status(args: &StatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, open_report) = OpIndex::open(&repo)?;
    let mut warnings = Vec::new();
    if open_report.discarded_tail_bytes != 0 {
        let warning = "discarded an unacknowledged operation log tail into a sidecar file";
        if args.json {
            warnings.push(warning.to_owned());
        } else {
            write_warning(warning);
        }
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
    let report = match snapshot {
        Ok(report) => report,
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
                let message = warning.to_string();
                if args.json {
                    warnings.push(message);
                } else {
                    write_warning(&message);
                }
            }
        }
        let state = WcState::load(&repo)?;
        let status_report = collect_status(&repo, &idx, &report, &state, warnings)?;
        let text = if args.json {
            render_status_json(&status_report)
        } else {
            render_status_text(&status_report)
        };
        write_stdout(&text)?;
        super::finish(&repo, &mut idx, &signer)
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

struct ConflictItem {
    path: Vec<u8>,
    kind: &'static str,
    origin: Option<&'static str>,
    current_label: &'static str,
    base_label: &'static str,
    other_label: &'static str,
    current_kind: &'static str,
    base_kind: &'static str,
    other_kind: &'static str,
}

struct PathReason {
    path: Vec<u8>,
    reason: Vec<u8>,
}

struct TooLargeItem {
    path: Vec<u8>,
    bytes: u64,
}

struct RescueItem {
    change_id: String,
    change_id_prefix: String,
    files_count: u64,
    summary: String,
}

struct PortabilityItem {
    path: Vec<u8>,
    reason: &'static str,
}

struct StatusReport {
    working_copy: String,
    working_copy_prefix: String,
    parent: Option<String>,
    parent_prefix: Option<String>,
    git: Option<(GitObservation, View)>,
    changes: Vec<PathChange>,
    conflicts: Vec<ConflictItem>,
    unmaterialized: Vec<PathReason>,
    pending: Vec<PathReason>,
    too_large: Vec<TooLargeItem>,
    rescues: Vec<RescueItem>,
    portability: Vec<PortabilityItem>,
    warnings: Vec<String>,
}

fn collect_status(
    repo: &Repo,
    idx: &OpIndex,
    report: &scan::SnapshotReport,
    state: &WcState,
    warnings: Vec<String>,
) -> Result<StatusReport, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "status needs the init operation first",
    ))?;
    let view = load_view(repo, view_id)?;
    let change = load_change(repo, &view.working_copy)?;
    let current_tree = load_tree(repo, &change.tree)?;
    let (parent_revision, parent_tree) = match change.parents.first() {
        Some(parent) => {
            let parent_change = load_change(repo, parent)?;
            (Some(parent.clone()), load_tree(repo, &parent_change.tree)?)
        }
        None => (None, Tree::empty()),
    };
    let mut parent_entries = BTreeMap::new();
    flatten(
        repo.store(),
        &parent_tree,
        &mut parent_entries,
        None,
        EmptyDirs::Omit,
    )?;
    let mut current_entries = BTreeMap::new();
    flatten(
        repo.store(),
        &current_tree,
        &mut current_entries,
        None,
        EmptyDirs::Omit,
    )?;
    let git = observe_git(repo)?;
    let attrs = match &git {
        Some(GitObservation::Active { config, .. }) => {
            status_attributes(repo, &change.tree, config)?
        }
        _ => None,
    };
    let git_line_endings = match (&git, attrs.as_ref()) {
        (Some(GitObservation::Active { config, .. }), Some(attrs)) => {
            Some((attrs, config.as_ref()))
        }
        _ => None,
    };
    let changes = changed_paths(repo, &parent_entries, &current_entries, git_line_endings);
    let mut conflicts = Vec::new();
    for (path, entry) in current_entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
    {
        let conflict =
            Conflict::decode(&repo.store().get(&entry.target)?).map_err(KernelError::from)?;
        let summary = conflict::summarize(repo.store(), &conflict)?;
        let (current_label, base_label, other_label) = conflict::side_labels(summary.origin);
        conflicts.push(ConflictItem {
            path: path.clone(),
            kind: summary.kind.as_str(),
            origin: conflict::origin_label(summary.origin),
            current_label,
            base_label,
            other_label,
            current_kind: summary.current.kind_name,
            base_kind: summary.after.kind_name,
            other_kind: summary.before.kind_name,
        });
    }
    let tree_paths: Vec<Vec<u8>> = current_entries.keys().cloned().collect();
    let portability = portability_warnings(repo.root(), &tree_paths)
        .into_iter()
        .map(|(path, problem)| PortabilityItem {
            path,
            reason: problem.reason(),
        })
        .collect();
    let rescues = rescue_items(repo, idx)?;
    let unmaterialized = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Unmaterialized { reason, .. } => Some(PathReason {
                path: path.clone(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    let pending = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Pending { reason, .. } => Some(PathReason {
                path: path.clone(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    let too_large = report
        .too_large
        .iter()
        .map(|(path, bytes)| TooLargeItem {
            path: path.clone(),
            bytes: *bytes,
        })
        .collect();

    Ok(StatusReport {
        working_copy: change.id.render(),
        working_copy_prefix: change_prefix(&change.id),
        parent: parent_revision.as_ref().map(revision_full),
        parent_prefix: parent_revision.as_ref().map(revision_prefix),
        git: git.map(|observation| (observation, view)),
        changes,
        conflicts,
        unmaterialized,
        pending,
        too_large,
        rescues,
        portability,
        warnings,
    })
}

fn render_status_text(status: &StatusReport) -> String {
    let mut out = String::new();
    line(
        &mut out,
        &format!("working copy: {}", status.working_copy_prefix),
    );
    line(
        &mut out,
        &match &status.parent_prefix {
            Some(parent) => format!("parent: {parent}"),
            None => "parent: none".to_owned(),
        },
    );
    if let Some((observation, view)) = &status.git {
        render_git_section(&mut out, observation, view);
    }
    if status.changes.is_empty() {
        line(&mut out, "changes: none");
    } else {
        line(&mut out, "changes:");
        for change in &status.changes {
            line(&mut out, &change.render());
        }
    }
    if !status.conflicts.is_empty() {
        line(&mut out, "conflicts:");
        for item in &status.conflicts {
            let kind_desc = match item.origin {
                Some(origin) => format!("{}, {origin}", item.kind),
                None => item.kind.to_owned(),
            };
            line(
                &mut out,
                &format!(
                    "  {} ({kind_desc}; {}: {}, {}: {}, {}: {})",
                    escape(&item.path),
                    item.current_label,
                    item.current_kind,
                    item.base_label,
                    item.base_kind,
                    item.other_label,
                    item.other_kind,
                ),
            );
        }
        line(
            &mut out,
            "  hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve",
        );
    }
    if !status.unmaterialized.is_empty() {
        line(&mut out, "unmaterialized paths:");
        for item in &status.unmaterialized {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
            );
        }
    }
    if !status.pending.is_empty() {
        line(&mut out, "pending paths:");
        for item in &status.pending {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), escape(&item.reason)),
            );
        }
    }
    if !status.too_large.is_empty() {
        line(&mut out, "too large to add automatically:");
        for item in &status.too_large {
            line(
                &mut out,
                &format!(
                    "  {} ({} bytes); add with: ord save --include {}",
                    escape(&item.path),
                    item.bytes,
                    shell_quote(&escape(&item.path))
                ),
            );
        }
    }
    if !status.rescues.is_empty() {
        line(&mut out, "rescues:");
        for rescue in &status.rescues {
            line(&mut out, &format!("  {}", rescue.summary));
        }
    }
    if !status.portability.is_empty() {
        line(&mut out, "portability warnings:");
        for item in &status.portability {
            line(
                &mut out,
                &format!("  {}: {}", escape(&item.path), item.reason),
            );
        }
    }
    out
}

fn render_status_json(status: &StatusReport) -> String {
    let changes = status.changes.iter().map(PathChange::to_json).collect();
    let conflicts = status
        .conflicts
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("kind", Json::text(item.kind)),
                ("origin", Json::opt_text(item.origin)),
                ("current", Json::text(item.current_kind)),
                ("base", Json::text(item.base_kind)),
                ("other", Json::text(item.other_kind)),
            ])
        })
        .collect();
    let unmaterialized_paths = status
        .unmaterialized
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(escape(&item.reason))),
            ])
        })
        .collect();
    let pending_paths = status
        .pending
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(escape(&item.reason))),
            ])
        })
        .collect();
    let too_large = status
        .too_large
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("bytes", Json::Number(item.bytes)),
            ])
        })
        .collect();
    let rescues = status
        .rescues
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("change_id", Json::text(&item.change_id)),
                ("change_id_prefix", Json::text(&item.change_id_prefix)),
                ("files_count", Json::Number(item.files_count)),
                ("summary", Json::text(&item.summary)),
            ])
        })
        .collect();
    let portability_warnings = status
        .portability
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(item.reason)),
            ])
        })
        .collect();
    let warnings = status.warnings.iter().map(Json::text).collect();
    let git = match &status.git {
        Some((observation, view)) => git_observation_json(observation, view),
        None => Json::Null,
    };

    json::success(
        "status",
        Json::Object(vec![
            ("working_copy", Json::text(&status.working_copy)),
            (
                "working_copy_prefix",
                Json::text(&status.working_copy_prefix),
            ),
            ("parent", Json::opt_text(status.parent.as_deref())),
            (
                "parent_prefix",
                Json::opt_text(status.parent_prefix.as_deref()),
            ),
            ("changes", Json::Array(changes)),
            ("conflicts", Json::Array(conflicts)),
            ("unmaterialized_paths", Json::Array(unmaterialized_paths)),
            ("pending_paths", Json::Array(pending_paths)),
            ("too_large", Json::Array(too_large)),
            ("rescues", Json::Array(rescues)),
            ("portability_warnings", Json::Array(portability_warnings)),
            ("git", git),
            ("warnings", Json::Array(warnings)),
        ]),
    )
}

/// Git attributes for the line-ending annotation, or `None` when an attribute
/// file cannot be read (for example `core.attributesFile` naming a
/// directory, which Git itself ignores). Status then keeps the plain
/// line-endings label instead of failing.
fn status_attributes(
    repo: &Repo,
    tree: &ObjectId,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_tree(repo, tree, config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_tree(repo: &Repo, id: &ObjectId) -> Result<Tree, CliError> {
    Ok(Tree::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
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

/// Reads the live colocated Git state for display, without writing anything.
fn observe_git(repo: &Repo) -> Result<Option<GitObservation>, CliError> {
    if !colocate::is_colocated(repo) {
        return Ok(None);
    }
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => return Ok(Some(GitObservation::Unavailable(unavailable.0))),
    };
    let config = match config::read(&git, repo) {
        Ok(config) => config,
        Err(CliError::GitOwnershipRefused(message)) => {
            return Ok(Some(GitObservation::OwnershipRefused(message)));
        }
        Err(error) => return Err(error),
    };
    let state = refs::read_state(git.git_dir(), &config, &git)?;
    let operation = index::in_progress(git.git_dir())?;
    let bridge_marked = index::bridge_marked(repo)?;
    let mut sparse: Vec<Vec<u8>> = index::sparse_paths(&git, &config)?
        .into_iter()
        .filter(|path| !bridge_marked.contains(path))
        .collect();
    sparse.sort();
    let pending_index = pending_index_update(repo)?;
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

fn git_observation_json(observation: &GitObservation, view: &View) -> Json {
    match observation {
        GitObservation::Unavailable(reason) => Json::Object(vec![
            ("status", Json::text("unavailable")),
            ("reason", Json::text(*reason)),
        ]),
        GitObservation::OwnershipRefused(message) => Json::Object(vec![
            ("status", Json::text("ownership_refused")),
            ("message", Json::text(escape(message.trim().as_bytes()))),
        ]),
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            let head = match &state.head {
                HeadState::Attached(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    let oid = state.refs.get(name);
                    Json::Object(vec![
                        ("state", Json::text("attached")),
                        ("branch", Json::text(escape(branch))),
                        ("oid", Json::opt_text(oid.map(|id| hex::encode(id.bytes())))),
                        ("oid_prefix", Json::opt_text(oid.map(git_prefix))),
                    ])
                }
                HeadState::Detached(id) => Json::Object(vec![
                    ("state", Json::text("detached")),
                    ("branch", Json::Null),
                    ("oid", Json::text(hex::encode(id.bytes()))),
                    ("oid_prefix", Json::text(git_prefix(id))),
                ]),
                HeadState::Unborn(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    Json::Object(vec![
                        ("state", Json::text("unborn")),
                        ("branch", Json::text(escape(branch))),
                        ("oid", Json::Null),
                        ("oid_prefix", Json::Null),
                    ])
                }
            };
            let parked_branches = view
                .branches()
                .iter()
                .filter(|(name, _)| name.starts_with(b"parked:"))
                .map(|(name, revision)| {
                    let git_ref = parked_git_ref(name);
                    let git_oid = git_ref.as_ref().and_then(|refname| state.refs.get(refname));
                    Json::Object(vec![
                        ("name", Json::text(escape(name))),
                        (
                            "git_ref",
                            Json::opt_text(git_ref.as_ref().map(|r| escape(r))),
                        ),
                        (
                            "git_oid",
                            Json::opt_text(git_oid.map(|id| hex::encode(id.bytes()))),
                        ),
                        ("git_oid_prefix", Json::opt_text(git_oid.map(git_prefix))),
                        ("revision", Json::text(revision_full(revision))),
                        ("revision_prefix", Json::text(revision_prefix(revision))),
                    ])
                })
                .collect();
            let sparse_paths = sparse.iter().map(|path| Json::text(escape(path))).collect();
            Json::Object(vec![
                ("status", Json::text("active")),
                ("head", head),
                ("parked_branches", Json::Array(parked_branches)),
                ("pending_index", Json::Bool(*pending_index)),
                ("operation", Json::opt_text(*operation)),
                ("sparse_paths", Json::Array(sparse_paths)),
            ])
        }
    }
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

    fn to_json(&self) -> Json {
        let path = Json::text(escape(&self.path));
        match self.kind {
            PathChangeKind::Added => {
                Json::Object(vec![("path", path), ("kind", Json::text("added"))])
            }
            PathChangeKind::Modified { line_endings } => {
                let le = match line_endings {
                    LineEndings::No => "none",
                    LineEndings::Only => "only",
                    LineEndings::GitIgnoresOnly => "git_ignores_only",
                };
                Json::Object(vec![
                    ("path", path),
                    ("kind", Json::text("modified")),
                    ("line_endings", Json::text(le)),
                ])
            }
            PathChangeKind::Deleted => {
                Json::Object(vec![("path", path), ("kind", Json::text("deleted"))])
            }
            PathChangeKind::KindChanged { from, to } => Json::Object(vec![
                ("path", path),
                ("kind", Json::text("kind_changed")),
                ("from", Json::text(kind_name(from))),
                ("to", Json::text(kind_name(to))),
            ]),
        }
    }
}

fn changed_paths(
    repo: &Repo,
    parent: &BTreeMap<Vec<u8>, Entry>,
    current: &BTreeMap<Vec<u8>, Entry>,
    git: Option<(&Attributes, &GitConfig)>,
) -> Vec<PathChange> {
    let paths: BTreeSet<Vec<u8>> = parent.keys().chain(current.keys()).cloned().collect();
    let mut out = Vec::new();
    for path in paths {
        let before = parent.get(&path);
        let after = current.get(&path);
        let kind = match (before, after) {
            (None, Some(_)) => Some(PathChangeKind::Added),
            (Some(_), None) => Some(PathChangeKind::Deleted),
            (Some(old), Some(new)) if old.kind != new.kind => Some(PathChangeKind::KindChanged {
                from: old.kind,
                to: new.kind,
            }),
            (Some(old), Some(new)) if old.target != new.target => Some(PathChangeKind::Modified {
                line_endings: line_endings(repo, &path, old, new, git),
            }),
            _ => None,
        };
        if let Some(kind) = kind {
            out.push(PathChange { path, kind });
        }
    }
    out
}

fn line_endings(
    repo: &Repo,
    path: &[u8],
    old: &Entry,
    new: &Entry,
    git: Option<(&Attributes, &GitConfig)>,
) -> LineEndings {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !file_kind(old.kind) || !file_kind(new.kind) {
        return LineEndings::No;
    }
    let Ok(before) = read_file(repo.store(), &old.target) else {
        return LineEndings::No;
    };
    let Ok(after) = read_file(repo.store(), &new.target) else {
        return LineEndings::No;
    };
    if before == after || normalize_crlf(&before) != normalize_crlf(&after) {
        return LineEndings::No;
    }
    if let Some((attrs, config)) = git {
        if clean_removes_difference(attrs, config, path, &before, &after) == Some(true) {
            return LineEndings::GitIgnoresOnly;
        }
    }
    LineEndings::Only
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

fn rescue_items(repo: &Repo, idx: &OpIndex) -> Result<Vec<RescueItem>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(repo, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(repo, input_view)?;
                    let before_change = load_change(repo, &before_view.working_copy)?;
                    let before_tree = load_tree(repo, &before_change.tree)?;
                    let rescue_tree = load_tree(repo, &change.tree)?;
                    let mut before = BTreeMap::new();
                    flatten(
                        repo.store(),
                        &before_tree,
                        &mut before,
                        None,
                        EmptyDirs::Omit,
                    )?;
                    let mut after = BTreeMap::new();
                    flatten(
                        repo.store(),
                        &rescue_tree,
                        &mut after,
                        None,
                        EmptyDirs::Omit,
                    )?;
                    changed_entry_count(&before, &after)
                }
                None => 0,
            };
            let prefix = change_prefix(&change.id);
            let files_count = u64::try_from(count).unwrap_or(u64::MAX);
            out.push(RescueItem {
                change_id: change.id.render(),
                change_id_prefix: prefix.clone(),
                files_count,
                summary: format!("rescued {count} files into {prefix}"),
            });
        }
    }
    Ok(out)
}

fn changed_entry_count(
    before: &BTreeMap<Vec<u8>, Entry>,
    after: &BTreeMap<Vec<u8>, Entry>,
) -> usize {
    let paths: BTreeSet<Vec<u8>> = before.keys().chain(after.keys()).cloned().collect();
    paths
        .iter()
        .filter(|path| before.get(path.as_slice()) != after.get(path.as_slice()))
        .count()
}

fn change_prefix(id: &pqvcs_kernel::history::ChangeId) -> String {
    id.render().chars().take(CHANGE_PREFIX_CHARS).collect()
}

fn revision_full(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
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

fn write_warning(text: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "ord: warning: {text}");
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::git::{GitId, ObjectFormat};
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
        let attrs = Attributes::from_tree(repo, &tree, &config).unwrap();
        let changes = changed_paths(repo, &parent, &current, Some((&attrs, &config)));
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
        let attrs = status_attributes(&f.repo, &tree, &config).unwrap();
        assert!(attrs.is_none());
        let path = b"a.txt".to_vec();
        let mut parent = BTreeMap::new();
        parent.insert(path.clone(), file_entry(&f.repo, b"a\n"));
        let mut current = BTreeMap::new();
        current.insert(path, file_entry(&f.repo, b"a\r\n"));
        let git_line_endings = attrs.as_ref().map(|attrs| (attrs, &config));
        let changes = changed_paths(&f.repo, &parent, &current, git_line_endings);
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
    fn render_status_json_emits_minified_cli_v1_envelope() {
        let f = fixture();
        let id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
        let branch = b"refs/heads/main".to_vec();
        let mut refs = BTreeMap::new();
        refs.insert(branch.clone(), id.clone());
        let revision = ObjectId::of_encoded(f.repo.config().hash, b"revision");
        let view = View::new(revision.clone(), vec![]).unwrap();
        let observation = GitObservation::Active {
            config: Box::new(test_config(AutoCrlf::False)),
            state: GitState {
                head: HeadState::Attached(branch),
                refs,
            },
            operation: None,
            sparse: vec![],
            pending_index: false,
        };
        let status = StatusReport {
            working_copy: "ord-change:abcd1234ef567890".to_owned(),
            working_copy_prefix: "ord-chan".to_owned(),
            parent: Some(revision_full(&revision)),
            parent_prefix: Some(revision_prefix(&revision)),
            git: Some((observation, view)),
            changes: vec![
                PathChange {
                    path: b"added.txt".to_vec(),
                    kind: PathChangeKind::Added,
                },
                PathChange {
                    path: b"mod.txt".to_vec(),
                    kind: PathChangeKind::Modified {
                        line_endings: LineEndings::Only,
                    },
                },
            ],
            conflicts: vec![],
            unmaterialized: vec![],
            pending: vec![],
            too_large: vec![],
            rescues: vec![],
            portability: vec![],
            warnings: vec![],
        };
        let rendered = render_status_json(&status);
        assert!(rendered.ends_with('\n'));
        assert!(rendered.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
        ));
        assert!(rendered.contains("\"working_copy\":\"ord-change:abcd1234ef567890\""));
        assert!(rendered.contains("{\"path\":\"added.txt\",\"kind\":\"added\"}"));
        assert!(rendered
            .contains("{\"path\":\"mod.txt\",\"kind\":\"modified\",\"line_endings\":\"only\"}"));
        assert!(rendered.contains("\"status\":\"active\""));
        assert!(rendered.contains("\"branch\":\"main\""));
    }
}
