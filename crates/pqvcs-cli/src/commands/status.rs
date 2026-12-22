//! `ord status` (Requirements 8.11, 10.8, 11.4).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, Tree, View};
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
                let message = warning.to_string();
                if args.json {
                    warnings.push(message);
                } else {
                    write_warning(&message);
                }
            }
        }
        if bridge.wc_state().is_none() {
            bridge.set_wc_state(WcState::load(&repo)?);
        }
        let status_report = collect_status(&repo, &idx, &report, &mut bridge, warnings)?;
        let text = if args.json {
            status_json::render_status_json(&status_report)
        } else {
            render_status_text(&status_report)
        };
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

struct ConflictItem {
    path: Vec<u8>,
    kind: &'static str,
    origin: Option<&'static str>,
    is_multi_sided: bool,
    sides_count: usize,
    bases_count: usize,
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
    bridge: &mut BridgeContext,
    warnings: Vec<String>,
) -> Result<StatusReport, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "status needs the init operation first",
    ))?;
    let view = load_view(repo.store(), view_id)?;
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
    let git = observe_git(repo, idx, bridge)?;
    let mut lazy_attrs = match &git {
        Some(GitObservation::Active { config, .. }) => {
            Some(LazyStatusAttributes::new(repo, &change.tree, config))
        }
        _ => None,
    };
    let changes = changed_paths(repo, &parent_entries, &current_entries, lazy_attrs.as_mut())?;
    let loaded_state;
    let state = match bridge.wc_state() {
        Some(state) => state,
        None => {
            loaded_state = WcState::load(repo)?;
            &loaded_state
        }
    };
    let mut conflicts = Vec::new();
    for (path, entry) in current_entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
    {
        let conflict = MultiConflict::decode_any(&repo.store().get(&entry.target)?)
            .map_err(KernelError::from)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let (current_label, base_label, other_label) = conflict::side_labels(summary.origin);
        conflicts.push(ConflictItem {
            path: path.clone(),
            kind: summary.kind.as_str(),
            origin: conflict::origin_label(summary.origin),
            is_multi_sided: summary.is_multi_sided(),
            sides_count: summary.adds.len(),
            bases_count: summary.bases.len(),
            current_label,
            base_label,
            other_label,
            current_kind: summary.current.kind_name,
            base_kind: summary.after.kind_name,
            other_kind: summary.before.kind_name,
        });
    }
    let tree_paths: Vec<&[u8]> = current_entries.keys().map(Vec::as_slice).collect();
    let portability = portability_warnings(repo.root(), &tree_paths)
        .into_iter()
        .map(|(path, problem)| PortabilityItem {
            path: path.to_vec(),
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
            if item.is_multi_sided {
                line(
                    &mut out,
                    &format!(
                        "  {} ({kind_desc}; {} sides, {} bases)",
                        escape(&item.path),
                        item.sides_count,
                        item.bases_count,
                    ),
                );
            } else {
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

    fn get(&mut self) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(status_attributes(self.repo, self.tree, self.config)?);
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
    tree: &ObjectId,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_tree(repo, tree, config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

fn load_tree(repo: &Repo, id: &ObjectId) -> Result<Tree, CliError> {
    Ok(Tree::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Upstream tracking status for the attached Git branch.
struct UpstreamStatus {
    /// Upstream ref name (with `refs/remotes/` stripped when applicable).
    name: Vec<u8>,
    /// Commits reachable from local branch but not upstream.
    ahead: u64,
    /// Commits reachable from upstream but not local branch.
    behind: u64,
}

/// What `ord status` learned about the colocated Git repository.
enum GitObservation {
    /// The Bridge can read Git.
    Active {
        /// Git's effective configuration.
        config: Box<GitConfig>,
        /// `HEAD` and the managed refs as Git has them now.
        state: GitState,
        /// Ahead/behind counts against the configured upstream ref, if any.
        upstream: Option<UpstreamStatus>,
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
    colocate::validate_dot_git(repo.root())?;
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
    let upstream = observe_upstream(&git, &state);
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
        upstream,
        operation,
        sparse,
        pending_index,
    }))
}

#[cfg(unix)]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(name).ok().map(OsStr::new)
}

/// Computes ahead/behind commit counts for the attached local branch against
/// its configured Git upstream ref, returning `None` when no upstream is set
/// or the upstream ref does not exist locally yet.
fn observe_upstream(git: &Git, state: &GitState) -> Option<UpstreamStatus> {
    let HeadState::Attached(local_ref) = &state.head else {
        return None;
    };
    let local_oid = state.refs.get(local_ref)?;
    // Fast path: avoid spawning `git` on repositories with no branch upstream
    // tracking configured (preserves zero-child `ord status` on the no-change path).
    if let Ok(BoundedFile::Bytes(cfg)) = read_bounded(
        &git.git_dir().join("config"),
        crate::git::MAX_GIT_CONFIG_BYTES,
    ) {
        let lower = cfg.to_ascii_lowercase();
        let has_branch_section = lower.windows(b"[branch ".len()).any(|w| w == b"[branch ");
        let has_merge_key = lower.windows(b"merge".len()).any(|w| w == b"merge");
        if !has_branch_section || !has_merge_key {
            return None;
        }
    }
    let local_ref_os = os_ref_name(local_ref)?;
    let upstream_out = git
        .run(
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(upstream)"),
                OsStr::new("--"),
                local_ref_os,
            ],
            b"",
        )
        .ok()?;
    let upstream_ref = upstream_out
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    if upstream_ref.is_empty() {
        return None;
    }
    let upstream_oid = state.refs.get(upstream_ref)?;
    let display_name = upstream_ref
        .strip_prefix(b"refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
        .unwrap_or(upstream_ref)
        .to_vec();
    if local_oid == upstream_oid {
        return Some(UpstreamStatus {
            name: display_name,
            ahead: 0,
            behind: 0,
        });
    }
    let range = format!(
        "{}...{}",
        hex::encode(local_oid.bytes()),
        hex::encode(upstream_oid.bytes())
    );
    let counts_out = git
        .run(
            &[
                OsStr::new("rev-list"),
                OsStr::new("--left-right"),
                OsStr::new("--count"),
                OsStr::new(&range),
            ],
            b"",
        )
        .ok()?;
    let line = std::str::from_utf8(&counts_out).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let ahead: u64 = parts.next()?.parse().ok()?;
    let behind: u64 = parts.next()?.parse().ok()?;
    Some(UpstreamStatus {
        name: display_name,
        ahead,
        behind,
    })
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
            upstream,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            render_git_head(out, state, upstream.as_ref());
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

fn format_upstream_tracking(upstream: &UpstreamStatus) -> String {
    let name = escape(&upstream.name);
    match (upstream.ahead, upstream.behind) {
        (0, 0) => format!("tracking {name}, up to date"),
        (ahead, 0) => format!("tracking {name}, ahead {ahead}"),
        (0, behind) => format!("tracking {name}, behind {behind}"),
        (ahead, behind) => format!("tracking {name}, ahead {ahead}, behind {behind}"),
    }
}

fn render_git_head(out: &mut String, state: &GitState, upstream: Option<&UpstreamStatus>) {
    match &state.head {
        HeadState::Attached(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            if let Some(upstream) = upstream {
                line(
                    out,
                    &format!(
                        "  branch: {} ({})",
                        escape(branch),
                        format_upstream_tracking(upstream)
                    ),
                );
            } else {
                line(out, &format!("  branch: {}", escape(branch)));
            }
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

fn changed_paths(
    repo: &Repo,
    parent: &BTreeMap<Vec<u8>, Entry>,
    current: &BTreeMap<Vec<u8>, Entry>,
    mut git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Vec<PathChange>, CliError> {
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
                line_endings: line_endings(repo, &path, old, new, git.as_deref_mut())?,
            }),
            _ => None,
        };
        if let Some(kind) = kind {
            out.push(PathChange { path, kind });
        }
    }
    Ok(out)
}

fn line_endings(
    repo: &Repo,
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
        if let Some((attrs, config)) = lazy.get()? {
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

fn rescue_items(repo: &Repo, idx: &OpIndex) -> Result<Vec<RescueItem>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(repo, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(repo.store(), input_view)?;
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

#[path = "status_json.rs"]
mod status_json;

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;
