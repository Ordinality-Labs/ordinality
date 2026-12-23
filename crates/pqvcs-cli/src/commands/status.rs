//! `ord status` (Requirements 8.11, 10.8, 11.4).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::diff_engine::text_line_stats;
use super::integrate::load_change;
use super::log::{prefix, print};
use super::{BridgeContext, RunContext};
use crate::display::{escape, shell_quote};
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::git::convert::{self, Cleaned};
use crate::git::refs::{self, GitState};
use crate::git::{colocate, index, lfs, submodule, MAX_EXPORT_MARKER_BYTES};
use crate::helpers::{load_view, write_warning};
use crate::keys::{current_signer, ensure_key_store_outside_repo};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::{shortest_unique_prefixes, Style, CHANGE_PREFIX, HEX_PREFIX, MIN_UNIQUE_PREFIX};
use crate::wc::conflict;
use crate::wc::portable::portability_warnings;
use crate::wc::scan::{self, Warning};
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{EmptyDirs, TreeCache, TreeDiffEntry};

/// Snapshots the working copy and shows what changed.
pub fn status(ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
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
        let text = render_status(
            &repo,
            &idx,
            &report,
            &mut bridge,
            ctx.presentation().style(),
        )?;
        print(&text)?;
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
    style: Style,
) -> Result<String, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "status needs the init operation first",
    ))?;
    let view = load_view(repo.store(), view_id)?;
    let change = load_change(repo.store(), &view.working_copy)?;
    let (parent_revision, parent_tree_id) = match change.parents.first() {
        Some(parent) => {
            let parent_change = load_change(repo.store(), parent)?;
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
            .iter()
            .map(|(path, entry)| PathChange {
                path: path.clone(),
                kind: PathChangeKind::Added,
                line_stats: entry_line_stats(repo, None, Some(entry)),
            })
            .collect(),
    };
    let conflicts: Vec<(&Vec<u8>, &Entry)> = current_entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .collect();
    let tree_paths: Vec<&[u8]> = current_entries.keys().map(Vec::as_slice).collect();
    let portable = portability_warnings(repo.root(), &tree_paths);
    let rescues = rescue_entries(repo, idx, &mut cache)?;

    let wc_change_full = change.id.render();
    let mut visible_changes: Vec<&str> = vec![wc_change_full.as_str()];
    for (_, rescue_id) in &rescues {
        visible_changes.push(rescue_id.as_str());
    }
    let change_unique = shortest_unique_prefixes(visible_changes, MIN_UNIQUE_PREFIX);

    let parent_hex = parent_revision
        .as_ref()
        .map(|parent| hex::encode(parent.digest()));
    let parked_hexes: Vec<String> = view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:"))
        .map(|(_, rev)| hex::encode(rev.digest()))
        .collect();
    let mut visible_revs: Vec<&str> = Vec::new();
    if let Some(ref hex_id) = parent_hex {
        visible_revs.push(hex_id.as_str());
    }
    for hex_id in &parked_hexes {
        visible_revs.push(hex_id.as_str());
    }
    let rev_unique = shortest_unique_prefixes(visible_revs, MIN_UNIQUE_PREFIX);

    let mut out = String::new();
    let wc_u = change_unique
        .get(&wc_change_full)
        .copied()
        .unwrap_or(MIN_UNIQUE_PREFIX);
    line(
        &mut out,
        &format!(
            "{} {}",
            style.header("working copy:"),
            style.format_unique_prefix(
                prefix(&wc_change_full, CHANGE_PREFIX),
                wc_u,
                Style::change_id_unique,
            )
        ),
    );
    if !change.description.is_empty() {
        line(
            &mut out,
            &format!("description: {}", escape(&change.description)),
        );
    }
    line(
        &mut out,
        &match (&parent_revision, &parent_hex) {
            (Some(parent), Some(hex_id)) => {
                let rev_u = rev_unique.get(hex_id).copied().unwrap_or(MIN_UNIQUE_PREFIX);
                format!(
                    "{} {}:{}",
                    style.header("parent:"),
                    parent.alg().name(),
                    style.format_unique_prefix(
                        prefix(hex_id, HEX_PREFIX),
                        rev_u,
                        Style::revision_id_unique,
                    )
                )
            }
            _ => format!("{} {}", style.header("parent:"), style.dim("none")),
        },
    );
    if let Some(observation) = &git {
        render_git_section(&mut out, observation, &view, &rev_unique, style);
    }
    if changes.is_empty() {
        line(
            &mut out,
            &format!("{} {}", style.header("changes:"), style.dim("none")),
        );
    } else {
        line(&mut out, &style.header("changes:"));
        for change in &changes {
            line(&mut out, &change.render(style));
        }
        line(&mut out, &render_change_summary(&changes));
    }
    if !conflicts.is_empty() {
        line(&mut out, &style.conflict("conflicts:"));
        for (path, entry) in conflicts {
            let conflict = MultiConflict::decode_any(&repo.store().get(&entry.target)?)
                .map_err(KernelError::from)?;
            let summary = conflict::summarize_multi(repo.store(), &conflict)?;
            let kind_desc = match conflict::origin_label(summary.origin) {
                Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
                None => summary.kind.as_str().to_owned(),
            };
            if summary.is_multi_sided() {
                line(
                    &mut out,
                    &format!(
                        "  {} ({kind_desc}; {} sides, {} bases)",
                        style.conflict(&escape(path)),
                        summary.adds.len(),
                        summary.bases.len(),
                    ),
                );
            } else {
                let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
                line(
                    &mut out,
                    &format!(
                        "  {} ({kind_desc}; {cur_label}: {}, {base_label}: {}, {oth_label}: {})",
                        style.conflict(&escape(path)),
                        summary.current.kind_name,
                        summary.after.kind_name,
                        summary.before.kind_name,
                    ),
                );
            }
        }
        line(
            &mut out,
            &format!(
                "  {}",
                style.dim(
                    "hint: run 'ord resolve --list' to inspect or 'ord resolve --take <side> <path>' to resolve"
                )
            ),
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
        line(&mut out, &style.warning("unmaterialized paths:"));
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
        line(&mut out, &style.warning("pending paths:"));
        for (path, reason) in pending {
            line(&mut out, &format!("  {}: {}", escape(path), escape(reason)));
        }
    }
    if !report.too_large.is_empty() {
        line(&mut out, &style.warning("too large to add automatically:"));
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
    let submodules: Vec<_> = submodule::report(repo.store(), repo.root(), &current_entries)?
        .into_iter()
        .filter(|state| {
            !matches!(&state.worktree, submodule::SubmoduleWorktree::At(head) if *head == state.recorded)
        })
        .collect();
    if !submodules.is_empty() {
        line(&mut out, "submodules (read-only; ord never writes them):");
        for state in &submodules {
            line(
                &mut out,
                &format!("  {}: {}", escape(&state.path), state.describe()),
            );
        }
    }
    if matches!(git, Some(GitObservation::Active { .. })) {
        let missing =
            lfs::missing_objects(repo.store(), &repo.root().join(".git"), &current_entries)?;
        if !missing.is_empty() {
            line(&mut out, "lfs objects missing (pointer kept as is):");
            for item in &missing {
                line(
                    &mut out,
                    &format!(
                        "  {} (oid {}, {} bytes); run: git lfs pull",
                        escape(&item.path),
                        &item.pointer.oid[..12],
                        item.pointer.size
                    ),
                );
            }
        }
    }
    if !rescues.is_empty() {
        line(&mut out, &style.warning("rescues:"));
        for (count, rescue_id) in rescues {
            let u = change_unique
                .get(&rescue_id)
                .copied()
                .unwrap_or(MIN_UNIQUE_PREFIX);
            let styled_id = style.format_unique_prefix(
                prefix(&rescue_id, CHANGE_PREFIX),
                u,
                Style::change_id_unique,
            );
            line(
                &mut out,
                &format!("  rescued {count} files into {styled_id}"),
            );
        }
    }
    if !portable.is_empty() {
        line(&mut out, &style.warning("portability warnings:"));
        for (path, problem) in portable {
            line(
                &mut out,
                &format!("  {}: {}", escape(path), problem.reason()),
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
    let (git, config) = match (bridge.take_git(), bridge.take_config()) {
        (Some(git), Some(config)) => (git, config),
        (Some(git), None) => match config::read(&git, repo) {
            Ok(config) => (git, config),
            Err(CliError::GitOwnershipRefused(message)) => {
                bridge.set_git(git);
                return Ok(Some(GitObservation::OwnershipRefused(message)));
            }
            Err(error) => {
                bridge.set_git(git);
                return Err(error);
            }
        },
        (None, Some(config)) => match Git::find(repo.root()) {
            Ok(git) => (git, config),
            Err(unavailable) => {
                bridge.set_config(config);
                return Ok(Some(GitObservation::Unavailable(unavailable.0)));
            }
        },
        (None, None) => match config::find_and_read(repo) {
            Ok(FoundGitConfig::Ready(git, config)) => (git, *config),
            Ok(FoundGitConfig::Unavailable(unavailable)) => {
                return Ok(Some(GitObservation::Unavailable(unavailable.0)));
            }
            Err(CliError::GitOwnershipRefused(message)) => {
                return Ok(Some(GitObservation::OwnershipRefused(message)));
            }
            Err(error) => return Err(error),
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
fn render_git_section(
    out: &mut String,
    observation: &GitObservation,
    view: &View,
    rev_unique: &HashMap<String, usize>,
    style: Style,
) {
    line(out, &style.header("git:"));
    match observation {
        GitObservation::Unavailable(reason) => line(
            out,
            &format!(
                "  {} {reason}; install or repair Git 2.34 or newer, then run 'ord git sync'",
                style.warning("bridge off:")
            ),
        ),
        GitObservation::OwnershipRefused(message) => line(
            out,
            &format!(
                "  {} Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                style.warning("bridge off:"),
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
            render_git_head(out, state, upstream.as_ref(), style);
            render_parked_branches(out, state, view, rev_unique, style);
            if *pending_index {
                line(
                    out,
                    &format!(
                        "  {} it will retry at the start of the next command",
                        style.warning("index update: pending;")
                    ),
                );
            }
            if let Some(operation) = operation {
                line(
                    out,
                    &format!("  {}", style.warning(&format!("git {operation} in progress"))),
                );
            }
            if !sparse.is_empty() {
                line(out, &format!("  {}", style.warning("outside Git's sparse checkout:")));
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

fn render_git_head(
    out: &mut String,
    state: &GitState,
    upstream: Option<&UpstreamStatus>,
    style: Style,
) {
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
                        style.branch_badge(&escape(branch)),
                        format_upstream_tracking(upstream)
                    ),
                );
            } else {
                line(
                    out,
                    &format!("  branch: {}", style.branch_badge(&escape(branch))),
                );
            }
            match state.head_commit() {
                Some(id) => line(
                    out,
                    &format!("  HEAD: {}", style.revision_id_unique(&git_prefix(id))),
                ),
                None => line(out, &format!("  HEAD: {}", style.dim("none"))),
            }
        }
        HeadState::Detached(id) => {
            line(
                out,
                &format!(
                    "  detached HEAD: {}",
                    style.revision_id_unique(&git_prefix(id))
                ),
            );
        }
        HeadState::Unborn(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            line(
                out,
                &format!("  branch: {} (unborn)", style.branch_badge(&escape(branch))),
            );
            line(out, &format!("  HEAD: {}", style.dim("none")));
        }
    }
}

fn render_parked_branches(
    out: &mut String,
    state: &GitState,
    view: &View,
    rev_unique: &HashMap<String, usize>,
    style: Style,
) {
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
                        style.branch_badge(&escape(name)),
                        escape(&refname),
                        style.revision_id_unique(&git_prefix(id))
                    ),
                );
                continue;
            }
        }
        let rev_hex = hex::encode(revision.digest());
        let rev_u = rev_unique
            .get(&rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let styled_rev = format!(
            "{}:{}",
            revision.alg().name(),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                rev_u,
                Style::revision_id_unique,
            )
        );
        line(
            out,
            &format!(
                "  parked branch {}: revision {styled_rev} (no Git ref yet)",
                style.branch_badge(&escape(name)),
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
    prefix(&hex::encode(id.bytes()), HEX_PREFIX).to_owned()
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
    /// Line `(insertions, deletions)` for text file changes, or `None` for
    /// binary, non-file, or line-endings-only changes.
    line_stats: Option<(usize, usize)>,
}

impl PathChange {
    fn render(&self, style: Style) -> String {
        let path = escape(&self.path);
        match self.kind {
            PathChangeKind::Added => format!("  {} {path}", style.added("added")),
            PathChangeKind::Modified { line_endings } => {
                let marker = style.modified("modified");
                match line_endings {
                    LineEndings::No => match self.line_stats {
                        Some((ins, del)) => format!("  {marker} {path} (+{ins}/-{del})"),
                        None => format!("  {marker} {path}"),
                    },
                    LineEndings::Only => {
                        format!("  {marker} {path} {}", style.dim("(line endings only)"))
                    }
                    LineEndings::GitIgnoresOnly => format!(
                        "  {marker} {path} {}",
                        style.dim("(line endings only (Git sees no change))")
                    ),
                }
            }
            PathChangeKind::Deleted => format!("  {} {path}", style.deleted("deleted")),
            PathChangeKind::KindChanged { from, to } => format!(
                "  {} {path} ({} -> {})",
                style.kind_changed("kind changed"),
                kind_name(from),
                kind_name(to)
            ),
        }
    }
}

fn render_change_summary(changes: &[PathChange]) -> String {
    let mut added = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut kind_changed = 0usize;
    let mut total_ins = 0usize;
    let mut total_del = 0usize;
    let mut has_text_stats = false;

    for change in changes {
        match change.kind {
            PathChangeKind::Added => added = added.saturating_add(1),
            PathChangeKind::Modified { .. } => modified = modified.saturating_add(1),
            PathChangeKind::Deleted => deleted = deleted.saturating_add(1),
            PathChangeKind::KindChanged { .. } => kind_changed = kind_changed.saturating_add(1),
        }
        if let Some((ins, del)) = change.line_stats {
            has_text_stats = true;
            total_ins = total_ins.saturating_add(ins);
            total_del = total_del.saturating_add(del);
        }
    }

    let mut parts = Vec::new();
    if added > 0 {
        parts.push(format!("{added} added"));
    }
    if modified > 0 {
        parts.push(format!("{modified} modified"));
    }
    if deleted > 0 {
        parts.push(format!("{deleted} deleted"));
    }
    if kind_changed > 0 {
        parts.push(format!("{kind_changed} kind changed"));
    }

    if has_text_stats {
        format!("summary: {} (+{total_ins}/-{total_del})", parts.join(", "))
    } else {
        format!("summary: {}", parts.join(", "))
    }
}

fn entry_line_stats(
    repo: &Repo,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Option<(usize, usize)> {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !before.is_none_or(|e| file_kind(e.kind)) || !after.is_none_or(|e| file_kind(e.kind)) {
        return None;
    }
    if let (Some(o), Some(n)) = (before, after) {
        if o.target == n.target {
            return None;
        }
    }
    let old_bytes = match before {
        Some(e) => read_file(repo.store(), &e.target).ok()?,
        None => Vec::new(),
    };
    let new_bytes = match after {
        Some(e) => read_file(repo.store(), &e.target).ok()?,
        None => Vec::new(),
    };
    text_line_stats(&old_bytes, &new_bytes)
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

fn path_change_line_stats(
    repo: &Repo,
    kind: &PathChangeKind,
    before: Option<&Entry>,
    after: Option<&Entry>,
) -> Option<(usize, usize)> {
    match kind {
        PathChangeKind::Modified {
            line_endings: LineEndings::Only | LineEndings::GitIgnoresOnly,
        } => None,
        _ => entry_line_stats(repo, before, after),
    }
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
            let line_stats = path_change_line_stats(repo, &kind, before.as_ref(), after.as_ref());
            out.push(PathChange {
                path,
                kind,
                line_stats,
            });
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
        let before = parent.get(&path);
        let after = current.get(&path);
        if let Some(kind) =
            classify_path_change(repo, &mut cache, &path, before, after, git.as_deref_mut())?
        {
            let line_stats = path_change_line_stats(repo, &kind, before, after);
            out.push(PathChange {
                path,
                kind,
                line_stats,
            });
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

fn rescue_entries(
    repo: &Repo,
    idx: &OpIndex,
    cache: &mut TreeCache<'_>,
) -> Result<Vec<(usize, String)>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(repo.store(), revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(repo.store(), input_view)?;
                    let before_change = load_change(repo.store(), &before_view.working_copy)?;
                    let mut changed = BTreeSet::new();
                    cache.diff_paths_into(&before_change.tree, &change.tree, &mut changed)?;
                    changed.len()
                }
                None => 0,
            };
            out.push((count, change.id.render()));
        }
    }
    Ok(out)
}

fn revision_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let p = prefix(&hex, HEX_PREFIX);
    format!("{}:{p}", id.alg().name())
}

fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;
